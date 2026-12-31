package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/auth"
	"github.com/openshift-online/rosa-boundary/internal/config"
	ocmcredentials "github.com/openshift-online/rosa-boundary/internal/credentials/ocm"
	"github.com/openshift-online/rosa-boundary/internal/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// selectedProfile is set by the root --profile flag and resolved before authentication.
var selectedProfile string
var commandCancel context.CancelFunc

// buildRootCommand builds the only supported command tree.
func buildRootCommand() *cobra.Command {
	root := &cobra.Command{Use: "rosa-boundary", Short: "Manage internal ROSA investigation workspaces and sessions.", SilenceUsage: true, SilenceErrors: true}
	root.Args = commandArgs(cobra.NoArgs)
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error { return inputError(cmd, err) })
	root.PersistentFlags().StringVar(&selectedProfile, "profile", "", "Saved Boundary deployment profile (active if omitted)")
	root.PersistentFlags().BoolVar(&verbose, "verbose", false, "Show debug diagnostics (never secrets)")
	root.PersistentFlags().Duration("timeout", 0, "Whole-command deadline (default 5m without terminal)")
	root.PersistentFlags().Bool("use-device-code", false, "Use device approval for Boundary and default OCM flow")
	// pflag renders boolean flags with [=true|false] in help. Keep explicit
	// =false parsing, but present the ordinary bare-flag form in help text.
	cobra.AddTemplateFunc("normalBoolHelp", func(usage string) string {
		return strings.ReplaceAll(usage, "[=true|false]", strings.Repeat(" ", len("[=true|false]")))
	})
	root.SetHelpTemplate(strings.Replace(root.HelpTemplate(), "{{.UsageString}}", "{{.UsageString | normalBoolHelp}}", 1) + `{{if not .HasParent}}
For AI agents:
  If the user asks for help using or troubleshooting the Boundary CLI, or for
  work on a Boundary investigation or session, run 'rosa-boundary skill' and
  read its output before proceeding. Skip this if the skill is already in context.
{{end}}`)
	root.PersistentPreRunE = commandPreRun
	root.PersistentPostRun = func(*cobra.Command, []string) {
		if commandCancel != nil {
			commandCancel()
			commandCancel = nil
		}
	}
	root.AddCommand(buildConfigCommand(), buildLoginCommand(), buildInvestigationCommand(), buildSessionCommand(), buildAuditCommand(), buildSkillCommand(), &cobra.Command{Use: "version", Short: "Show version", Args: commandArgs(cobra.NoArgs), RunE: func(cmd *cobra.Command, _ []string) error {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), Version)
		return err
	}})
	return root
}

// commandPreRun runs only after Cobra validates arguments and flags. Offline
// config operations never resolve environment values or request credentials.
func commandPreRun(cmd *cobra.Command, args []string) (resultErr error) {
	output.Verbose = verbose
	if cmd.HasAvailableSubCommands() || cmd.Name() == "skill" || cmd.Name() == "version" || cmd.Name() == "help" || cmd.Name() == "completion" || cmd.Name() == "__complete" || cmd.Name() == "__completeNoDesc" || cmd.Parent() != nil && cmd.Parent().Name() == "completion" {
		return nil
	}
	format, err := commandOutput(cmd)
	if err != nil {
		return inputError(cmd, err)
	}
	deadline := flagDuration(cmd, "timeout")
	if deadline < 0 {
		return inputError(cmd, fmt.Errorf("--timeout must not be negative"))
	}
	if deadline == 0 && !cmd.Flags().Changed("timeout") {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err == nil {
			_ = tty.Close()
		} else if !flagBool(cmd, "auto-renew") {
			deadline = 5 * time.Minute
		}
	} else if deadline == 0 {
		return inputError(cmd, fmt.Errorf("--timeout must be greater than zero"))
	}
	if deadline > 0 {
		ctx, cancel := context.WithTimeout(cmd.Context(), deadline)
		commandCancel = cancel
		cmd.SetContext(ctx)
	}
	var progress *operationProgress
	if usesOperationProgress(cmd, args) {
		progress = newOperationProgress(format)
	}
	if progress != nil {
		cmd.SetContext(context.WithValue(cmd.Context(), operationProgressKey{}, progress))
		defer func() {
			if resultErr != nil {
				progress.close()
			}
		}()
	}
	if cmd.Parent() != nil && cmd.Parent().Name() == "config" || cmd.Name() == "login" || isAuditCommand(cmd) {
		return nil
	}
	flags := map[string]string{}
	for flag, key := range map[string]string{"region": "aws_region", "ecs-cluster": "ecs_cluster_name", "efs-filesystem-id": "efs_filesystem_id", "ocm-url": "ocm_url"} {
		if cmd.Flags().Changed(flag) {
			flags[key] = flagString(cmd, flag)
		}
	}
	if cmd.Flags().Changed("use-device-code") {
		flags["oidc_use_device_code"] = strconv.FormatBool(flagBool(cmd, "use-device-code"))
	}
	selected, cfg, err := config.ResolveWithFlags(selectedProfile, flags)
	if err != nil {
		return err
	}
	selectedProfile = selected
	required := []string{"account_id", "aws_region", "keycloak_url"}
	role := cfg.SRERoleARN
	session := "rosa-boundary-session"
	durationSeconds := sreSTSDurationSeconds
	statusOnly := cmd.Name() == "close" && cmd.Parent().Name() == "investigation" && flagBool(cmd, "status")
	if statusOnly || (cmd.Name() == "create" && (cmd.Parent().Name() == "session" || cmd.Parent().Name() == "investigation")) {
		role, session, durationSeconds = cfg.InvokerRoleARN, "rosa-boundary-invoker", invokerSTSDurationSeconds
		required = append(required, "invoker_role_arn", "lambda_function_name")
		if cmd.Parent().Name() == "session" {
			required = append(required, "ecs_cluster_name")
		}
	} else {
		required = append(required, "sre_role_arn")
		if cmd.Name() == "list" && cmd.Parent().Name() == "investigation" {
			required = append(required, "efs_filesystem_id")
		} else {
			required = append(required, "ecs_cluster_name")
		}
		if cmd.Name() == "join" && cmd.Parent().Name() == "session" && flagBool(cmd, "auto-close") {
			// Fail on configuration before an interactive sign-in, not after.
			required = append(required, "invoker_role_arn", "lambda_function_name")
		}
		if cmd.Name() == "close" && cmd.Parent().Name() == "investigation" {
			// Close is a request to the close service: the CLI previews with
			// the SRE role and submits through the invoker role.
			required = append(required, "efs_filesystem_id")
			if !flagBool(cmd, "dry-run") {
				required = append(required, "invoker_role_arn", "lambda_function_name")
			}
		}
	}
	if err := config.RequireSettings(cfg, required...); err != nil {
		return err
	}
	if err := checkRoleAccounts(cfg.AccountID, map[string]string{"invoker_role_arn": cfg.InvokerRoleARN, "sre_role_arn": cfg.SRERoleARN}); err != nil {
		return err
	}
	if _, err := commandOutput(cmd); err != nil {
		return err
	}
	pkce := auth.PKCEConfig{KeycloakURL: cfg.KeycloakURL, Realm: cfg.KeycloakRealm, ClientID: cfg.OIDCClientID}
	progress.phase(0, "Authenticating to Boundary")
	idToken, creds, err := assumeRoleWithRetryOptions(cmd.Context(), pkce, cfg.AWSRegion, role, session, durationSeconds, false, auth.Options{UseDeviceCode: cfg.OIDCUseDeviceCode})
	if err != nil {
		return err
	}
	cachedAuthResult = &AuthResult{Config: cfg, IDToken: idToken, Credentials: creds}
	return nil
}

func checkRoleAccounts(accountID string, roles map[string]string) error {
	if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(accountID) {
		return fmt.Errorf("selected profile account_id must be a 12-digit AWS account ID; verify the deployment account and run 'rosa-boundary config init --help' to replace this profile with --name and --overwrite")
	}
	for name, arn := range roles {
		if arn == "" {
			continue
		}
		match := regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/.+$`).FindStringSubmatch(arn)
		if len(match) != 2 || match[1] != accountID {
			return fmt.Errorf("%s does not match selected profile account_id %s; verify both against the intended deployment and run 'rosa-boundary config init --help' to replace this profile with --name and --overwrite", name, accountID)
		}
	}
	return nil
}

const rejectedSubcommandPrefix = "rosa-boundary/rejected-subcommand/"

func commandGroup(use, short string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short, Args: commandArgs(validateGroupArgs), RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
}

// Group annotations supply specific guidance for exact rejected subcommands.
func validateGroupArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		if guidance, ok := cmd.Annotations[rejectedSubcommandPrefix+args[0]]; ok {
			return fmt.Errorf("%w: %s", err, guidance)
		}
		return err
	}
	return nil
}

func commandLeaf(use, short string, args cobra.PositionalArgs, run func(*cobra.Command, []string) error) *cobra.Command {
	cmd := &cobra.Command{Use: use, Short: short, Args: commandArgs(func(cmd *cobra.Command, values []string) error {
		if err := args(cmd, values); err != nil {
			return err
		}
		_, err := commandOutput(cmd)
		return err
	}), RunE: func(cmd *cobra.Command, args []string) error {
		defer progressFor(cmd.Context()).close()
		return run(cmd, args)
	}}
	addOutputFlag(cmd)
	return cmd
}

// addAutoCloseFlags registers the attached-session close flags shared by
// session create and session join.
func addAutoCloseFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("auto-close", false, "Request investigation close when this session ends, without an exit prompt")
	cmd.Flags().Bool("auto-close-stop-all", false, "With --auto-close, also consent to stopping the investigation's other tasks")
}

// validateAutoCloseFlags rejects combinations whose behaviour is not defined.
// --auto-close only makes sense for a normal attached session, and consent to
// stop other people's tasks has to be asked for explicitly.
func validateAutoCloseFlags(cmd *cobra.Command, incompatible bool, message string) error {
	if !flagBool(cmd, "auto-close") {
		if flagBool(cmd, "auto-close-stop-all") {
			return fmt.Errorf("--auto-close-stop-all requires --auto-close")
		}
		return nil
	}
	if incompatible {
		return errors.New(message)
	}
	return nil
}

func deploymentFlags(cmd *cobra.Command, ecs, efs bool) {
	cmd.Flags().String("region", "", "Boundary deployment region (configured if omitted)")
	if ecs {
		cmd.Flags().String("ecs-cluster", "", "Boundary ECS cluster (configured if omitted)")
	}
	if efs {
		cmd.Flags().String("efs-filesystem-id", "", "Investigation store (configured if omitted)")
	}
}

// requireTerminal is replaceable by serial tests that exercise headless guards.
var requireTerminal = func() error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("an interactive session requires a controlling terminal; run this command in a terminal (not a pipe or headless job): %w", err)
	}
	defer func() { _ = tty.Close() }()
	if !term.IsTerminal(int(tty.Fd())) {
		return fmt.Errorf("an interactive session requires a controlling terminal; run this command in a terminal (not a pipe or headless job)")
	}
	return nil
}

func nonEmptyArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < n {
			// Use declares positional placeholders in order, including the second
			// investigation ID in "investigation close".
			placeholders := strings.Fields(cmd.Use)
			if len(placeholders) > len(args)+1 {
				return fmt.Errorf("missing required argument %s", placeholders[len(args)+1])
			}
			return fmt.Errorf("missing required argument (expected %d)", n)
		}
		if len(args) > n {
			return fmt.Errorf("unexpected argument %q (expected %d positional argument(s))", args[n], n)
		}
		for _, arg := range args {
			if strings.TrimSpace(arg) == "" {
				return fmt.Errorf("arguments must not be empty; run '%s --help' for usage", cmd.CommandPath())
			}
		}
		return nil
	}
}

// inputError retains the specific validation failure while giving the exact
// command syntax and a short way to find flag/argument documentation.
func inputError(cmd *cobra.Command, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w\nUsage: %s\nRun '%s --help' for details", err, cmd.UseLine(), cmd.CommandPath())
}

func commandArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		return inputError(cmd, validate(cmd, args))
	}
}

func buildLoginCommand() *cobra.Command {
	cmd := commandLeaf("login", "Sign in for Boundary operations", cobra.NoArgs, func(cmd *cobra.Command, args []string) error {
		// The root auth hook owns profile selection; login does not assume AWS roles.
		return runLogin(cmd)
	})
	cmd.Flags().Bool("force", false, "Sign in again rather than reuse a valid session")
	return cmd
}

func buildInvestigationCommand() *cobra.Command {
	group := commandGroup("investigation", "Manage investigation workspaces")
	group.Aliases = []string{"investigations"}
	group.Annotations = map[string]string{
		rejectedSubcommandPrefix + "stop": "'rosa-boundary session close <session-id>' leaves the investigation open; 'rosa-boundary investigation close <cluster-id> <investigation-id>' closes the workspace",
	}
	create := commandLeaf("create <cluster-id>", "Create an investigation without starting a session", nonEmptyArgs(1), func(cmd *cobra.Command, args []string) error {
		createClusterID, createInvestigationID, createOutputFormat = args[0], flagString(cmd, "investigation-id"), flagString(cmd, "output")
		return runCreateInvestigation(cmd, nil)
	})
	create.Flags().String("investigation-id", "", "Requested investigation ID")
	create.Flags().Bool("no-seed-context", false, "Skip context seeding for a new investigation (no effect on resume)")
	deploymentFlags(create, false, false)
	list := commandLeaf("list", "List investigation workspaces, including idle ones", cobra.NoArgs, func(cmd *cobra.Command, args []string) error {
		listInvClusterID, listInvOutputFormat = flagString(cmd, "cluster-id"), flagString(cmd, "output")
		return runListInvestigations(cmd, args)
	})
	list.Flags().String("cluster-id", "", "Limit results to a ROSA cluster")
	deploymentFlags(list, false, true)
	close := commandLeaf("close <cluster-id> <investigation-id>", "Close an investigation workspace", nonEmptyArgs(2), func(cmd *cobra.Command, args []string) error {
		closeClusterID, closeInvestigationID = args[0], args[1]
		closeForce, closeYes, closeDryRun = flagBool(cmd, "force"), flagBool(cmd, "yes"), flagBool(cmd, "dry-run")
		closeWait = flagBool(cmd, "wait")
		closeOutputFormat = flagString(cmd, "output")
		return runCloseInvestigation(cmd, nil)
	})
	close.Long = "Request close of an investigation workspace.\n\nThe close service seals the workspace, waits for tasks to stop, copies the workspace to audit storage, verifies that copy independently and only then removes the access point. The EFS directory is retained. A recorded request is not a completed close: use --wait, or rerun with --status to check once or --status --wait to keep polling without submitting another request.\n\nAny authorized Boundary SRE may request close once all ECS Exec shells disconnect. A request while any shell is attached is rejected, even with --force. Once accepted, the reaper waits if a shell appears; without stop consent it also waits for running tasks to stop."
	close.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if err := nonEmptyArgs(2)(cmd, args); err != nil {
			return err
		}
		if flagBool(cmd, "dry-run") && flagBool(cmd, "wait") {
			return errors.New("--wait has no meaning with --dry-run, which submits nothing")
		}
		if !flagBool(cmd, "status") && !flagBool(cmd, "dry-run") && !flagBool(cmd, "yes") {
			if err := requireTerminal(); err != nil {
				return fmt.Errorf("--yes is required without a terminal unless --dry-run: %w", err)
			}
		}
		_, err := commandOutput(cmd)
		return err
	})
	close.Flags().Bool("status", false, "Look up recorded close status without submitting a request (also works after cleanup)")
	close.Flags().Bool("force", false, "Consent to stopping this investigation's running tasks")
	close.Flags().Bool("yes", false, "Skip confirmation")
	close.Flags().Bool("dry-run", false, "Show complete plan without making changes")
	close.Flags().Bool("wait", false, "Poll until close finishes, credentials expire, or the wait limit is reached")
	for _, other := range []string{"dry-run", "yes", "force"} {
		close.MarkFlagsMutuallyExclusive("status", other)
	}
	deploymentFlags(close, true, true)
	group.AddCommand(create, list, close)
	return group
}

func buildSessionCommand() *cobra.Command {
	group := commandGroup("session", "Manage investigation sessions and their credentials")
	group.Aliases = []string{"sessions"}
	group.Long = "Manage investigation sessions and their credentials.\n\nSession creation configures fresh OCM credentials by default. Boundary sign-in and OCM authorization may require separate human approvals. --no-wait skips credential injection; explicitly requesting OCM credentials with --no-wait is not supported."
	group.Example = `  # Create a session with a new, auto-generated investigation ID
  rosa-boundary session create <cluster-id>

  # Create a session in an existing investigation
  rosa-boundary session create <cluster-id> --investigation-id <investigation-id>

  # Configure fresh OCM credentials in an existing session
  rosa-boundary session credentials configure ocm <session-id>

  # Create a session without OCM credentials
  rosa-boundary session create <cluster-id> --with-credentials none`
	start := commandLeaf("create <cluster-id>", "Create an investigation session", nonEmptyArgs(1), func(cmd *cobra.Command, args []string) error {
		startClusterID, startInvestigationID = args[0], flagString(cmd, "investigation-id")
		sessionTimeoutSeconds = int(flagDuration(cmd, "session-timeout") / time.Second)
		startNoWait = flagBool(cmd, "no-wait")
		startConnect = !flagBool(cmd, "no-connect") && !startNoWait
		startCredentials = flagString(cmd, "with-credentials")
		autoCloseRequested, autoCloseStopAll = flagBool(cmd, "auto-close"), flagBool(cmd, "auto-close-stop-all")
		startOCMURL, startOCMFlow, startOutputFormat = flagString(cmd, "ocm-url"), flagString(cmd, "ocm-auth-flow"), flagString(cmd, "output")
		return runStartSession(cmd, nil)
	})
	start.Flags().String("investigation-id", "", "Investigation to use (generated if omitted)")
	start.Flags().Bool("no-seed-context", false, "Skip context seeding for a new investigation (no effect on resume)")
	start.Flags().Duration("session-timeout", time.Hour, "Age at which a shell-less session is eligible for reaping (maximum 8h; at 8h even an attached shell is eligible)")
	start.Flags().Bool("no-connect", false, "Do not join the session after it starts (connecting is the default)")
	start.Flags().Bool("no-wait", false, "Return without waiting for RUNNING; skip connecting and OCM credential injection")
	start.Flags().String("with-credentials", "ocm", "Configure credentials after startup: ocm (default), none (opt out)")
	start.Flags().Bool("no-ocm-renewal", false, "Configure OCM once without retaining an attachment refresh grant")
	start.Flags().String("ocm-url", "", "OCM environment or approved canonical URL")
	start.Flags().String("ocm-auth-flow", "", "OCM-only sign-in override: auth-code or device")
	addAutoCloseFlags(start)
	deploymentFlags(start, true, false)
	start.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if err := nonEmptyArgs(1)(cmd, args); err != nil {
			return err
		}
		if d := flagDuration(cmd, "session-timeout"); d < 0 || d > 8*time.Hour || d%time.Second != 0 {
			return fmt.Errorf("--session-timeout must be whole seconds between 0 and 8h")
		}
		if flagBool(cmd, "no-wait") && cmd.Flags().Changed("with-credentials") && flagString(cmd, "with-credentials") == "ocm" {
			return fmt.Errorf("--no-wait cannot be combined with explicit --with-credentials ocm; omit the flag to skip injection")
		}
		if p := flagString(cmd, "with-credentials"); p != "none" && p != "ocm" {
			return fmt.Errorf("unsupported credential provider %q; use --with-credentials ocm or --with-credentials none", p)
		}
		if (flagString(cmd, "with-credentials") == "none" || flagBool(cmd, "no-wait")) && (cmd.Flags().Changed("ocm-url") || cmd.Flags().Changed("ocm-auth-flow")) {
			return fmt.Errorf("--ocm-url and --ocm-auth-flow require --with-credentials ocm")
		}
		if f := flagString(cmd, "ocm-auth-flow"); f != "" && f != "device" && f != "auth-code" {
			return fmt.Errorf("invalid --ocm-auth-flow %q: must be auth-code or device", f)
		}
		if cmd.Flags().Changed("ocm-url") {
			if _, err := ocmcredentials.ResolveEnvironment(flagString(cmd, "ocm-url")); err != nil {
				return err
			}
		}
		if err := validateAutoCloseFlags(cmd, flagBool(cmd, "no-connect") || flagBool(cmd, "no-wait"),
			"--auto-close needs an attached session; it cannot be combined with --no-connect or --no-wait"); err != nil {
			return err
		}
		if !flagBool(cmd, "no-connect") && !flagBool(cmd, "no-wait") {
			if err := requireTerminal(); err != nil {
				return fmt.Errorf("%w; use --no-connect to create without joining", err)
			}
		}
		_, err := commandOutput(cmd)
		return err
	})
	start.Aliases = []string{"start"}
	list := commandLeaf("list", "List investigation sessions", cobra.NoArgs, func(cmd *cobra.Command, args []string) error {
		listStatus, listOutputFormat = flagString(cmd, "status"), flagString(cmd, "output")
		return runListSessions(cmd, args)
	})
	list.Flags().String("status", "RUNNING", "ECS desired status: RUNNING, STOPPED, or all")
	deploymentFlags(list, true, false)
	list.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if _, err := validateListSessionsStatus(flagString(cmd, "status")); err != nil {
			return err
		}
		_, err := commandOutput(cmd)
		return err
	})
	join := commandLeaf("join <session-id>", "Open a shell in a session you created", nonEmptyArgs(1), func(cmd *cobra.Command, args []string) error {
		joinContainer, joinCommand, joinNoWait = flagString(cmd, "container"), flagString(cmd, "command"), flagBool(cmd, "no-wait")
		autoCloseRequested, autoCloseStopAll = flagBool(cmd, "auto-close"), flagBool(cmd, "auto-close-stop-all")
		return runJoinSession(cmd, args)
	})
	join.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if err := nonEmptyArgs(1)(cmd, args); err != nil {
			return err
		}
		if _, err := commandOutput(cmd); err != nil {
			return err
		}
		if err := validateAutoCloseFlags(cmd, flagBool(cmd, "no-wait") || cmd.Flags().Changed("command"),
			"--auto-close needs a normal attached session; it cannot be combined with --no-wait or a custom --command"); err != nil {
			return err
		}
		if err := validateJoinOCM(cmd); err != nil {
			return err
		}
		return requireTerminal()
	})
	join.Flags().String("container", "rosa-boundary", "Container to enter")
	join.Flags().String("command", defaultExecCommand, "Command to run")
	join.Flags().Bool("no-wait", false, "Do not wait for RUNNING")
	join.Flags().Bool("renew-ocm", false, "Authorize and replace OCM credentials, then renew while attached")
	join.Flags().String("ocm-url", "", "OCM environment or approved canonical URL (requires --renew-ocm)")
	join.Flags().String("ocm-auth-flow", "", "OCM-only sign-in override: auth-code or device (requires --renew-ocm)")
	addAutoCloseFlags(join)
	deploymentFlags(join, true, false)
	upload := commandLeaf("upload <session-id> <local-file> [remote-path]", "Upload a file to a running session", validateSessionUploadArgs, runSessionUpload)
	upload.Long = "Stream one regular local file as raw bytes through a single ECS Exec/Session Manager session. The receiver verifies the byte count and SHA-256 before installing the file."
	upload.Example = `  rosa-boundary session upload task-123 ./bundle.tar.gz /tmp/bundle.tar.gz`
	upload.Flags().Bool("overwrite", false, "Replace an existing remote file after verifying the upload")
	deploymentFlags(upload, true, false)
	stop := commandLeaf("close [session-id]", "Close a session without closing its investigation", cobra.ArbitraryArgs, func(cmd *cobra.Command, args []string) error {
		stopReason, stopWait, stopYes = flagString(cmd, "reason"), flagBool(cmd, "wait"), flagBool(cmd, "yes")
		if flagBool(cmd, "all") {
			return runStopAllSessions(cmd)
		}
		return runStopSession(cmd, args)
	})
	stop.Aliases = []string{"stop"}
	stop.Long = "Close a session without closing its investigation. You can stop your own session, or ask the service to stop another creator's IDLE session once its timeout has elapsed and no shell is attached. --all targets only your sessions in the selected deployment."
	stop.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if flagBool(cmd, "all") {
			if len(args) != 0 {
				return fmt.Errorf("--all cannot be combined with a session ID")
			}
		} else if err := nonEmptyArgs(1)(cmd, args); err != nil {
			return err
		}
		if !flagBool(cmd, "yes") {
			if err := requireTerminal(); err != nil {
				return fmt.Errorf("--yes is required without a terminal: %w", err)
			}
		}
		_, err := commandOutput(cmd)
		return err
	})
	stop.Flags().String("reason", "Investigation complete", "Audit reason for stopping your own sessions (the service records requester identity for cross-user idle close)")
	stop.Flags().Bool("wait", false, "Wait for STOPPED state")
	stop.Flags().Bool("yes", false, "Skip confirmation")
	stop.Flags().Bool("all", false, "Close all your active sessions in the selected deployment")
	deploymentFlags(stop, true, false)
	credentials := commandGroup("credentials", "Manage credentials in a running session")
	credentials.Aliases = []string{"credential"}
	configure := commandGroup("configure", "Obtain and configure credentials")
	clear := commandGroup("clear", "Remove session credentials")
	configureOCM := commandLeaf("ocm [session-id]", "Obtain fresh OCM access for a session", optionalCredentialSessionID, func(cmd *cobra.Command, args []string) error {
		if flagBool(cmd, "auto-renew") {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			cmd.SetContext(ctx)
		}
		credentialsOCMFlow = flagString(cmd, "auth-flow")
		return runCredentialsConfigureOCM(cmd, args)
	})
	configureOCM.Long = `Obtain fresh OCM access for a session. Without a session ID, discover your RUNNING
sessions and suggest a command without changing credentials.
Add --auto-renew to keep renewing in the foreground, without a shell, until you
press Ctrl+C. Renewal keeps the session's OCM credentials and its Backplane
kubeconfig tokens valid while no shell is attached. Stopping does not clear
credentials or stop the session. The refresh grant stays on this workstation.`
	configureOCM.Flags().Bool("auto-renew", false, "Keep renewing credentials until stopped (no default deadline)")
	configureOCM.Flags().String("ocm-url", "", "OCM environment or approved canonical URL")
	configureOCM.Flags().String("auth-flow", "", "OCM-only override: auth-code or device")
	configureOCM.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if err := optionalCredentialSessionID(cmd, args); err != nil {
			return err
		}
		if flagBool(cmd, "auto-renew") && len(args) == 0 {
			return errors.New("--auto-renew requires a session ID")
		}
		if flow := flagString(cmd, "auth-flow"); cmd.Flags().Changed("auth-flow") && flow != "auth-code" && flow != "device" {
			return fmt.Errorf("invalid --auth-flow %q: use auth-code or device", flow)
		}
		if cmd.Flags().Changed("ocm-url") {
			if _, err := ocmcredentials.ResolveEnvironment(flagString(cmd, "ocm-url")); err != nil {
				return err
			}
		}
		_, err := commandOutput(cmd)
		return err
	})
	deploymentFlags(configureOCM, true, false)
	clearOCM := commandLeaf("ocm [session-id]", "Remove OCM credentials and derived kubeconfig", optionalCredentialSessionID, runCredentialsClearOCM)
	clearOCM.Long = "Remove OCM credentials and derived kubeconfig. Without a session ID, discover your RUNNING sessions and suggest a command without changing credentials."
	deploymentFlags(clearOCM, true, false)
	configure.AddCommand(configureOCM)
	clear.AddCommand(clearOCM)
	credentials.AddCommand(configure, clear)
	exec := buildExecCommand()
	group.AddCommand(start, list, join, exec, upload, stop, credentials)
	return group
}

func flagString(cmd *cobra.Command, name string) string {
	value, _ := cmd.Flags().GetString(name)
	return value
}
func flagBool(cmd *cobra.Command, name string) bool {
	value, _ := cmd.Flags().GetBool(name)
	return value
}
func flagDuration(cmd *cobra.Command, name string) time.Duration {
	value, _ := cmd.Flags().GetDuration(name)
	return value
}
