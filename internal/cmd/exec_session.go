package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

var (
	execContainer string
	// execSessionCommand is replaced in tests to intercept the AWS exec path.
	execSessionCommand = executeNonInteractiveCommand
)

func buildExecCommand() *cobra.Command {
	cmd := commandLeaf("exec <session-id> -- COMMAND [ARG...]", "Execute a non-interactive command in a session", nonEmptyArgs(1), runExecSession)
	cmd.Long = `Execute a command in a Boundary session as the sre user and exit.

This is the non-interactive equivalent of 'session join'. It:
- Waits for the session to be RUNNING
- Runs the command via ECS Exec as the sre user, like the interactive shell
- Captures stdout/stderr to the terminal
- Exits nonzero if the exec transport fails; the command's own exit status
  is not carried back, so scripts must not rely on the rosa-boundary exit code

Arguments after '--' are combined into one command line run by bash -c as
the sre user; standard shell quoting rules apply.

Useful for CI/CD pipelines and automation where you need to run commands
inside a Boundary session without an interactive terminal.`
	cmd.Example = `  # Run a single command
  rosa-boundary session exec abc123 -- ps aux

  # Shell syntax (expansion, pipes, redirections) needs bash -c
  rosa-boundary session exec abc123 -- bash -c 'echo $HOSTNAME | tr a-z A-Z'

  # Run a script from stdin
  rosa-boundary session exec abc123 -- bash -s <<'EOF'
    export VAR=value
    go test ./...
  EOF

  # With profile and timeout
  rosa-boundary --profile stage session exec abc123 --timeout 30m -- \
    bash -c 'cd /tmp/e2e && go test -v ./tests/e2e/...'`

	cmd.Flags().StringVar(&execContainer, "container", "rosa-boundary",
		"Container name to execute command in")
	deploymentFlags(cmd, true, false)

	// Override Args validation to handle the special -- separator
	cmd.Args = commandArgs(func(cmd *cobra.Command, args []string) error {
		if len(args) < 1 {
			return fmt.Errorf("missing required argument <session-id>")
		}
		if len(args) == 1 {
			return fmt.Errorf("no command specified; use: session exec SESSION_ID -- COMMAND [ARG...]")
		}
		_, err := commandOutput(cmd)
		return err
	})

	return cmd
}

func runExecSession(cmd *cobra.Command, args []string) error {
	format, err := commandOutput(cmd)
	if err != nil {
		return err
	}

	sessionID := args[0]

	// Everything after the session ID is the command to execute.
	// Cobra has already removed the first '--' separator from args.
	commandParts := args[1:]
	// The container's SSM exec agent does NOT re-parse the command string
	// with a shell: in container mode it shlex-tokenizes the string and
	// execs argv[0] directly. A joined line like "echo $HOSTNAME" would be
	// exec'd as a single nonexistent program and the exec agent would then
	// hang the session without any error reaching the client. Wrap the
	// command for a real shell, running as sre like the interactive join
	// flow (ECS Exec itself always starts the agent as root).
	command := shellQuoteJoin(execWrapArgs(commandParts))

	authRes := cachedAuthResult
	if authRes == nil {
		return fmt.Errorf("authentication required but not available; select a configured profile and run 'rosa-boundary login' before executing commands")
	}

	clusterName := authRes.Config.ClusterName
	credProvider := awsclient.StaticCredentialsProvider(authRes.Credentials)
	ecsClient := awsclient.NewECSClient(authRes.Config.AWSRegion, clusterName, credProvider)

	output.Status("ECS Cluster: %s", clusterName)
	output.Status("Session:     %s", sessionID)
	output.Status("Command:     %s", command)

	// Execute non-interactively (uses stdin/stdout/stderr instead of TTY)
	if err := execSessionCommand(cmd.Context(), ecsClient, authRes.Config.AWSRegion, authRes.Credentials, sessionID, execContainer, command); err != nil {
		return err
	}

	// Return success result
	if format == "json" {
		return output.JSONTo(cmd.OutOrStdout(), map[string]any{
			"profile":    selectedProfile,
			"session_id": sessionID,
			"status":     "completed",
			"command":    command,
		})
	}
	return nil
}

// executeNonInteractiveCommand runs a command in an ECS Exec session without
// requiring a controlling terminal. This is suitable for CI/CD and automation.
func executeNonInteractiveCommand(ctx context.Context, ecsClient *awsclient.ECSClient, region string, creds *awsclient.TemporaryCredentials, sessionID, container, command string) error {
	// Check task status
	output.Status("Checking session status...")
	task, err := ecsClient.DescribeTask(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("cannot describe session %s; check the session ID, selected profile and ECS cluster with 'rosa-boundary session list --status all': %w", sessionID, err)
	}

	output.Status("Session status: %s", task.Status)

	if task.Status != "RUNNING" {
		output.Status("Waiting for session to reach RUNNING state...")
		if err := ecsClient.WaitForRunning(ctx, sessionID); err != nil {
			return fmt.Errorf("session did not reach RUNNING state; check 'rosa-boundary session list --status all' before retrying: %w", err)
		}
	}

	// Poll until the container's ECS exec agent is RUNNING
	output.Status("Waiting for container exec agent...")
	if err := ecsClient.WaitForExecAgent(ctx, sessionID, container, 30*time.Second); err != nil {
		return fmt.Errorf("session exec agent not ready; check the session status and retry once the agent is ready: %w", err)
	}

	// Start ECS Exec session
	output.Status("\nExecuting command...\n")

	session, err := ecsClient.ExecuteCommand(ctx, sessionID, container, command)
	if err != nil {
		return fmt.Errorf("ECS ExecuteCommand failed; verify the session is RUNNING and ask the deployment operator to check ECS Exec permissions if it persists: %w", err)
	}

	if err := debugf("Session ID: %s", session.SessionID); err != nil {
		output.Warning("could not write debug output: %v", err)
	}

	// Use stdin/stdout/stderr directly instead of opening /dev/tty
	// This allows the command to work in non-interactive environments like CI/CD
	return awsclient.RunSessionManagerPluginWithStreams(ctx, region, session, creds,
		os.Stdin,  // Input from the caller's stdin (can be piped/redirected)
		os.Stdout, // Output captured by caller
		os.Stderr, // Errors captured by caller
	)
}

// execWrapArgs builds the argv the container-side exec agent should run: a
// shell as the sre user evaluating one script token. A single caller word is
// used verbatim as the script — a quoted whole command line such as
// 'echo $HOSTNAME' must reach the shell for evaluation, not arrive as one
// multi-word program name (which the exec agent cannot start, and whose
// failure is never reported to the client, hanging the session). Multiple
// words are quote-joined so the shell re-parses them into exactly the
// caller's words: bash -c 'exit 42' keeps its argument boundaries through
// both the agent's tokenizer and the shell. runuser mirrors the interactive
// join flow (defaultExecCommand): ECS Exec always starts its agent as root,
// and the sre user is the expected identity.
func execWrapArgs(commandParts []string) []string {
	script := commandParts[0]
	if len(commandParts) > 1 {
		script = shellQuoteJoin(commandParts)
	}
	return append([]string{"runuser", "-u", "sre", "--", "bash", "-c"}, script)
}

// shellQuoteJoin rebuilds an argv slice as one POSIX shell command line that
// re-parses into the same words. Elements without shell metacharacters pass
// through unchanged; the rest are single-quoted, the only quoting form that
// treats every other character literally.
func shellQuoteJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if shellSafe(arg) {
			quoted[i] = arg
			continue
		}
		// A single quote cannot appear inside single quotes: close the quote,
		// escape it, and reopen.
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

// shellSafe reports whether arg contains only characters a POSIX shell treats
// literally outside quotes, so it needs no quoting.
func shellSafe(arg string) bool {
	if arg == "" {
		return false
	}
	for _, r := range arg {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("@%_+=:,./-", r):
		default:
			return false
		}
	}
	return true
}
