package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/openshift-online/rosa-boundary/internal/auth"
	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/config"
	ocmcredentials "github.com/openshift-online/rosa-boundary/internal/credentials/ocm"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

const credentialContainer = "rosa-boundary"

var (
	credentialsOCMFlow string
)

type ocmTokenAcquirer interface {
	Acquire(context.Context, ocmcredentials.Flow) (ocmcredentials.Token, error)
}

type ocmCredentialTransfer interface {
	ConfigureAttachment(context.Context, string, *awsclient.ExecuteCommandSession, *awsclient.TemporaryCredentials, func(bool) ([]byte, error)) (bool, error)
	Configure(context.Context, string, *awsclient.ExecuteCommandSession, *awsclient.TemporaryCredentials, []byte) error
	Clear(context.Context, string, *awsclient.ExecuteCommandSession, *awsclient.TemporaryCredentials) error
	Login(context.Context, string, *awsclient.ExecuteCommandSession, *awsclient.TemporaryCredentials) error
}

var newOCMTokenAcquirer = func() ocmTokenAcquirer {
	authenticator := ocmcredentials.NewAuthenticator(output.Status)
	authenticator.Debug = credentialDebugf
	return authenticator
}

var newOCMCredentialTransfer = func() ocmCredentialTransfer {
	transfer := ocmcredentials.NewTransfer()
	transfer.Debug = credentialDebugf
	return transfer
}

// Discovery is deliberately separate from the credential transfer path: an
// omitted ID can only list, never request an OCM token or start ECS Exec.
var listCredentialSessions = func(ctx context.Context, authResult *AuthResult, subject string) ([]awsclient.TaskSummary, error) {
	return newCredentialECSClient(authResult).ListOwnedRunningCredentialTasks(ctx, subject)
}

func optionalCredentialSessionID(_ *cobra.Command, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q (expected at most one <session-id>)", args[1])
	}
	if len(args) == 1 && strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("<session-id> must not be empty")
	}
	return nil
}

func shellArgument(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func validOwnerSubject(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func credentialDeploymentOverrides(authResult *AuthResult) (string, error) {
	_, saved, err := config.ReadSavedProfile(selectedProfile)
	if err != nil {
		return "", fmt.Errorf("read saved profile for credential suggestion: %w", err)
	}
	var flags string
	if joinNeedsOverride(authResult.Config.AWSRegion, saved.AWSRegion, "ROSA_BOUNDARY_AWS_REGION") {
		flags += " --region " + shellArgument(authResult.Config.AWSRegion)
	}
	if joinNeedsOverride(authResult.Config.ClusterName, saved.ClusterName, "ROSA_BOUNDARY_ECS_CLUSTER_NAME") {
		flags += " --ecs-cluster " + shellArgument(authResult.Config.ClusterName)
	}
	return flags, nil
}

func guideCredentialSession(cmd *cobra.Command, action string) error {
	authResult := getAuthResult(cmd)
	subject, err := authenticatedSubject(authResult.IDToken)
	if err != nil {
		return err
	}
	if !validOwnerSubject(subject) {
		return fmt.Errorf("authenticated ID token lacks a valid subject")
	}
	progress := progressFor(cmd.Context())
	progress.phase(2, "Finding eligible sessions")
	tasks, err := listCredentialSessions(cmd.Context(), authResult, subject)
	if err != nil {
		// ECS errors can contain task identifiers; do not disclose unfiltered data.
		return fmt.Errorf("cannot discover RUNNING sessions in profile %q; verify ECS access and the selected deployment, then retry", selectedProfile)
	}
	overrides, err := credentialDeploymentOverrides(authResult)
	if err != nil {
		return err
	}
	eligible := make([]awsclient.TaskSummary, 0)
	for _, task := range tasks {
		owner := task.Tags["oidc_sub"]
		if task.Status == "RUNNING" && task.DesiredStatus != "STOPPED" &&
			task.TaskID != "" && validOwnerSubject(owner) && owner == subject {
			eligible = append(eligible, task)
		}
	}
	progress.pause()
	if len(eligible) == 0 {
		if format, _ := commandOutput(cmd); format == "json" {
			return output.JSONTo(cmd.OutOrStdout(), map[string]any{"profile": selectedProfile, "provider": "ocm", "action": action, "status": "selection_required", "eligible_count": 0, "credentials_changed": false})
		}
		suggestion := fmt.Sprintf("rosa-boundary --profile %s session credentials %s ocm <session-id>%s", shellArgument(selectedProfile), action, overrides)
		if action == "configure" && cmd.Flags().Changed("ocm-url") {
			suggestion += " --ocm-url " + shellArgument(flagString(cmd, "ocm-url"))
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "No eligible RUNNING sessions found in profile %q. Check your session ID and profile, or create a session; then run: %s\n", selectedProfile, suggestion)
		return err
	}
	if len(eligible) > 1 {
		if format, _ := commandOutput(cmd); format == "json" {
			return output.JSONTo(cmd.OutOrStdout(), map[string]any{"profile": selectedProfile, "provider": "ocm", "action": action, "status": "selection_required", "eligible_count": len(eligible), "credentials_changed": false})
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%d eligible RUNNING sessions found in profile %q. Inspect your sessions with rosa-boundary --profile %s session list --status RUNNING%s, then specify the correct session ID explicitly. No credentials were changed.\n", len(eligible), selectedProfile, shellArgument(selectedProfile), overrides)
		return err
	}
	task := eligible[0]
	suggestion := fmt.Sprintf("rosa-boundary --profile %s session credentials %s ocm %s%s", shellArgument(selectedProfile), action, shellArgument(task.TaskID), overrides)
	if cmd.Flags().Changed("use-device-code") {
		suggestion += fmt.Sprintf(" --use-device-code=%t", flagBool(cmd, "use-device-code"))
	}
	if action == "configure" {
		for _, flag := range []string{"ocm-url", "auth-flow"} {
			if cmd.Flags().Changed(flag) {
				suggestion += " --" + flag + " " + shellArgument(flagString(cmd, flag))
			}
		}
	}
	if format, _ := commandOutput(cmd); format == "json" {
		return output.JSONTo(cmd.OutOrStdout(), map[string]any{"profile": selectedProfile, "provider": "ocm", "action": action, "status": "selection_required", "eligible_count": 1, "credentials_changed": false, "session_id": task.TaskID, "cluster_id": task.Tags["cluster_id"], "investigation_id": task.Tags["investigation_id"], "session_status": task.Status, "suggested_command": suggestion})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Session ID: %q\nCluster: %q\nInvestigation: %q\nStatus: %s\nNo credentials were changed. To %s OCM credentials, run:\n  %s\n", task.TaskID, task.Tags["cluster_id"], task.Tags["investigation_id"], task.Status, action, suggestion)
	return err
}

func runCredentialsConfigureOCM(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return guideCredentialSession(cmd, "configure")
	}
	authResult := getAuthResult(cmd)
	environment, err := ocmcredentials.ResolveEnvironment(authResult.Config.OCMURL)
	if err != nil {
		return err
	}
	flow := defaultOCMFlow(authResult.Config.OIDCUseDeviceCode)
	if credentialsOCMFlow != "" || cmd.Flags().Changed("auth-flow") {
		flow, err = parseOCMFlow(credentialsOCMFlow)
		if err != nil {
			return err
		}
	}
	ecsClient := newCredentialECSClient(authResult)
	if flagBool(cmd, "auto-renew") {
		if err := maintainOCMForSession(cmd.Context(), ecsClient, authResult, args[0], ocmSetup{environment: environment, flow: flow}); err != nil {
			return err
		}
		return credentialActionResult(cmd, "configured", args[0], environment.Name)
	}
	if err := configureOCMForSession(cmd.Context(), ecsClient, authResult.Config.AWSRegion, authResult.Credentials, args[0], environment, flow); err != nil {
		return err
	}
	progressFor(cmd.Context()).pause()
	remindBackplaneLogin(cmd.Context(), ecsClient, args[0])
	return credentialActionResult(cmd, "configured", args[0], environment.Name)
}

// maintainOCMForSession configures OCM once, then keeps renewing it in the
// foreground until the context is canceled. It reuses the attached-shell
// renewal worker but needs no shell, so credentials (and the Backplane contexts
// the helper refreshes with them) stay valid while no shell is attached. The
// refresh grant stays on this workstation.
func maintainOCMForSession(ctx context.Context, ecs *awsclient.ECSClient, authResult *AuthResult, sessionID string, setup ocmSetup) error {
	progress := progressFor(ctx)
	progress.phase(1, "Checking session readiness")
	if err := prepareCredentialSession(ctx, ecs, sessionID); err != nil {
		return err
	}
	cfg := authResult.Config
	a := newAttachmentOCMAuth()
	progress.phase(2, "Waiting for OCM authorization")
	token, grant, err := acquireOCM(ctx, setup.environment, setup.flow, a)
	if err != nil {
		return err
	}
	// Approval can outlast task readiness. Check the target again before upload.
	if err := prepareCredentialSession(ctx, ecs, sessionID); err != nil {
		grant.Release()
		return err
	}
	authorization := newRenewalAWS(cfg, authResult.Credentials, cfg.SRERoleARN, "rosa-boundary-session", authResult.IDToken, auth.Options{UseDeviceCode: cfg.OIDCUseDeviceCode})
	progress.phase(3, "Installing OCM credentials")
	renewal, err := installAttachmentOCM(ctx, ecs, cfg.AWSRegion, authResult.Credentials, cfg.ClusterName, sessionID, setup, token, grant, a, authorization)
	if err != nil {
		return err
	}
	if renewal == nil {
		return errors.New("OCM access was configured once, but renewal could not be scheduled")
	}
	progress.pause()
	remindBackplaneLogin(ctx, ecs, sessionID)
	output.Status("Keeping OCM credentials refreshed for session %s; press Ctrl+C to stop renewal", sessionID)
	if err := renewal.runUntilStopped(ctx, time.Now, waitRenewal); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("OCM renewal stopped: %w; to configure fresh credentials once, run: %s", err, renewal.fallback)
	}
	return nil
}

func runCredentialsClearOCM(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return guideCredentialSession(cmd, "clear")
	}
	authResult := getAuthResult(cmd)
	ecsClient := newCredentialECSClient(authResult)
	progress := progressFor(cmd.Context())
	progress.phase(1, "Checking session readiness")
	if err := prepareCredentialSession(cmd.Context(), ecsClient, args[0]); err != nil {
		return err
	}
	if err := credentialDebugf("Requesting static OCM clear command through ECS Exec"); err != nil {
		return fmt.Errorf("debug output failed: %w", err)
	}
	session, err := ecsClient.ExecuteCommand(cmd.Context(), args[0], credentialContainer, ocmcredentials.ClearCommand)
	if err != nil {
		return fmt.Errorf("could not start OCM credential clear session; check that the Boundary session and its Exec agent are running, then retry or stop the session to remove task-scoped credentials: %w", err)
	}
	if err := credentialDebugf("ECS Exec clear session established: %s", session.SessionID); err != nil {
		return fmt.Errorf("debug output failed: %w", err)
	}
	progress.phase(3, "Clearing OCM credentials")
	if err := newOCMCredentialTransfer().Clear(cmd.Context(), authResult.Config.AWSRegion, session, authResult.Credentials); err != nil {
		return fmt.Errorf("could not clear OCM credentials; retry on the running session or stop the session to remove task-scoped credentials: %w", err)
	}
	output.Status("Cleared OCM credentials from session %s", args[0])
	progress.pause()
	return credentialActionResult(cmd, "cleared", args[0], "")
}

// credentialActionResult is called only after a successful credential transfer.
func credentialActionResult(cmd *cobra.Command, action, sessionID, environment string) error {
	if format, _ := commandOutput(cmd); format == "json" {
		result := map[string]any{"profile": selectedProfile, "provider": "ocm", "action": action, "session_id": sessionID}
		if environment != "" {
			result["environment"] = environment
		}
		return output.JSONTo(cmd.OutOrStdout(), result)
	}
	return nil
}

func newCredentialECSClient(authResult *AuthResult) *awsclient.ECSClient {
	provider := awsclient.StaticCredentialsProvider(authResult.Credentials)
	return awsclient.NewECSClient(authResult.Config.AWSRegion, authResult.Config.ClusterName, provider)
}

func configureOCMForSession(ctx context.Context, ecsClient *awsclient.ECSClient, region string, credentials *awsclient.TemporaryCredentials, sessionID string, environment ocmcredentials.Environment, flow ocmcredentials.Flow) error {
	progress := progressFor(ctx)
	progress.phase(1, "Checking session readiness")
	if err := prepareCredentialSession(ctx, ecsClient, sessionID); err != nil {
		return err
	}
	progress.phase(2, "Waiting for OCM authorization")
	token, err := acquireOCMToken(ctx, environment, flow)
	if err != nil {
		return err
	}
	progress.phase(3, "Installing OCM credentials")
	return uploadOCMToken(ctx, ecsClient, region, credentials, sessionID, environment, token)
}

// configureOCMWithPendingToken uploads a token whose authorization was started
// while the task was still launching. A token that expired, or is about to,
// during a slow launch is replaced by a fresh authorization.
func configureOCMWithPendingToken(ctx context.Context, ecsClient *awsclient.ECSClient, region string, credentials *awsclient.TemporaryCredentials, clusterName, sessionID string, setup ocmSetup, pending *pendingOCMToken, authorization *renewalAWS) (*ocmRenewal, error) {
	if err := prepareCredentialSession(ctx, ecsClient, sessionID); err != nil {
		return nil, err
	}
	token, grant, err := pending.Take(ctx)
	if err != nil {
		return nil, err
	}
	if ocmTokenNearExpiry(token, time.Now()) {
		grant.Release()
		output.Status("OCM access token is too close to expiry after session startup; requesting another")
		token, grant, err = acquireOCM(ctx, setup.environment, setup.flow, pending.authenticator)
		if err != nil {
			return nil, err
		}
	}
	return installAttachmentOCM(ctx, ecsClient, region, credentials, clusterName, sessionID, setup, token, grant, pending.authenticator, authorization)
}

// ocmTokenMinimumRemaining is the least useful lifetime worth uploading.
const ocmTokenMinimumRemaining = 2 * time.Minute

func ocmTokenNearExpiry(token ocmcredentials.Token, now time.Time) bool {
	return !token.Expiry.IsZero() && token.Expiry.Sub(now) < ocmTokenMinimumRemaining
}

// pendingOCMToken is an OCM authorization running alongside task startup.
type pendingOCMToken struct {
	cancel        context.CancelFunc
	done          chan struct{}
	token         ocmcredentials.Token
	err           error
	grant         *ocmcredentials.AttachmentGrant
	authenticator attachmentOCMAuth
}

// startOCMTokenAcquisition begins the interactive OCM authorization without
// blocking, so the human approval overlaps the wait for the task to start.
// Callers must call Discard on every path.
func startOCMTokenAcquisition(ctx context.Context, environment ocmcredentials.Environment, flow ocmcredentials.Flow, authenticator attachmentOCMAuth) *pendingOCMToken {
	ctx, cancel := context.WithCancel(ctx)
	pending := &pendingOCMToken{cancel: cancel, done: make(chan struct{}), authenticator: authenticator}
	go func() {
		defer close(pending.done)
		pending.token, pending.grant, pending.err = acquireOCM(ctx, environment, flow, authenticator)
	}()
	return pending
}

// Take waits for authorization and transfers ownership of the token and grant.
func (p *pendingOCMToken) Take(ctx context.Context) (ocmcredentials.Token, *ocmcredentials.AttachmentGrant, error) {
	select {
	case <-p.done:
	case <-ctx.Done():
		return ocmcredentials.Token{}, nil, ctx.Err()
	}
	token, grant := p.token, p.grant
	p.token, p.grant = ocmcredentials.Token{}, nil
	return token, grant, p.err
}

// Discard stops an unfinished authorization and drops any unused token.
func (p *pendingOCMToken) Discard() {
	p.cancel()
	<-p.done
	p.token.AccessToken = ""
	p.grant.Release()
	p.grant = nil
}

func acquireOCMToken(ctx context.Context, environment ocmcredentials.Environment, flow ocmcredentials.Flow) (ocmcredentials.Token, error) {
	token, _, err := acquireOCM(ctx, environment, flow, nil)
	return token, err
}

func acquireOCM(ctx context.Context, environment ocmcredentials.Environment, flow ocmcredentials.Flow, authenticator attachmentOCMAuth) (ocmcredentials.Token, *ocmcredentials.AttachmentGrant, error) {
	output.Status("Requesting a fresh OCM access token for %s...", environment.Name)
	var token ocmcredentials.Token
	var grant *ocmcredentials.AttachmentGrant
	var err error
	if authenticator != nil {
		token, grant, err = authenticator.AcquireForAttachment(ctx, flow)
	} else {
		token, err = newOCMTokenAcquirer().Acquire(ctx, flow)
	}
	if err != nil {
		grant.Release()
		return ocmcredentials.Token{}, nil, fmt.Errorf("OCM authentication failed; verify the selected OCM environment and complete the requested approval before retrying: %w", err)
	}
	if token.Expiry.IsZero() {
		output.Status("Fresh OCM access token acquired; server supplied no expiry")
	} else {
		output.Status("Fresh OCM access token acquired; expires at %s", token.Expiry.Format(time.RFC3339))
	}
	return token, grant, nil
}

// uploadOCMToken requires prepareCredentialSession to have succeeded first.
func uploadOCMToken(ctx context.Context, ecsClient *awsclient.ECSClient, region string, credentials *awsclient.TemporaryCredentials, sessionID string, environment ocmcredentials.Environment, token ocmcredentials.Token) error {
	_, err := transferOCMToken(ctx, ecsClient, region, credentials, sessionID, environment, token, "", "")
	return err
}

// transferOCMToken uses the same bounded, access-token-only stream for all uploads.
func transferOCMToken(ctx context.Context, ecsClient *awsclient.ECSClient, region string, credentials *awsclient.TemporaryCredentials, sessionID string, environment ocmcredentials.Environment, token ocmcredentials.Token, generation, expected string) (bool, error) {
	command := ocmcredentials.ConfigureCommand
	if expected != "" {
		command = ocmcredentials.RenewCommand
	} else {
		output.Status("Uploading OCM access token to session %s...", sessionID)
	}
	if err := credentialDebugf("Requesting static OCM helper command through ECS Exec"); err != nil {
		return false, fmt.Errorf("debug output failed: %w", err)
	}
	session, err := ecsClient.ExecuteCommand(ctx, sessionID, credentialContainer, command)
	if err != nil {
		return false, fmt.Errorf("could not start OCM credential configure session; check that the Boundary session and its Exec agent are running, then retry: %w", err)
	}
	if err := credentialDebugf("ECS Exec configure session established: %s", session.SessionID); err != nil {
		return false, fmt.Errorf("debug output failed: %w", err)
	}
	transfer := newOCMCredentialTransfer()
	installedGeneration := false
	if generation != "" && expected == "" {
		installedGeneration, err = transfer.ConfigureAttachment(ctx, region, session, credentials, func(supported bool) ([]byte, error) {
			if !supported {
				return ocmcredentials.MarshalRequest(token.AccessToken, environment)
			}
			return ocmcredentials.MarshalAttachmentRequest(token.AccessToken, environment, generation, "")
		})
	} else {
		request, marshalErr := ocmcredentials.MarshalAttachmentRequest(token.AccessToken, environment, generation, expected)
		if marshalErr != nil {
			return false, marshalErr
		}
		defer clear(request)
		err = transfer.Configure(ctx, region, session, credentials, request)
	}
	if err != nil {
		return false, fmt.Errorf("could not configure OCM credentials; verify the session is running, then retry with a fresh OCM approval: %w", err)
	}

	if expected != "" {
		return true, nil
	}
	if token.Expiry.IsZero() {
		output.Status("Configured OCM credentials for session %s (%s)", sessionID, environment.Name)
	} else {
		output.Status("Configured OCM credentials for session %s (%s); expires at %s", sessionID, environment.Name, token.Expiry.Format(time.RFC3339))
	}
	return installedGeneration, nil
}

func prepareCredentialSession(ctx context.Context, ecsClient *awsclient.ECSClient, sessionID string) error {
	if err := credentialDebugf("Checking access to session %s", sessionID); err != nil {
		return fmt.Errorf("debug output failed: %w", err)
	}
	task, err := ecsClient.DescribeTask(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("cannot access session %s; verify the ID and selected profile with 'rosa-boundary session list --status all': %w", sessionID, err)
	}
	if task.Status != "RUNNING" {
		return fmt.Errorf("session %s is not RUNNING (status: %s); configure or clear credentials on a running session", sessionID, task.Status)
	}
	if err := credentialDebugf("Session %s is RUNNING; waiting for ECS Exec agent", sessionID); err != nil {
		return fmt.Errorf("debug output failed: %w", err)
	}
	if err := ecsClient.WaitForExecAgent(ctx, sessionID, credentialContainer, 30*time.Second); err != nil {
		return fmt.Errorf("session %s exec agent is not ready; check the session status and retry when the agent is ready: %w", sessionID, err)
	}
	if err := credentialDebugf("Session %s ECS Exec agent is ready", sessionID); err != nil {
		return fmt.Errorf("debug output failed: %w", err)
	}
	return nil
}

func credentialDebugf(format string, args ...any) error {
	return output.Debug(format, args...)
}

func parseOCMFlow(value string) (ocmcredentials.Flow, error) {
	flow := ocmcredentials.Flow(value)
	if flow != ocmcredentials.FlowAuthCode && flow != ocmcredentials.FlowDevice {
		return "", fmt.Errorf("unsupported OCM authentication flow %q; use auth-code or device", value)
	}
	return flow, nil
}

func defaultOCMFlow(device bool) ocmcredentials.Flow {
	if device {
		return ocmcredentials.FlowDevice
	}
	return ocmcredentials.FlowAuthCode
}

// backplaneLoginFollowUp is the sentence appended to guidance for flows that
// install OCM credentials without logging in to Backplane: the login only runs
// during `session create` once OCM is configured. It is empty when the cluster
// ID could not be used on a command line.
func backplaneLoginFollowUp(clusterID string) string {
	if _, err := ocmcredentials.BackplaneLoginCommand(clusterID); err != nil {
		return ""
	}
	return "; once OCM is configured, log in to Backplane inside the session with: ocm backplane login -- " + shellArgument(clusterID)
}

// remindBackplaneLogin tells the user how to log in after a command that
// installs OCM credentials but, unlike session create, does not log in. It uses
// the task's cluster_id tag and stays silent when the tag is not available.
func remindBackplaneLogin(ctx context.Context, ecsClient *awsclient.ECSClient, sessionID string) {
	task, err := ecsClient.DescribeTask(ctx, sessionID)
	if err != nil {
		return
	}
	if hint := backplaneLoginFollowUp(task.Tags["cluster_id"]); hint != "" {
		output.Status("This does not log in to Backplane%s", strings.TrimPrefix(hint, "; once OCM is configured,"))
	}
}

// initializeBackplaneLogin runs the fixed helper login inside the task. The
// cluster ID is not secret and is quoted, not validated; Backplane decides
// whether it is valid and its last output lines are shown on failure.
func initializeBackplaneLogin(ctx context.Context, ecsClient *awsclient.ECSClient, region string, credentials *awsclient.TemporaryCredentials, sessionID, clusterID string) error {
	command, err := ocmcredentials.BackplaneLoginCommand(clusterID)
	if err != nil {
		return err
	}
	session, err := ecsClient.ExecuteCommand(ctx, sessionID, credentialContainer, command)
	if err != nil {
		return fmt.Errorf("could not start Backplane login session: %w", err)
	}
	if err := newOCMCredentialTransfer().Login(ctx, region, session, credentials); err != nil {
		var helperErr *ocmcredentials.HelperMessageError
		if errors.As(err, &helperErr) {
			return fmt.Errorf("backplane login for cluster %q failed; Backplane said: %s", clusterID, helperErr.Message)
		}
		return fmt.Errorf("backplane login for cluster %q did not complete (no message from Backplane; access may be missing or Backplane unreachable from the task): %w", clusterID, err)
	}
	output.Status("Initialized Backplane login for cluster %s", clusterID)
	return nil
}
