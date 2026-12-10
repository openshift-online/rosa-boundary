package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/lambda"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

// One shared post-attachment policy for both attached paths — session create
// and session join. Disconnecting still does not close an investigation by
// itself: either the SRE answers the prompt, or they asked for --auto-close
// before attaching, and in both cases the close service revalidates who may
// close before anything is sealed.

var (
	autoCloseRequested bool
	autoCloseStopAll   bool
)

// closeServiceFactory builds the close service when one is actually needed.
// It is deliberately called late: a session may run for hours, and the close
// service validates the ID token's expiry, so a token minted before the shell
// started would be rejected after a long session.
type closeServiceFactory func(context.Context) (closeService, error)

const autoCloseWithdrawalTimeout = 15 * time.Second

// sessionCloseTarget identifies what a close request would act on. The
// investigation is taken from the service's own task tags, not from whatever
// the user typed on the command line.
type sessionCloseTarget struct {
	ClusterID       string
	InvestigationID string
	SessionID       string
	AccessPointID   string
	CreatorSubject  string
}

func (t sessionCloseTarget) valid() bool {
	return t.ClusterID != "" && t.InvestigationID != "" && t.SessionID != ""
}

// resolveSessionCloseTarget reads the investigation identity recorded on the
// task by the service that launched it.
func resolveSessionCloseTarget(ctx context.Context, ecsClient *awsclient.ECSClient, sessionID string) (sessionCloseTarget, error) {
	task, err := ecsClient.DescribeTask(ctx, sessionID)
	if err != nil {
		return sessionCloseTarget{}, fmt.Errorf("cannot identify the investigation for session %s: %w", sessionID, err)
	}
	target := sessionCloseTarget{
		ClusterID:       task.Tags["cluster_id"],
		InvestigationID: task.Tags["investigation_id"],
		SessionID:       sessionID,
		AccessPointID:   task.Tags["access_point_id"],
		CreatorSubject:  task.Tags["oidc_sub"],
	}
	if !target.valid() {
		return sessionCloseTarget{}, fmt.Errorf("session %s has no investigation identity tags; close cannot be requested for it", sessionID)
	}
	return target, nil
}

// requireOpenForJoin is a best-effort admission check, not an ECS authorization fence.
func requireOpenForJoin(ctx context.Context, service closeService, target sessionCloseTarget) error {
	status, err := service.client.CloseStatus(ctx, service.idToken, lambda.CloseActionRequest{
		ClusterID: target.ClusterID, InvestigationID: target.InvestigationID,
	})
	if err != nil {
		return fmt.Errorf("cannot verify close status for %s/%s; session was not joined: %w", target.ClusterID, target.InvestigationID, err)
	}
	if status == nil || status.ClusterID != target.ClusterID || status.InvestigationID != target.InvestigationID {
		return fmt.Errorf("no matching close status for %s/%s; session was not joined", target.ClusterID, target.InvestigationID)
	}
	if status.Status != lambda.CloseStatusNone || status.OpenRequests != 0 || status.Seal != "none" || !status.AccessPointPresent {
		return fmt.Errorf("investigation %s/%s is not open for join (close status: %s, seal: %s)", target.ClusterID, target.InvestigationID, status.Status, status.Seal)
	}
	if target.AccessPointID == "" || target.AccessPointID != status.JoinAccessPointID {
		return fmt.Errorf("session %s does not identify a matching open workspace; session was not joined", target.SessionID)
	}
	return nil
}

func autoCloseStopScope() string {
	if autoCloseStopAll {
		return lambda.StopScopeInvestigation
	}
	return lambda.StopScopeSessionTask
}

// registerAutoCloseIntent persists the intent before the CLI attaches, so a
// crashed or disconnected CLI still leaves a record the reaper can act on once
// the task stops. A persistence failure fails the requested setup rather than
// attaching without the promised intent.
func registerAutoCloseIntent(ctx context.Context, service closeService, target sessionCloseTarget) error {
	if service.client == nil {
		return fmt.Errorf("--auto-close needs the close service; set lambda_function_name and invoker_role_arn in the selected profile")
	}
	req := lambda.CloseActionRequest{
		ClusterID:       target.ClusterID,
		InvestigationID: target.InvestigationID,
		TaskID:          target.SessionID,
		StopScope:       autoCloseStopScope(),
	}
	if _, err := service.client.RegisterAutoClose(ctx, service.idToken, req); err != nil {
		return fmt.Errorf("--auto-close intent could not be recorded for %s/%s, so no session was attached: %w", target.ClusterID, target.InvestigationID, err)
	}
	output.Status("Auto-close intent recorded for %s/%s (stop scope: %s).", target.ClusterID, target.InvestigationID, autoCloseStopScope())
	return nil
}

// withdrawAutoCloseIntent removes an intent whose session never attached. The
// SRE asked to close when their session ended; a session that never began is
// not that, and the reaper would otherwise act on it once the task stops.
func withdrawAutoCloseIntent(ctx context.Context, service closeService, target sessionCloseTarget, newService closeServiceFactory) {
	if service.client == nil {
		return
	}
	// A canceled attachment still needs cleanup. Share one deadline between
	// reauthorization and withdrawal so neither can block the exit indefinitely.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), autoCloseWithdrawalTimeout)
	defer cancel()
	service, err := service.refreshIfExpired(cleanupCtx, newService)
	if err == nil {
		_, err = service.client.CancelAutoClose(cleanupCtx, service.idToken, lambda.CloseActionRequest{
			ClusterID:       target.ClusterID,
			InvestigationID: target.InvestigationID,
			TaskID:          target.SessionID,
		})
	}
	if err != nil {
		output.Warning("the auto-close intent for %s/%s could not be withdrawn after the session failed to attach; the intent for session %s may still take effect when its task stops: %v",
			target.ClusterID, target.InvestigationID, target.SessionID, err)
	}
}

// sessionClosePrompt is replaceable by tests that must not open a terminal.
var sessionClosePrompt = promptForClose

// promptForClose asks whether to request close after a normal exit. The
// default is to leave the investigation open: a disconnect is not a decision.
// It prompts on the controlling terminal, which the interactive session has
// already released, and never prompts without one.
func promptForClose(target sessionCloseTarget) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	fd := int(tty.Fd())
	if !terminalIsTerminal(fd) {
		return false
	}
	answer, err := readCloseAnswer(fd, tty, closePromptText(target))
	if err != nil {
		// No answer means no close, but a prompt that broke is worth saying:
		// otherwise it looks exactly like an SRE who answered No.
		if !errors.Is(err, io.EOF) {
			output.Warning("the close prompt for %s/%s could not be answered: %v",
				target.ClusterID, target.InvestigationID, err)
		}
		return false
	}
	return closeAnswerRequestsClose(answer)
}

// closePromptText is the single question asked after a disconnect. It carries
// no leading newline: the caller writes the separating line in the form the
// terminal mode needs.
func closePromptText(target sessionCloseTarget) string {
	return fmt.Sprintf("You disconnected. Close investigation %s/%s? This lets Boundary stop this session, but not other sessions. [y/N]: ",
		target.ClusterID, target.InvestigationID)
}

// readCloseAnswer asks the question and reads the answer with line editing.
// Reading the line as the kernel delivers it would turn "N", Backspace, "y"
// into "N\x7fy" and silently leave the investigation open against the SRE's
// correction, so this drives term.Terminal in raw mode and applies the editing
// keys itself.
//
// This does not duplicate the restore around the interactive session: that
// restore can be skipped or fail, and the prompt also runs for sessions that
// never reached the plugin, so the close decision does not depend on the state
// the terminal was left in.
func readCloseAnswer(fd int, tty io.ReadWriter, prompt string) (string, error) {
	state, err := terminalMakeRaw(fd)
	if err != nil {
		// Raw mode is what line editing needs. Without it, still ask, and read
		// the line as the terminal delivers it.
		output.Warning("the close prompt has no line editing: %v", err)
		return readPlainLine(tty, "\n"+prompt)
	}
	restore := restoreTerminalFunc(fd, state)
	defer restore()
	// A raw terminal does not translate LF to CRLF, and term.Terminal tracks
	// the cursor column itself, so the separating line is written before the
	// prompt the terminal owns.
	if _, err := io.WriteString(tty, "\r\n"); err != nil {
		return "", err
	}
	// A size that cannot be read comes back as 0x0, which leaves term.Terminal
	// on its own default.
	width, height, _ := term.GetSize(fd)
	return readEditedLine(tty, prompt, width, height)
}

// readEditedLine reads one line through term.Terminal, which applies Backspace
// and cursor movement to the line instead of passing them through as input.
//
// term.Terminal wraps its own output at the size it believes in, defaulting to
// 80x24. The close question is longer than that, so the real size is given to
// it when it is known; a zero width or height means it is not.
func readEditedLine(tty io.ReadWriter, prompt string, width, height int) (string, error) {
	terminal := term.NewTerminal(tty, prompt)
	if width > 0 && height > 0 {
		if err := terminal.SetSize(width, height); err != nil {
			output.Warning("could not fit the close prompt to the terminal: %v", err)
		}
	}
	return terminal.ReadLine()
}

// readPlainLine reads one line without line editing, for a terminal that
// cannot be put into raw mode.
func readPlainLine(tty io.ReadWriter, prompt string) (string, error) {
	if _, err := io.WriteString(tty, prompt); err != nil {
		return "", err
	}
	return scanLine(bufio.NewScanner(tty))
}

// closeAnswerRequestsClose keeps the default on No: only an explicit "y"
// requests a close, and every other answer leaves the investigation open.
func closeAnswerRequestsClose(answer string) bool {
	return strings.EqualFold(strings.TrimSpace(answer), "y")
}

// sessionCloseOutcome reports what the hook did, for the command's result.
type sessionCloseOutcome struct {
	Requested    bool
	RequestToken string
	Status       string
	Trigger      string
	Note         string
}

// afterAttachedSession runs the shared post-attachment policy.
//
// It is only reached after a normal interactive exit: a failed attachment, a
// cancelled command, a timeout or a lost connection returns earlier and
// preserves its own result. Nothing here closes anything directly; it records
// a request the close service must still authorize.
// Resolve fresh close-service credentials after attachment, which may have
// lasted longer than the credentials used for join admission.
func afterAttachedSession(ctx context.Context, newService closeServiceFactory, resolveTarget func() (sessionCloseTarget, error), jsonOutput bool) sessionCloseOutcome {
	trigger := lambda.TriggerSessionExitPrompt
	scope := lambda.StopScopeSessionTask
	if autoCloseRequested {
		trigger = lambda.TriggerAutoClose
		scope = autoCloseStopScope()
	} else if jsonOutput {
		// Never prompt when the result is machine-readable.
		return sessionCloseOutcome{}
	}
	target, err := resolveTarget()
	if err != nil || !target.valid() {
		return sessionCloseOutcome{Note: "investigation identity unavailable; no close was requested"}
	}
	if !autoCloseRequested {
		// Default to leaving the investigation open: a disconnect is not a
		// decision, and there may be no terminal to answer on.
		if !sessionClosePrompt(target) {
			return sessionCloseOutcome{}
		}
	}
	progressFor(ctx).phase(4, "Requesting investigation close")
	service, serviceErr := newService(ctx)
	if serviceErr != nil {
		output.Warning("close was not requested for %s/%s: the close service is unavailable (%v)",
			target.ClusterID, target.InvestigationID, serviceErr)
		return sessionCloseOutcome{Note: "the close service is unavailable"}
	}
	if service.client == nil {
		output.Warning("close was not requested for %s/%s: this profile has no close service configured",
			target.ClusterID, target.InvestigationID)
		return sessionCloseOutcome{Note: "the close service is not configured"}
	}
	stopTasks := []string{target.SessionID}
	if scope == lambda.StopScopeInvestigation {
		stopTasks = nil
	}
	accepted, requestErr := service.client.RequestClose(ctx, service.idToken, lambda.CloseActionRequest{
		ClusterID:       target.ClusterID,
		InvestigationID: target.InvestigationID,
		StopScope:       scope,
		StopTaskIDs:     stopTasks,
		Trigger:         trigger,
	})
	if requestErr != nil {
		// The session itself succeeded; say exactly what is unresolved rather
		// than turning a close failure into a session failure.
		note := closeRequestFailure(target.ClusterID, target.InvestigationID, requestErr).Error()
		output.Warning("%s", note)
		return sessionCloseOutcome{Note: note}
	}
	output.Status("Close request recorded for %s/%s. Boundary will wait for all sessions to stop and verify the backup before closing the investigation.\nRequest ID: %s",
		target.ClusterID, target.InvestigationID, accepted.RequestToken)
	return sessionCloseOutcome{
		Requested:    true,
		RequestToken: accepted.RequestToken,
		Status:       accepted.Status,
		Trigger:      trigger,
	}
}

// applyCloseOutcome adds the hook's result to a command's JSON summary.
func applyCloseOutcome(summary map[string]any, outcome sessionCloseOutcome) map[string]any {
	summary["close_requested"] = outcome.Requested
	if outcome.RequestToken != "" {
		summary["close_request_token"] = outcome.RequestToken
		summary["close_status"] = outcome.Status
		summary["close_trigger"] = outcome.Trigger
	}
	if outcome.Note != "" {
		summary["close_note"] = outcome.Note
	}
	// A recorded request is not a completed close.
	summary["investigation_closed"] = false
	return summary
}
