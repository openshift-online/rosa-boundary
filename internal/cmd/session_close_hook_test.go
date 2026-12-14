package cmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/lambda"
)

func TestOnlyCreatorMayJoin(t *testing.T) {
	token := credentialGuidanceToken("user-1")
	for _, tc := range []struct {
		token, creator string
		ok             bool
	}{
		{token, "user-1", true}, {token, "other", false}, {token, "", false}, {"", "", false},
	} {
		if err := requireSessionCreator(tc.token, tc.creator); (err == nil) != tc.ok {
			t.Errorf("creator %q: %v", tc.creator, err)
		}
	}
}

func TestJoinOwnershipUsesSubjectNotABACOrDisplayIdentity(t *testing.T) {
	const owner = "employee-sub-a"
	const ownerUUID = "90679787-35ba-4f42-b620-b8f793f9173c"
	const displayName = "shared-name"
	for _, tc := range []struct {
		name, subject, uuid, creator string
		allow                        bool
	}{
		{"owner", owner, ownerUUID, owner, true},
		{"other user with same display name", "employee-sub-b", "d3af45ad-585e-4ad6-b098-962eca362617", owner, false},
		{"UUID is not the creator subject", owner, ownerUUID, ownerUUID, false},
		{"display name is not the creator subject", owner, ownerUUID, displayName, false},
		// This local ownership check is not the service's UUID ABAC check.
		{"owner without UUID", owner, "", owner, true},
		{"no subject", "", ownerUUID, ownerUUID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			principalTags := `{}`
			if tc.uuid != "" {
				principalTags = fmt.Sprintf(`{"uuid":[%q]}`, tc.uuid)
			}
			claims := fmt.Sprintf(`{"sub":%q,"preferred_username":%q,"https://aws.amazon.com/tags":{"principal_tags":%s}}`, tc.subject, displayName, principalTags)
			token := "header." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"
			if err := requireSessionCreator(token, tc.creator); (err == nil) != tc.allow {
				t.Fatalf("requireSessionCreator: got error %v, want allowed=%t", err, tc.allow)
			}
		})
	}
}

func hookTarget() sessionCloseTarget {
	return sessionCloseTarget{ClusterID: "cluster", InvestigationID: "inv", SessionID: "task-1", AccessPointID: "fsap-1"}
}

func resolvesTo(target sessionCloseTarget) func() (sessionCloseTarget, error) {
	return func() (sessionCloseTarget, error) { return target, nil }
}

func withHookState(t *testing.T, auto, stopAll bool, answer bool) *fakeCloseService {
	t.Helper()
	previousAuto, previousAll, previousPrompt := autoCloseRequested, autoCloseStopAll, sessionClosePrompt
	t.Cleanup(func() {
		autoCloseRequested, autoCloseStopAll, sessionClosePrompt = previousAuto, previousAll, previousPrompt
	})
	autoCloseRequested, autoCloseStopAll = auto, stopAll
	sessionClosePrompt = func(sessionCloseTarget) bool { return answer }
	return &fakeCloseService{accept: &lambda.CloseActionResponse{
		RequestToken: "token-1", Status: lambda.CloseStatusAccepted,
	}}
}

func TestJoinRequiresOpenInvestigation(t *testing.T) {
	target := hookTarget()
	open := lambda.CloseStatusResponse{ClusterID: target.ClusterID, InvestigationID: target.InvestigationID, Status: lambda.CloseStatusNone, Seal: "none", AccessPointPresent: true, JoinAccessPointID: target.AccessPointID}
	for _, tc := range []struct {
		name   string
		change func(*lambda.CloseStatusResponse)
	}{
		{"open", func(*lambda.CloseStatusResponse) {}},
		{"accepted", func(s *lambda.CloseStatusResponse) { s.Status = lambda.CloseStatusAccepted }},
		{"completed", func(s *lambda.CloseStatusResponse) { s.Status = lambda.CloseStatusCompleted }},
		{"unknown", func(s *lambda.CloseStatusResponse) { s.Status = lambda.CloseStatusUnknown }},
		{"queued", func(s *lambda.CloseStatusResponse) { s.OpenRequests = 1 }},
		{"manual seal", func(s *lambda.CloseStatusResponse) { s.Seal = "legacy" }},
		{"old service", func(s *lambda.CloseStatusResponse) { s.JoinAccessPointID = "" }},
		{"replacement AP", func(s *lambda.CloseStatusResponse) { s.JoinAccessPointID = "fsap-2" }},
		{"missing AP", func(s *lambda.CloseStatusResponse) { s.AccessPointPresent = false }},
		{"wrong investigation", func(s *lambda.CloseStatusResponse) { s.InvestigationID = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open
			tc.change(&s)
			f := &fakeCloseService{statuses: []*lambda.CloseStatusResponse{&s}}
			err := requireOpenForJoin(context.Background(), f.service(), target)
			if (err == nil) != (tc.name == "open") {
				t.Fatalf("join admission: %v", err)
			}
		})
	}
	f := &fakeCloseService{statusErr: errors.New("status unavailable")}
	if err := requireOpenForJoin(context.Background(), f.service(), target); err == nil {
		t.Fatal("joined without status")
	}
}

func runHook(service *fakeCloseService, jsonOutput bool) sessionCloseOutcome {
	return afterAttachedSession(context.Background(),
		func(context.Context) (closeService, error) { return service.service(), nil },
		resolvesTo(hookTarget()), jsonOutput)
}

// Leaving a shell is not a decision to close: the prompt defaults to no.
func TestExitPromptDefaultsToLeavingTheInvestigationOpen(t *testing.T) {
	service := withHookState(t, false, false, false)
	outcome := runHook(service, false)
	if outcome.Requested || len(service.requests) != 0 {
		t.Fatalf("declining the prompt requested a close: %+v", outcome)
	}
}

func TestExitPromptAcceptedRequestsCloseOfOnlyThisSession(t *testing.T) {
	service := withHookState(t, false, false, true)
	outcome := runHook(service, false)
	if !outcome.Requested || outcome.RequestToken != "token-1" {
		t.Fatalf("accepted prompt did not record a request: %+v", outcome)
	}
	if len(service.requests) != 1 {
		t.Fatalf("unexpected requests: %+v", service.requests)
	}
	req := service.requests[0]
	if req.Trigger != lambda.TriggerSessionExitPrompt || req.StopScope != lambda.StopScopeSessionTask {
		t.Fatalf("unexpected request shape: %+v", req)
	}
	if !slices.Equal(req.StopTaskIDs, []string{"task-1"}) {
		t.Fatalf("exit consent must name only this session's task: %v", req.StopTaskIDs)
	}
}

// Machine-readable output has nobody to answer a prompt, so nothing is asked
// and nothing is closed.
func TestNoPromptForMachineReadableOutput(t *testing.T) {
	service := withHookState(t, false, false, true)
	outcome := runHook(service, true)
	if outcome.Requested || len(service.requests) != 0 {
		t.Fatalf("prompted or closed with JSON output: %+v", outcome)
	}
}

func TestAutoCloseSkipsThePromptAndKeepsItsScope(t *testing.T) {
	service := withHookState(t, true, false, false)
	outcome := runHook(service, true)
	if !outcome.Requested || outcome.Trigger != lambda.TriggerAutoClose {
		t.Fatalf("--auto-close did not request a close: %+v", outcome)
	}
	if service.requests[0].StopScope != lambda.StopScopeSessionTask ||
		!slices.Equal(service.requests[0].StopTaskIDs, []string{"task-1"}) {
		t.Fatalf("--auto-close widened its stop consent: %+v", service.requests[0])
	}
}

func TestAutoCloseStopAllConsentsToTheWholeInvestigation(t *testing.T) {
	service := withHookState(t, true, true, false)
	runHook(service, false)
	req := service.requests[0]
	if req.StopScope != lambda.StopScopeInvestigation || len(req.StopTaskIDs) != 0 {
		t.Fatalf("--auto-close-stop-all did not request whole-investigation consent: %+v", req)
	}
}

// A close that could not be requested must not be reported as one, and must
// not turn a successful session into a failure.
func TestFailedCloseRequestLeavesTheInvestigationOpen(t *testing.T) {
	service := withHookState(t, true, false, false)
	service.acceptErr = errors.New("service unavailable")
	outcome := runHook(service, false)
	if outcome.Requested || outcome.Note == "" {
		t.Fatalf("failed request reported as a close: %+v", outcome)
	}
}

func TestSessionCallbackReportsDefinitiveConflict(t *testing.T) {
	service := withHookState(t, true, false, false)
	service.acceptErr = &lambda.ResponseError{StatusCode: 409, Message: "disconnect and retry close"}
	outcome := runHook(service, true)
	if outcome.Requested || !strings.Contains(outcome.Note, "rejected") || !strings.Contains(outcome.Note, "disconnect and retry close") || strings.Contains(outcome.Note, "--status") {
		t.Fatalf("expected callback refusal, got %+v", outcome)
	}
}

func TestUnresolvableInvestigationDoesNotRequestClose(t *testing.T) {
	service := withHookState(t, true, false, true)
	outcome := afterAttachedSession(context.Background(),
		func(context.Context) (closeService, error) { return service.service(), nil },
		func() (sessionCloseTarget, error) { return sessionCloseTarget{}, errors.New("no tags") }, false)
	if outcome.Requested || len(service.requests) != 0 {
		t.Fatalf("closed without a trusted investigation identity: %+v", outcome)
	}
}

// --auto-close promises an intent before attaching. If it cannot be persisted,
// the command must fail rather than attach without it.
func TestAutoCloseIntentFailureIsVisible(t *testing.T) {
	service := withHookState(t, true, false, false)
	service.acceptErr = errors.New("denied")
	if err := registerAutoCloseIntent(context.Background(), service.service(), hookTarget()); err == nil {
		t.Fatal("auto-close setup failure was swallowed")
	}
	if err := registerAutoCloseIntent(context.Background(), closeService{}, hookTarget()); err == nil {
		t.Fatal("auto-close accepted without a close service")
	}
}

func TestAutoCloseIntentRecordsTheSelectedTask(t *testing.T) {
	service := withHookState(t, true, false, false)
	if err := registerAutoCloseIntent(context.Background(), service.service(), hookTarget()); err != nil {
		t.Fatal(err)
	}
	if len(service.intents) != 1 || service.intents[0].TaskID != "task-1" ||
		service.intents[0].StopScope != lambda.StopScopeSessionTask {
		t.Fatalf("intent not tied to the selected session: %+v", service.intents)
	}
}

// Accepted is never closed, whatever the hook did.
func TestCloseOutcomeNeverClaimsTheInvestigationIsClosed(t *testing.T) {
	summary := applyCloseOutcome(map[string]any{}, sessionCloseOutcome{
		Requested: true, RequestToken: "token-1", Status: lambda.CloseStatusAccepted,
	})
	if summary["investigation_closed"] != false || summary["close_requested"] != true {
		t.Fatalf("misleading close summary: %v", summary)
	}
	if summary["close_request_token"] != "token-1" {
		t.Fatalf("request identity missing from the summary: %v", summary)
	}
}

// An intent recorded before a session that never attached must be withdrawn:
// the SRE asked to close when their session ended, not when it failed to start.
func TestAutoCloseIntentIsWithdrawnWhenAttachmentFails(t *testing.T) {
	service := withHookState(t, true, false, false)
	withdrawAutoCloseIntent(context.Background(), service.service(), hookTarget(), nil)
	if len(service.cancellation) != 1 || service.cancellation[0].TaskID != "task-1" {
		t.Fatalf("intent not withdrawn: %+v", service.cancellation)
	}
}

func TestAutoCloseWithdrawalRefreshesExpiredInvokerCredentials(t *testing.T) {
	for _, fail := range []bool{false, true} {
		stale, fresh := &fakeCloseService{}, &fakeCloseService{}
		service := stale.service()
		service.expiry = time.Now().Add(-time.Minute)
		parent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		cancel()
		var refreshCtx context.Context
		withdrawAutoCloseIntent(parent, service, hookTarget(), func(ctx context.Context) (closeService, error) {
			refreshCtx = ctx
			deadline, bounded := ctx.Deadline()
			if ctx.Err() != nil || !bounded || time.Until(deadline) > autoCloseWithdrawalTimeout {
				t.Fatalf("refresh got a canceled or unbounded context: deadline=%v, err=%v", deadline, ctx.Err())
			}
			if fail {
				return closeService{}, errors.New("sign-in failed")
			}
			return fresh.service(), nil
		})
		if len(stale.cancellation) != 0 {
			t.Fatal("attempted withdrawal with expired credentials")
		}
		if fail {
			if len(fresh.cancellation) != 0 {
				t.Fatal("attempted withdrawal despite failed reauthorization")
			}
		} else if len(fresh.cancellation) != 1 || fresh.cancellation[0].TaskID != "task-1" ||
			fresh.cancelCtx != refreshCtx || fresh.cancelCtxErr != nil {
			t.Fatalf("withdrawal did not use the live refresh context: requests=%+v, context error=%v", fresh.cancellation, fresh.cancelCtxErr)
		}
		if refreshCtx.Err() != context.Canceled {
			t.Fatal("cleanup context was not released")
		}
	}
}

func TestAFailedWithdrawalWarnsRatherThanFailingTheCommand(t *testing.T) {
	service := withHookState(t, true, false, false)
	service.cancelErr = errors.New("denied")
	// Must not panic or return; the session error is the one that matters.
	withdrawAutoCloseIntent(context.Background(), service.service(), hookTarget(), nil)
	withdrawAutoCloseIntent(context.Background(), closeService{}, hookTarget(), nil)
}

// The close service is built after the shell exits, so a long session cannot
// be closed with credentials that expired during it.
func TestTheHookBuildsItsServiceOnlyWhenACloseIsRequested(t *testing.T) {
	for _, tc := range []struct{ auto, answer, wantBuilt bool }{
		{auto: false, answer: false, wantBuilt: false},
		{auto: false, answer: true, wantBuilt: true},
		{auto: true, answer: false, wantBuilt: true},
	} {
		service := withHookState(t, tc.auto, false, tc.answer)
		built := 0
		afterAttachedSession(context.Background(), func(context.Context) (closeService, error) {
			built++
			return service.service(), nil
		}, resolvesTo(hookTarget()), false)
		if (built > 0) != tc.wantBuilt {
			t.Fatalf("auto=%v answer=%v built the service %d times", tc.auto, tc.answer, built)
		}
	}
}

func TestTheHookSendsTheServicesOwnToken(t *testing.T) {
	service := withHookState(t, true, false, false)
	runHook(service, false)
	if len(service.tokens) != 1 || service.tokens[0] != "fresh-token" {
		t.Fatalf("request sent with %v, want the service's own token", service.tokens)
	}
}

func TestAnUnavailableCloseServiceLeavesTheInvestigationOpen(t *testing.T) {
	withHookState(t, true, false, false)
	outcome := afterAttachedSession(context.Background(),
		func(context.Context) (closeService, error) { return closeService{}, errors.New("no credentials") },
		resolvesTo(hookTarget()), false)
	if outcome.Requested || outcome.Note == "" {
		t.Fatalf("an unavailable service must not look like a close: %+v", outcome)
	}
}

// The close prompt runs on a terminal the interactive session reconfigured, so
// it reads the answer the SRE sees on the line rather than every keystroke
// they typed to get there.
func TestTheClosePromptAppliesLineEditingBeforeDecidingToClose(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		close             bool
	}{
		{name: "plain yes", input: "y\r", want: "y", close: true},
		{name: "uppercase yes", input: "Y\r", want: "Y", close: true},
		{name: "empty answer defaults to no", input: "\r", want: "", close: false},
		{name: "plain no", input: "n\r", want: "n", close: false},
		// The reported bug: the correction was read as "N\x7fY" and ignored.
		{name: "backspace corrects a no into a yes", input: "N\x7fy\r", want: "y", close: true},
		{name: "backspace corrects a yes into a no", input: "y\x7fn\r", want: "n", close: false},
		{name: "backspace to an empty line defaults to no", input: "y\x7f\r", want: "", close: false},
		{name: "arrow keys move the cursor instead of entering text", input: "n\x1b[D\x1b[Cy\r", want: "ny", close: false},
		// Only "y" closes; a longer answer leaves the investigation open.
		{name: "yes spelled out", input: "yes\r", want: "yes", close: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, err := readEditedLine(readWriter{Reader: strings.NewReader(tc.input), Writer: io.Discard}, "close? [y/N]: ", 0, 0)
			if err != nil {
				t.Fatalf("reading the answer: %v", err)
			}
			if answer != tc.want {
				t.Fatalf("answer = %q, want %q", answer, tc.want)
			}
			if got := closeAnswerRequestsClose(answer); got != tc.close {
				t.Fatalf("close requested = %t for %q, want %t", got, answer, tc.close)
			}
		})
	}
}

// A disconnect is not a decision: no answer at all leaves the investigation
// open instead of closing it.
func TestAnAnswerlessClosePromptLeavesTheInvestigationOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func() (string, error)
	}{
		{"edited line", func() (string, error) {
			return readEditedLine(readWriter{Reader: strings.NewReader(""), Writer: io.Discard}, "close? ", 0, 0)
		}},
		{"plain line", func() (string, error) {
			return readPlainLine(readWriter{Reader: strings.NewReader(""), Writer: io.Discard}, "close? ")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, err := tc.read()
			if !errors.Is(err, io.EOF) {
				t.Fatalf("read without input: answer %q, error %v, want io.EOF", answer, err)
			}
			if closeAnswerRequestsClose(answer) {
				t.Fatal("an unanswered prompt requested a close")
			}
		})
	}
}

// The prompt owns the terminal only for as long as it takes to read the
// answer: it puts the settings back before the command carries on.
func TestTheClosePromptAsksInRawModeAndHandsTheTerminalBack(t *testing.T) {
	fake := &fakeTerminalState{isTerminal: true}
	fake.install(t)
	asked := &strings.Builder{}
	answer, err := readCloseAnswer(7, readWriter{Reader: strings.NewReader("N\x7fy\r"), Writer: asked}, closePromptText(hookTarget()))
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	if !closeAnswerRequestsClose(answer) {
		t.Fatalf("corrected answer %q did not request a close", answer)
	}
	if !strings.Contains(asked.String(), "Close investigation cluster/inv?") {
		t.Fatalf("prompt text = %q, want the close question", asked.String())
	}
	if len(fake.restored) != 1 || fake.restored[0] != 7 {
		t.Fatalf("restored %v, want the prompt terminal exactly once", fake.restored)
	}
}

// Without raw mode there is no line editing to add, but the question is still
// asked and the answer still read.
func TestTheClosePromptStillAsksWhenRawModeIsUnavailable(t *testing.T) {
	fake := &fakeTerminalState{isTerminal: true, makeRawErr: errors.New("ioctl failed")}
	fake.install(t)
	asked := &strings.Builder{}
	answer, err := readCloseAnswer(7, readWriter{Reader: strings.NewReader("y\n"), Writer: asked}, closePromptText(hookTarget()))
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	if !closeAnswerRequestsClose(answer) {
		t.Fatalf("answer %q did not request a close", answer)
	}
	if !strings.Contains(asked.String(), "Close investigation cluster/inv?") {
		t.Fatalf("prompt text = %q, want the close question", asked.String())
	}
	if len(fake.restored) != 0 {
		t.Fatalf("restored %v although the terminal was never reconfigured", fake.restored)
	}
}
