package cmd

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/lambda"
)

func fullBanner() sessionBanner {
	return sessionBanner{
		Operator: "sre@example.com", Profile: "stage-east", Region: "us-east-1", ECSCluster: "rosa-boundary-dev",
		SessionID: "task-1", ClusterID: "cluster-1", InvestigationID: "inv-1",
		JoinCommand:  `rosa-boundary --profile "stage-east" session join "task-1"`,
		CloseCommand: `rosa-boundary --profile "stage-east" session close "task-1"`,
	}
}

func TestSessionBannerRender(t *testing.T) {
	got := fullBanner().render()
	for _, want := range []string{
		sessionBannerArt, "Hello, sre@example.com", "==> Rosa Boundary session",
		"Operator:       sre@example.com", "Profile:        stage-east", "Region:         us-east-1",
		"ECS cluster:    rosa-boundary-dev", "Session:        task-1", "Cluster:        cluster-1",
		"Investigation:  inv-1", "they do not limit what your", "exit   (or Ctrl-D)",
		`session join "task-1"`, `session close "task-1"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("banner missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Error("banner must not contain ANSI escapes")
	}
	if strings.Contains(strings.ToLower(got), "deadline") {
		t.Error("banner must not show an unavailable deadline")
	}
}

func TestSessionBannerArtWidth(t *testing.T) {
	for _, line := range strings.Split(sessionBannerArt, "\n") {
		if n := len([]rune(line)); n > sessionBannerArtWidth {
			t.Fatalf("art line is %d columns, limit %d: %q", n, sessionBannerArtWidth, line)
		}
	}
}

func TestSessionBannerNarrowTerminalSkipsArt(t *testing.T) {
	b := fullBanner()
	b.Width = 60
	got := b.render()
	if strings.Contains(got, "██") || strings.Contains(got, "Hello,") {
		t.Fatalf("narrow banner should omit art:\n%s", got)
	}
	if !strings.Contains(got, "==> Rosa Boundary session") || !strings.Contains(got, "Session:        task-1") {
		t.Fatalf("narrow banner lost details:\n%s", got)
	}
}

func TestSessionBannerUnknownValues(t *testing.T) {
	got := sessionBanner{}.render()
	if !strings.Contains(got, "Operator:       unknown") || strings.Contains(got, "Re-join") {
		t.Fatalf("unexpected empty banner:\n%s", got)
	}
}

func tokenWithClaims(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(claims)) + ".sig"
}

func TestOperatorFromToken(t *testing.T) {
	for _, tc := range []struct{ name, token, want string }{
		{"email", tokenWithClaims(`{"sub":"s","email":"a@b.c","preferred_username":"u"}`), "a@b.c"},
		{"username", tokenWithClaims(`{"sub":"s","preferred_username":"u","name":"N"}`), "u"},
		{"name", tokenWithClaims(`{"sub":"s","name":"N"}`), "N"},
		{"subject only is not displayed", tokenWithClaims(`{"sub":"opaque"}`), ""},
		{"malformed", "nope", ""},
	} {
		if got := operatorFromToken(tc.token); got != tc.want {
			t.Errorf("%s: operator = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestNewSessionBannerSuppressed(t *testing.T) {
	savedStartProfile(t)
	t.Setenv("TERM", "xterm")
	if newSessionBanner("text", false, "", "us-east-1", "rosa-boundary-dev", "task-1", "c", "i") == nil {
		t.Fatal("interactive text mode must show the banner")
	}
	if newSessionBanner("json", false, "", "us-east-1", "e", "t", "c", "i") != nil {
		t.Error("JSON output must not show the banner")
	}
	if newSessionBanner("text", true, "", "us-east-1", "e", "t", "c", "i") != nil {
		t.Error("--no-wait attaches no shell, so no banner")
	}
	t.Setenv("TERM", "dumb")
	if newSessionBanner("text", false, "", "us-east-1", "e", "t", "c", "i") != nil {
		t.Error("dumb terminal must not show the banner")
	}
}

func TestSessionCommandsAddOverridesOnlyWhenNeeded(t *testing.T) {
	savedStartProfile(t)
	join, closeCmd := sessionCommands("task-1", "us-east-1", "rosa-boundary-dev")
	if strings.Contains(join, "--region") || strings.Contains(closeCmd, "--ecs-cluster") {
		t.Fatalf("saved values should not be repeated: %s / %s", join, closeCmd)
	}
	join, closeCmd = sessionCommands("task-1", "eu-west-1", "other")
	for _, c := range []string{join, closeCmd} {
		if !strings.Contains(c, `--region "eu-west-1"`) || !strings.Contains(c, `--ecs-cluster "other"`) {
			t.Fatalf("overrides missing: %s", c)
		}
	}
}

func TestJoinAndCreateAttachBannerFromLiveSession(t *testing.T) {
	savedStartProfile(t)
	t.Setenv("TERM", "xterm")
	previousOpen, previousAuth, previousAuto := openInteractiveSession, cachedAuthResult, autoCloseRequested
	previousConnect, previousNoWait, previousFormat := startConnect, startNoWait, startOutputFormat
	previousPrompt := sessionClosePrompt
	t.Cleanup(func() {
		openInteractiveSession, cachedAuthResult, autoCloseRequested = previousOpen, previousAuth, previousAuto
		startConnect, startNoWait, startOutputFormat = previousConnect, previousNoWait, previousFormat
		sessionClosePrompt = previousPrompt
	})
	sessionClosePrompt = func(sessionCloseTarget) bool { return false }
	autoCloseRequested = false
	token := tokenWithClaims(`{"sub":"user-1","email":"sre@example.com"}`)
	cachedAuthResult = &AuthResult{IDToken: token, Config: testJoinConfig(), Credentials: &awsclient.TemporaryCredentials{}}
	var seen *sessionBanner
	openInteractiveSession = func(_ context.Context, _ *awsclient.ECSClient, _ string, _ *awsclient.TemporaryCredentials, _, _, _ string, _ bool, a attachOCM) error {
		seen = a.banner
		return nil
	}
	closer := func(context.Context) (closeService, error) {
		service := &fakeCloseService{statuses: []*lambda.CloseStatusResponse{{ClusterID: "cluster-1", InvestigationID: "inv-1", Status: lambda.CloseStatusNone, Seal: "none", AccessPointPresent: true, JoinAccessPointID: "fsap-1"}}}
		return service.service(), nil
	}

	cmd := commandAtPath(t, buildRootCommand(), "session", "join")
	cmd.SetContext(context.Background())
	selectedProfile = "stage-east" // Normally resolved by commandPreRun.
	target := sessionCloseTarget{ClusterID: "cluster-1", InvestigationID: "inv-1", SessionID: "task-1", AccessPointID: "fsap-1", CreatorSubject: "user-1"}
	joinContainer, joinCommand, joinNoWait = "rosa-boundary", defaultExecCommand, false
	err := joinSession(cmd, []string{"task-1"},
		func(context.Context, *awsclient.ECSClient, string) (sessionCloseTarget, error) { return target, nil },
		func(context.Context, *cobra.Command, *AuthResult) (closeService, error) { return closer(nil) })
	if err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.Operator != "sre@example.com" || seen.SessionID != "task-1" || seen.ClusterID != "cluster-1" ||
		seen.InvestigationID != "inv-1" || seen.Profile != "stage-east" || seen.ECSCluster != "ecs" || seen.Region != "us-east-1" {
		t.Fatalf("join banner = %+v", seen)
	}

	seen = nil
	startConnect, startNoWait, startOutputFormat = true, false, "text"
	createCmd := commandAtPath(t, buildRootCommand(), "session", "create")
	createCmd.SetContext(context.Background())
	selectedProfile = "stage-east"
	err = finishStartSession(createCmd, nil, nil, "rosa-boundary-dev", "cluster-1", "inv-1", "task-9", "us-east-1",
		&lambda.InvestigationResponse{TaskARN: "arn:aws:ecs:us-east-1:123:task/task-9", AccessPointID: "fsap-1"}, "role", false, "", sessionStartupTimings{}, nil,
		func(ctx context.Context) (closeService, error) { return closer(ctx) })
	if err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.SessionID != "task-9" || seen.ClusterID != "cluster-1" || seen.InvestigationID != "inv-1" || seen.Operator != "sre@example.com" {
		t.Fatalf("create banner = %+v", seen)
	}
}

func TestCachedIDTokenWithoutAuth(t *testing.T) {
	previous := cachedAuthResult
	t.Cleanup(func() { cachedAuthResult = previous })
	cachedAuthResult = nil
	if got := cachedIDToken(); got != "" {
		t.Fatalf("cachedIDToken = %q, want empty", got)
	}
	cachedAuthResult = &AuthResult{IDToken: "tok"}
	if got := cachedIDToken(); got != "tok" {
		t.Fatalf("cachedIDToken = %q, want tok", got)
	}
}
