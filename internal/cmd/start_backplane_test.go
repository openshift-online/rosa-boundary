package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	ocmcredentials "github.com/openshift-online/rosa-boundary/internal/credentials/ocm"
	"github.com/openshift-online/rosa-boundary/internal/lambda"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

func stubBackplaneLogin(t *testing.T, login func(ctx context.Context, sessionID, clusterID string) error) *[]string {
	t.Helper()
	var calls []string
	previous := backplaneLoginForStart
	t.Cleanup(func() { backplaneLoginForStart = previous })
	backplaneLoginForStart = func(ctx context.Context, _ *awsclient.ECSClient, _ string, _ *awsclient.TemporaryCredentials, sessionID, clusterID string) error {
		calls = append(calls, sessionID+"/"+clusterID)
		return login(ctx, sessionID, clusterID)
	}
	return &calls
}

func TestAfterStartOCMLogsInToBackplaneAfterOCMSucceeds(t *testing.T) {
	savedStartProfile(t)
	calls := stubBackplaneLogin(t, func(context.Context, string, string) error { return nil })
	configured, loggedIn, warning := afterStartOCM(context.Background(), nil, "us-east-1", nil,
		"inv-1", "task-123", "2abc", "rosa-boundary-dev", ocmSetup{}, nil)
	if !configured || !loggedIn || warning != "" {
		t.Fatalf("configured=%v loggedIn=%v warning=%q; want a clean success", configured, loggedIn, warning)
	}
	if len(*calls) != 1 || (*calls)[0] != "task-123/2abc" {
		t.Fatalf("Backplane login calls = %v, want one for the session's own cluster", *calls)
	}
}

func TestAfterStartOCMWarnsWithoutClaimingSuccessWhenBackplaneLoginFails(t *testing.T) {
	savedStartProfile(t)
	stubBackplaneLogin(t, func(context.Context, string, string) error {
		return errors.New("Backplane said: no cluster with identifier")
	})
	configured, loggedIn, warning := afterStartOCM(context.Background(), nil, "us-east-1", nil,
		"inv-1", "task-123", "1", "rosa-boundary-dev", ocmSetup{}, nil)
	if !configured {
		t.Error("a Backplane failure must not mark OCM as unconfigured: the credentials are installed")
	}
	if loggedIn {
		t.Error("a failed Backplane login was reported as successful")
	}
	for _, want := range []string{"task-123", `"1"`, "not initialized", "Backplane said: no cluster with identifier", "ocm backplane login -- '1'", `session close "task-123"`} {
		if !strings.Contains(warning, want) {
			t.Errorf("warning is missing %q:\n%s", want, warning)
		}
	}
}

func TestAfterStartOCMSkipsBackplaneWhenOCMFailed(t *testing.T) {
	savedStartProfile(t)
	calls := stubBackplaneLogin(t, func(context.Context, string, string) error {
		t.Fatal("Backplane login attempted without configured OCM credentials")
		return nil
	})
	setup := ocmSetup{environment: ocmcredentials.Environment{Name: "staging", URL: "https://api.stage.openshift.com"}}
	configured, loggedIn, warning := afterStartOCM(context.Background(), nil, "us-east-1", nil,
		"inv-1", "task-123", "2abc", "rosa-boundary-dev", setup, errors.New("OCM authentication failed"))
	if configured || loggedIn {
		t.Fatalf("configured=%v loggedIn=%v after an OCM failure; want both false", configured, loggedIn)
	}
	if !strings.Contains(warning, "task-123") || !strings.Contains(warning, "session credentials configure ocm") {
		t.Errorf("OCM failure warning lacks session ID or retry guidance:\n%s", warning)
	}
	if !strings.Contains(warning, "ocm backplane login -- '2abc'") {
		t.Errorf("OCM failure warning does not tell the user how to log in to Backplane afterwards:\n%s", warning)
	}
	if len(*calls) != 0 {
		t.Errorf("Backplane login calls = %v, want none", *calls)
	}
}

func TestFinishStartSessionJSONReportsBackplaneLogin(t *testing.T) {
	savedStartProfile(t)
	previousConnect, previousNoWait, previousFormat, previousVerbose := startConnect, startNoWait, startOutputFormat, output.Verbose
	t.Cleanup(func() {
		startConnect, startNoWait, startOutputFormat, output.Verbose = previousConnect, previousNoWait, previousFormat, previousVerbose
	})
	startConnect, startNoWait, startOutputFormat, output.Verbose = false, false, "json", false
	for _, tc := range []struct {
		name         string
		configureOCM bool
		loggedIn     []bool
		want         *bool // nil: the field must be absent
	}{
		{"opted out of OCM omits the field", false, nil, nil},
		{"OCM configured and Backplane logged in", true, []bool{true}, boolPtr(true)},
		{"OCM configured but Backplane login failed", true, []bool{false}, boolPtr(false)},
		{"OCM configured, no Backplane result is never success", true, nil, boolPtr(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := os.Stdout
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stdout = w
			defer func() {
				os.Stdout = old
				_ = r.Close()
			}()
			cmd := commandAtPath(t, buildRootCommand(), "session", "create")
			err = finishStartSession(cmd, nil, nil, "boundary", "rosa", "INV-1", "task-123", "us-east-1",
				&lambda.InvestigationResponse{TaskARN: "arn:aws:ecs:us-east-1:123:task/task-123"}, "role",
				tc.configureOCM, "", sessionStartupTimings{}, nil, noCloseService, tc.loggedIn...)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			var stdout bytes.Buffer
			if _, err := stdout.ReadFrom(r); err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatalf("output is not one JSON object: %v\n%s", err, stdout.String())
			}
			got, present := result["backplane_login"]
			if tc.want == nil {
				if present {
					t.Fatalf("backplane_login present (%v) without OCM credentials", got)
				}
				return
			}
			if !present || got != *tc.want {
				t.Fatalf("backplane_login = %v (present=%v), want %v\n%s", got, present, *tc.want, stdout.String())
			}
		})
	}
}

func boolPtr(value bool) *bool { return &value }

func TestBackplaneLoginFollowUp(t *testing.T) {
	const prefix = "; once OCM is configured, log in to Backplane inside the session with: ocm backplane login -- "
	for id, want := range map[string]string{
		"2abc":                   prefix + "'2abc'",
		"a b":                    prefix + "'a b'",
		"foo;bar":                prefix + "'foo;bar'",
		"it's":                   prefix + `'it'\''s'`,
		"-x":                     prefix + "'-x'",
		"":                       "",
		"a\nb":                   "",
		"a\x1bb":                 "",
		strings.Repeat("a", 513): "",
	} {
		if got := backplaneLoginFollowUp(id); got != want {
			t.Errorf("backplaneLoginFollowUp(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestNoWaitWarningPointsToBothOCMAndBackplaneLogin(t *testing.T) {
	warning := noWaitCredentialWarning("task-123", "2abc", "boundary", "us-east-1")
	for _, want := range []string{`"task-123"`, "session credentials configure ocm 'task-123'", "ocm backplane login -- '2abc'"} {
		if !strings.Contains(warning, want) {
			t.Errorf("--no-wait warning is missing %q:\n%s", want, warning)
		}
	}
	if strings.Index(warning, "configure ocm") > strings.Index(warning, "ocm backplane login") {
		t.Errorf("Backplane login must be presented after configuring OCM:\n%s", warning)
	}
	if got := noWaitCredentialWarning("task-123", "", "boundary", "us-east-1"); strings.Contains(got, "backplane login") {
		t.Errorf("an unusable cluster ID must not produce a login command: %s", got)
	}
}
