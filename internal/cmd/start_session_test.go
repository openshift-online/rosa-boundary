package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/config"
	"github.com/openshift-online/rosa-boundary/internal/lambda"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

func TestSessionCreateInvokeError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  *lambda.ResponseError
		want string
	}{
		{"own task", &lambda.ResponseError{StatusCode: http.StatusConflict, ExistingSessionID: "existing-task"},
			"\n  rosa-boundary --profile 'stage-east' session join 'existing-task' --region 'us-west-2' --ecs-cluster 'override-ecs'"},
		{"no joinable task", &lambda.ResponseError{StatusCode: http.StatusConflict},
			"session list --status all"},
		{"non-conflict", &lambda.ResponseError{StatusCode: http.StatusInternalServerError, ExistingSessionID: "existing-task"},
			"session list --status all"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := sessionCreateInvokeError(tc.err, "stage-east", "rosa", "INV-001", "us-west-2", "override-ecs")
			if !errors.Is(err, tc.err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want wrapped error with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "session join") != (tc.err.StatusCode == http.StatusConflict && tc.err.ExistingSessionID != "") {
				t.Fatalf("unexpected join guidance: %v", err)
			}
		})
	}
}

func captureStartSummary(t *testing.T, ecsCluster, clusterID, investigationID, sessionID, region string, noWait bool, outcome sessionCloseOutcome) string {
	t.Helper()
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
	if err := printStartSessionSummary(ecsCluster, clusterID, investigationID, sessionID, region, noWait, outcome.Requested, outcome); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestAcceptedCloseSummaryOmitsJoinAndStopInstructions(t *testing.T) {
	got := captureStartSummary(t, "ecs", "cluster", "investigation", "task", "region", false, sessionCloseOutcome{Requested: true})
	if !strings.Contains(got, "finalization is pending") || strings.Contains(got, "session join") || strings.Contains(got, "remain open") {
		t.Fatalf("unexpected accepted-close summary: %s", got)
	}
}

func savedStartProfile(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	previous := selectedProfile
	selectedProfile = "stage-east"
	t.Cleanup(func() { selectedProfile = previous })
	if err := saveTestProfile(selectedProfile, config.Config{AWSRegion: "us-east-1", ClusterName: "rosa-boundary-dev"}, true, false); err != nil {
		t.Fatal(err)
	}
}

func TestPrintStartSessionSummary_UsesECSClusterNotROSAClusterID(t *testing.T) {
	savedStartProfile(t)
	output := captureStartSummary(t, "rosa-boundary-dev", "e2e-test", "INV-001", "abc123def456", "us-east-1", false, sessionCloseOutcome{})
	want := "\nSession created and RUNNING.\nCluster: e2e-test\nInvestigation: INV-001\nSession ID: abc123def456\n\nTo join this session, run:\n  rosa-boundary --profile \"stage-east\" session join \"abc123def456\"\n"
	if output != want {
		t.Errorf("summary = %q, want %q", output, want)
	}
	if strings.Contains(output, "--ecs-cluster") || strings.Contains(output, "--region") {
		t.Errorf("saved profile values should not be repeated in join suggestion: %s", output)
	}
}

func TestPrintStartSessionSummary_ECSClusterNotConfusedWithClusterID(t *testing.T) {
	savedStartProfile(t)
	tests := []struct {
		name       string
		ecsCluster string
		clusterID  string
	}{
		{"different names", "rosa-boundary-dev", "shawn-e2e-rosa-boundary"},
		{"same names", "rosa-boundary-dev", "rosa-boundary-dev"},
		{"production-like override", "rosa-boundary-prod", "rosa-prod-abc-12345"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := captureStartSummary(t, tt.ecsCluster, tt.clusterID, "INV-001", "task-123", "us-east-1", false, sessionCloseOutcome{})
			if !strings.Contains(output, "Cluster: "+tt.clusterID+"\nInvestigation: INV-001\nSession ID: task-123\n") {
				t.Errorf("missing identifiers: %s", output)
			}
			if strings.Contains(output, "--ecs-cluster \""+tt.clusterID+"\"") && tt.ecsCluster != tt.clusterID {
				t.Errorf("join uses ROSA cluster rather than ECS cluster: %s", output)
			}
			if tt.ecsCluster != "rosa-boundary-dev" && !strings.Contains(output, "session join \"task-123\" --ecs-cluster \""+tt.ecsCluster+"\"") {
				t.Errorf("join did not preserve ECS override: %s", output)
			}
		})
	}
}

func TestPrintStartSessionSummary_OverridesAndNoWait(t *testing.T) {
	savedStartProfile(t)
	t.Run("unsaved overrides", func(t *testing.T) {
		output := captureStartSummary(t, "other-ecs", "rosa", "investigation", "task-123", "us-west-2", false, sessionCloseOutcome{})
		if !strings.Contains(output, "session join \"task-123\" --region \"us-west-2\" --ecs-cluster \"other-ecs\"\n") {
			t.Errorf("join did not preserve unsaved overrides: %s", output)
		}
	})
	t.Run("environment precedence", func(t *testing.T) {
		t.Setenv("ROSA_BOUNDARY_AWS_REGION", "eu-west-1")
		t.Setenv("ROSA_BOUNDARY_ECS_CLUSTER_NAME", "env-ecs")
		output := captureStartSummary(t, "rosa-boundary-dev", "rosa", "investigation", "task-123", "us-east-1", false, sessionCloseOutcome{})
		if !strings.Contains(output, "session join \"task-123\" --region \"us-east-1\" --ecs-cluster \"rosa-boundary-dev\"\n") {
			t.Errorf("join must pin target against environment overrides: %s", output)
		}
	})
	t.Run("no wait", func(t *testing.T) {
		output := captureStartSummary(t, "rosa-boundary-dev", "rosa", "investigation", "task-123", "us-east-1", true, sessionCloseOutcome{})
		if !strings.Contains(output, "\nSession launched; RUNNING has not been confirmed.\nCluster: rosa\nInvestigation: investigation\nSession ID: task-123\n\nOnce this session is RUNNING, to join it, run:\n") || strings.Contains(output, "Session created and RUNNING.") || strings.Contains(output, "To join this session, run:") {
			t.Errorf("no-wait summary implies readiness or lacks pending status: %s", output)
		}
	})
}

// noCloseService stands in for a profile without a close service; the hook
// must never build one unless a close is actually going to be requested.
func noCloseService(context.Context) (closeService, error) { return closeService{}, nil }

func TestFinishStartSessionConnectReportsOnlyAfterShellExit(t *testing.T) {
	savedStartProfile(t)
	previousOpen, previousConnect, previousNoWait, previousFormat := openInteractiveSession, startConnect, startNoWait, startOutputFormat
	previousPrompt, previousAuto, previousAuth := sessionClosePrompt, autoCloseRequested, cachedAuthResult
	t.Cleanup(func() {
		openInteractiveSession, startConnect, startNoWait, startOutputFormat = previousOpen, previousConnect, previousNoWait, previousFormat
		sessionClosePrompt, autoCloseRequested, cachedAuthResult = previousPrompt, previousAuto, previousAuth
	})
	cachedAuthResult = &AuthResult{IDToken: credentialGuidanceToken("user-1"), Config: testJoinConfig(), Credentials: &awsclient.TemporaryCredentials{}}
	// The exit prompt defaults to leaving the investigation open; never open a
	// terminal from a unit test.
	sessionClosePrompt = func(sessionCloseTarget) bool { return false }
	autoCloseRequested = false
	startConnect, startNoWait = true, false
	failure := errors.New("ECS Exec plugin failed")
	for _, format := range []string{"text", "json"} {
		for _, outcome := range []struct {
			name string
			err  error
		}{{"success", nil}, {"failure", failure}} {
			t.Run(format+"/"+outcome.name, func(t *testing.T) {
				startOutputFormat = format
				old := os.Stdout
				stdoutFile, err := os.CreateTemp(t.TempDir(), "session-create-stdout-")
				if err != nil {
					t.Fatal(err)
				}
				os.Stdout = stdoutFile
				defer func() {
					os.Stdout = old
					_ = stdoutFile.Close()
				}()
				openInteractiveSession = func(ctx context.Context, _ *awsclient.ECSClient, _ string, _ *awsclient.TemporaryCredentials, sessionID, _, _ string, _ bool, attachment attachOCM) error {
					if format == "json" && attachment.banner != nil {
						t.Fatal("JSON mode must not display the session banner")
					}
					if attachment.admit == nil {
						t.Fatal("create auto-attach missing pre-Exec admission check")
					}
					if err := attachment.admit(ctx); err != nil {
						return err
					}
					if sessionID != "task-123" {
						t.Errorf("session ID = %q", sessionID)
					}
					if pending, readErr := os.ReadFile(stdoutFile.Name()); readErr != nil || len(pending) != 0 {
						t.Fatalf("output before shell exit: %q (%v)", pending, readErr)
					}
					return outcome.err
				}
				cmd := commandAtPath(t, buildRootCommand(), "session", "create")
				selectedProfile = "stage-east" // Normally resolved by commandPreRun.
				err = finishStartSession(cmd, nil, nil, "rosa-boundary-dev", "rosa", "inv", "task-123", "us-east-1",
					&lambda.InvestigationResponse{TaskARN: "arn:aws:ecs:us-east-1:123:task/task-123", AccessPointID: "fsap-1"}, "role", false, "", sessionStartupTimings{}, nil, func(context.Context) (closeService, error) {
						service := &fakeCloseService{statuses: []*lambda.CloseStatusResponse{{ClusterID: "rosa", InvestigationID: "inv", AccessPointPresent: true, JoinAccessPointID: "fsap-1", Status: lambda.CloseStatusNone, Seal: "none"}}}
						return service.service(), nil
					})
				stdout, readErr := os.ReadFile(stdoutFile.Name())
				if readErr != nil {
					t.Fatal(readErr)
				}
				if outcome.err != nil {
					if !errors.Is(err, failure) || len(stdout) != 0 {
						t.Fatalf("error = %v, stdout = %q", err, stdout)
					}
					wrapped := sessionCreationError(err, "task-123", "rosa", "inv", "us-east-1", "rosa-boundary-dev")
					if !strings.Contains(wrapped.Error(), `session close "task-123"`) {
						t.Fatalf("missing cleanup guidance: %v", wrapped)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if format == "text" {
					want := "\nSession created; interactive shell disconnected.\nCluster: rosa\nInvestigation: inv\nSession ID: task-123\nThe task and investigation remain open. Stop the task with session close when finished.\n\nTo join this session, run:\n  rosa-boundary --profile \"stage-east\" session join \"task-123\"\n"
					if string(stdout) != want {
						t.Fatalf("post-disconnect summary = %q, want %q", stdout, want)
					}
				} else {
					assertOneJSON(t, string(stdout), map[string]any{"session_id": "task-123", "status": "disconnected", "task_closed": false, "investigation_closed": false})
				}
			})
		}
	}
}

func TestFinishStartSessionJSONWarnsWithoutReportingCredentials(t *testing.T) {
	savedStartProfile(t)
	previousConnect, previousNoWait, previousFormat, previousVerbose := startConnect, startNoWait, startOutputFormat, output.Verbose
	t.Cleanup(func() {
		startConnect, startNoWait, startOutputFormat, output.Verbose = previousConnect, previousNoWait, previousFormat, previousVerbose
	})
	startConnect, startNoWait, startOutputFormat = false, false, "json"
	const injectionWarning = "OCM authentication failed; retry session credentials configure ocm task-123"
	for _, tc := range []struct {
		name    string
		noWait  bool
		verbose bool
		warning string
	}{
		{"OCM injection failed", false, false, injectionWarning},
		{"verbose OCM injection failed", false, true, injectionWarning},
		{"verbose no-wait skips OCM", true, true, noWaitCredentialWarning("task-123", "2abc", "boundary", "us-east-1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startNoWait, output.Verbose = tc.noWait, tc.verbose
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
			timings := sessionStartupTimings{LambdaRoundTripMS: 42}
			if !tc.noWait {
				timings.recordRunning(1000, &awsclient.TaskStartup{})
			}
			cmd := commandAtPath(t, buildRootCommand(), "session", "create")
			err = finishStartSession(cmd, nil, nil, "boundary", "rosa", "INV-1", "task-123", "us-east-1",
				&lambda.InvestigationResponse{TaskARN: "arn:aws:ecs:us-east-1:123:task/task-123"}, "role", false, tc.warning, timings, nil, noCloseService)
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
			wantStatus := "RUNNING"
			if tc.noWait {
				wantStatus = "launched"
			}
			assertOneJSON(t, stdout.String(), map[string]any{"session_id": "task-123", "status": wantStatus})
			var result struct {
				Warnings []string               `json:"warnings"`
				Timings  *sessionStartupTimings `json:"startup_timings"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || len(result.Warnings) != 1 || result.Warnings[0] != tc.warning {
				t.Errorf("credential warning = %q, decode error = %v", result.Warnings, err)
			}
			if strings.Contains(stdout.String(), `"credentials"`) {
				t.Errorf("unconfigured credentials reported as configured: %s", stdout.String())
			}
			if !tc.verbose {
				if strings.Contains(stdout.String(), `"startup_timings"`) {
					t.Errorf("default output includes startup timings: %s", stdout.String())
				}
				return
			}
			if result.Timings == nil || result.Timings.LambdaRoundTripMS != 42 {
				t.Fatalf("unexpected startup timings: %+v", result.Timings)
			}
			if tc.noWait {
				if result.Timings.InvokeToRunningMS != nil || result.Timings.ECS != nil {
					t.Errorf("no-wait reported ECS startup timings: %+v", result.Timings)
				}
			} else if result.Timings.InvokeToRunningMS == nil || *result.Timings.InvokeToRunningMS != 1000 || result.Timings.ECS == nil {
				t.Errorf("missing waited startup timings: %+v", result.Timings)
			}
		})
	}
}

func TestNoWaitCredentialWarningGivesProfileQualifiedRetry(t *testing.T) {
	previous := selectedProfile
	selectedProfile = "stage-east"
	t.Cleanup(func() { selectedProfile = previous })
	warning := noWaitCredentialWarning("task-123", "2abc", "boundary", "us-east-1")
	for _, want := range []string{"--no-wait", "without OCM credentials", "once RUNNING", `rosa-boundary --profile 'stage-east' session credentials configure ocm 'task-123' --region 'us-east-1' --ecs-cluster 'boundary'`} {
		if !strings.Contains(warning, want) {
			t.Errorf("warning missing %q: %s", want, warning)
		}
	}
}
