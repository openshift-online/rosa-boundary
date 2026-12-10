package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/output"
	"github.com/spf13/cobra"
)

func TestSessionStartProgressClearsBeforeRegularOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		restore := output.UseDiagnosticWriter(&out)
		defer restore()
		output.Status("Starting investigation session")
		p := &operationProgress{out: &out}
		p.phase(0, "Launching task")
		defer p.close()
		synctest.Wait()
		p.phase(3, "Configuring OCM credentials")
		output.Status("Approve sign-in\nThen return here")
		time.Sleep(sessionStartWaveInterval)
		synctest.Wait()
		output.Warning("Credential setup did not finish")
		p.close()
		output.Status("Session is RUNNING")
		frame0 := clearSessionStatusLine + "0:00  [" + sessionStartTrack(3, 0) + "]  Configuring OCM credentials"
		frame1 := clearSessionStatusLine + "0:00  [" + sessionStartTrack(3, 1) + "]  Configuring OCM credentials"
		want := "Starting investigation session\n" +
			"\n" + clearSessionStatusLine + "0:00  [" + sessionStartTrack(0, 0) + "]  Launching task" + frame0 +
			removeSessionStatusRow + "Approve sign-in\nThen return here\n\n" + frame0 + frame1 +
			removeSessionStatusRow + "Warning: Credential setup did not finish\n\n" + frame1 +
			removeSessionStatusRow + "Session is RUNNING\n"
		if got := out.String(); got != want {
			t.Fatalf("progress = %q, want %q", got, want)
		}
	})
}

func TestSessionStartProgressTracksElapsedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := &operationProgress{out: &out}
		p.phase(0, "Launching task")
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		p.close()
		if got := out.String(); !strings.Contains(got, clearSessionStatusLine+"0:01  [") || !strings.HasSuffix(got, removeSessionStatusRow) {
			t.Errorf("got %q, want one second elapsed and a cleared status line", got)
		}
	})
}

func TestSessionStartProgressWaveMovesLeftInBlue(t *testing.T) {
	frames := []string{
		"\x1b[94m⎽⎽⎼⎻⎺⎺⎻⎼\x1b[39m🦀\x1b[94m⎽⎽⎼⎻⎺⎺⎻⎼\x1b[39m",
		"\x1b[94m⎽⎼⎻⎺⎺⎻⎼⎽\x1b[39m🦀\x1b[94m⎽⎼⎻⎺⎺⎻⎼⎽\x1b[39m",
	}
	for i, want := range frames {
		if got := sessionStartTrack(2, i); got != want {
			t.Errorf("frame %d = %q, want %q", i, got, want)
		}
	}
}

func TestSessionStartProgressDisabledForJSON(t *testing.T) {
	if p := newOperationProgress("json"); p != nil {
		t.Fatal("JSON output must not show interactive progress")
	}
}

func TestUsesOperationProgress(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{"login", false},
		{"login --force --use-device-code", false},
		{"config init", false},
		{"config init --auto-discover=false", false},
		{"config sync-profiles", false},
		{"investigation create cluster", false},
		{"investigation list", false},
		{"investigation close cluster incident", true},
		{"investigation close cluster incident --yes --wait", true},
		{"investigation close cluster incident --dry-run", false},
		{"investigation close cluster incident --status", false},
		{"investigation close cluster incident --status --wait", false},
		{"session list", false},
		{"session list --status all", false},
		{"session create cluster", true},
		{"session create cluster --no-wait", false},
		{"session create cluster --no-connect", true},
		{"session create cluster --with-credentials none", true},
		{"session create cluster --no-connect --with-credentials none", false},
		{"session join task", false},
		{"session join task --no-wait --command uptime", false},
		{"session join task --renew-ocm", false},
		{"session join task --auto-close", false},
		{"session close task", false},
		{"session close task --yes", false},
		{"session close task --yes --wait", false},
		{"session close --all --yes --wait", false},
		{"session credentials configure ocm", false},
		{"session credentials configure ocm task", true},
		{"session credentials configure ocm task --auto-renew", true},
		{"session credentials clear ocm", false},
		{"session credentials clear ocm task", false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			cmd, args, err := buildRootCommand().Find(strings.Fields(tc.command))
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.ParseFlags(args); err != nil {
				t.Fatal(err)
			}
			if got := usesOperationProgress(cmd, cmd.Flags().Args()); got != tc.want {
				t.Errorf("usesOperationProgress = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSessionReadyBeach(t *testing.T) {
	plain := strings.NewReplacer(sandTan, "", trunkBrown, "", palmGreen, "", waveBlue, "", resetColor, "").Replace(sessionReadyBeach)
	want := "                          _\\|/_\n" +
		"                           /|\\\n" +
		"Session ready!              |\n" +
		"                 ___🦀______|___\n" +
		scanlineTide + scanlineTide + "/"
	if plain != want {
		t.Fatalf("ready banner = %q, want %q", plain, want)
	}
}

func TestOperationProgressPausesForRawTerminalOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := &operationProgress{out: &out}
		p.phase(2, "Previewing close")
		defer p.close()
		p.pause()
		synctest.Wait()
		out.WriteString("Stop this session? [y/N]: y\n")
		time.Sleep(time.Second)
		synctest.Wait()
		p.phase(3, "Stopping")
		p.close()
		want := removeSessionStatusRow + "Stop this session? [y/N]: y\n\n" +
			clearSessionStatusLine + "0:01  [" + sessionStartTrack(3, 0) + "]  Stopping" + removeSessionStatusRow
		if got := out.String(); !strings.HasSuffix(got, want) {
			t.Fatalf("progress ran during confirmation or failed to resume: %q", got)
		}
	})
}

func TestCommandLeafClearsProgressOnError(t *testing.T) {
	var out bytes.Buffer
	restore := output.UseDiagnosticWriter(&out)
	defer restore()
	p := &operationProgress{out: &out}
	failure := errors.New("operation failed")
	cmd := commandLeaf("test", "", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		progressFor(cmd.Context()).phase(2, "Waiting for task")
		return failure
	})
	cmd.SetContext(context.WithValue(context.Background(), operationProgressKey{}, p))
	if err := cmd.RunE(cmd, nil); !errors.Is(err, failure) {
		t.Fatalf("RunE error = %v, want %v", err, failure)
	}
	output.Status("Error: %s", failure)
	if got := out.String(); !strings.HasSuffix(got, removeSessionStatusRow+"Error: operation failed\n") {
		t.Fatalf("error printed before progress was cleared: %q", got)
	}
}
