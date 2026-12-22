package cmd

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestCommandAliasHelp(t *testing.T) {
	for _, tc := range []struct{ alias, canonical string }{
		{"sessions list", "session list"},
		{"investigations list", "investigation list"},
		{"configs get", "config get"},
		{"audits logs", "audit logs"},
		{"session start", "session create"},
		{"session stop", "session close"},
		{"session credential configure ocm", "session credentials configure ocm"},
		{"audit artifact", "audit artifacts"},
		{"audit log", "audit logs"},
		{"audit metric", "audit metrics"},
		{"config list", "config list-profiles"},
		{"config use", "config use-profile"},
		{"sessions stop", "session close"},
	} {
		t.Run(tc.alias, func(t *testing.T) {
			canonicalOut, canonicalErr, status := runAliasCLI(nil, append(strings.Fields(tc.canonical), "--help")...)
			if status != 0 || canonicalErr != "" || !strings.Contains(canonicalOut, "rosa-boundary "+tc.canonical) {
				t.Fatalf("canonical help: status %d, stdout %q, stderr %q", status, canonicalOut, canonicalErr)
			}
			stdout, stderr, status := runAliasCLI(nil, append(strings.Fields(tc.alias), "--help")...)
			want := fmt.Sprintf("Use 'rosa-boundary %s' instead; continuing.\n", tc.canonical)
			if status != 0 || stdout != canonicalOut || stderr != want {
				t.Fatalf("alias help: status %d, canonical output match %t, stderr %q (want %q)", status, stdout == canonicalOut, stderr, want)
			}
		})
	}
}

func TestCommandAliasDispatch(t *testing.T) {
	stubClose := func(root *cobra.Command) {
		root.PersistentPreRunE = nil
		leaf := commandAtPath(t, root, "session", "close")
		leaf.RunE = func(cmd *cobra.Command, args []string) error {
			if selectedProfile != "sessions" || !flagBool(cmd, "wait") || flagBool(cmd, "all") || len(args) != 1 || args[0] != "stop" || flagString(cmd, "reason") != "start" {
				t.Fatalf("flags or arguments changed on dispatch: %v", args)
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), `{"status":"STOPPED"}`)
			return err
		}
	}
	for _, tc := range []struct{ group, verb, notice string }{
		{"sessions", "stop", "Use 'rosa-boundary session close' instead; continuing.\n"},
		{"session", "close", ""},
	} {
		stdout, stderr, status := runAliasCLI(stubClose, "--profile", "sessions", tc.group, "--verbose=false", tc.verb, "stop", "--reason", "start", "--yes", "--wait", "-o", "json")
		if status != 0 || stdout != "{\"status\":\"STOPPED\"}\n" || stderr != tc.notice {
			t.Errorf("%s %s: status %d, stdout %q, stderr %q", tc.group, tc.verb, status, stdout, stderr)
		}
	}
}

func TestCommandAliasBoundaries(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"session", "stop"}, "missing required argument"},
		{[]string{"sessions", "stop", "one", "two", "--all"}, "--all cannot be combined with a session ID"},
		{[]string{"investigation", "start", "cluster"}, "unknown command"},
		{[]string{"sessions", "storp", "task"}, "unknown command"},
	} {
		stdout, err := runTestCLI(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) || stdout != "" {
			t.Errorf("%v: stdout %q, error %v (want %q)", tc.args, stdout, err, tc.want)
		}
	}

	// Words after the exec separator are arguments to the remote program,
	// not command spellings or flags to reinterpret.
	_, stderr, status := runAliasCLI(nil, "session", "exec", "--help", "task", "--", "sessions", "start", "stop")
	if status != 0 || stderr != "" {
		t.Errorf("canonical exec: status %d, stderr %q", status, stderr)
	}
}

func TestInvestigationStopRejection(t *testing.T) {
	for _, group := range []string{"investigation", "investigations"} {
		stdout, err := runTestCLI(t, group, "stop", "cluster", "investigation")
		if err == nil || stdout != "" ||
			!strings.Contains(err.Error(), `unknown command "stop" for "rosa-boundary investigation"`) ||
			!strings.Contains(err.Error(), "'rosa-boundary session close <session-id>' leaves the investigation open") ||
			!strings.Contains(err.Error(), "'rosa-boundary investigation close <cluster-id> <investigation-id>' closes the workspace") {
			t.Errorf("%s stop: stdout %q, error %v", group, stdout, err)
		}
	}
}

func TestCommandGroupRejectsAnnotatedSpelling(t *testing.T) {
	group := commandGroup("example", "Example commands")
	group.Annotations = map[string]string{
		"rosa-boundary/rejected-subcommand/archive": "use 'example export' instead",
	}
	err := group.ValidateArgs([]string{"archive"})
	if err == nil || !strings.Contains(err.Error(), `unknown command "archive" for "example": use 'example export' instead`) {
		t.Errorf("annotated spelling: %v", err)
	}
	if err := group.ValidateArgs([]string{"archiv"}); err == nil || strings.Contains(err.Error(), "example export") {
		t.Errorf("unknown spelling should retain the ordinary error: %v", err)
	}
}

func runAliasCLI(setup func(*cobra.Command), args ...string) (string, string, int) {
	root := buildRootCommand()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	if setup != nil {
		setup(root)
	}
	status := executeRoot(root, args...)
	return stdout.String(), stderr.String(), status
}
