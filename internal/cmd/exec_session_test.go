package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"testing"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
)

func TestShellQuoteJoin(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"single word", []string{"ps", "aux"}, "ps aux"},
		{"shell metacharacter quoted", []string{"bash", "-c", "exit 42"}, `bash -c 'exit 42'`},
		{"spaces quoted", []string{"echo", "hello world"}, `echo 'hello world'`},
		{"empty argument", []string{"echo", ""}, `echo ''`},
		{"variable and redirect", []string{"bash", "-c", "x=1; echo $x > /tmp/f"}, `bash -c 'x=1; echo $x > /tmp/f'`},
		{"double quotes preserved", []string{"bash", "-c", `echo "quoted"`}, `bash -c 'echo "quoted"'`},
		{"single quote escaped", []string{"bash", "-c", `echo 'hi'`}, `bash -c 'echo '\''hi'\'''`},
		{"flag with equals", []string{"go", "test", "-timeout=30m", "./..."}, `go test -timeout=30m ./...`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shellQuoteJoin(tc.args); got != tc.want {
				t.Fatalf("shellQuoteJoin(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

// TestExecWrapArgs pins the wrapper: the caller's words become one script
// token to bash -c running as the sre user, matching the interactive join
// flow. A single word passes through verbatim; multiple words are joined
// into one shell line.
func TestExecWrapArgs(t *testing.T) {
	got := execWrapArgs([]string{"echo", "hi"})
	want := []string{"runuser", "-u", "sre", "--", "bash", "-c", "echo hi"}
	if len(got) != len(want) {
		t.Fatalf("execWrapArgs = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("execWrapArgs = %q, want %q", got, want)
		}
	}
}

// TestExecSessionWireCommand asserts the exact string handed to the AWS exec
// path for the case that used to hang: a single quoted argument containing a
// space and a variable. It must be used verbatim as the bash -c script so
// the shell evaluates it; the container-side exec agent tokenizes the wire
// string with shlex and execs argv[0] directly, so the wire form must reduce
// to a real program plus exactly one script argument.
func TestExecSessionWireCommand(t *testing.T) {
	previousExec, previousAuth, previousProfile := execSessionCommand, cachedAuthResult, selectedProfile
	t.Cleanup(func() {
		execSessionCommand, cachedAuthResult, selectedProfile = previousExec, previousAuth, previousProfile
	})
	selectedProfile = "stage"
	cachedAuthResult = &AuthResult{Config: testJoinConfig(), Credentials: &awsclient.TemporaryCredentials{}}
	execContainer = "rosa-boundary"

	var gotCommand string
	execSessionCommand = func(_ context.Context, _ *awsclient.ECSClient, _ string, _ *awsclient.TemporaryCredentials, _, _, command string) error {
		gotCommand = command
		return nil
	}

	cmd := commandAtPath(t, buildRootCommand(), "session", "exec")
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	if err := runExecSession(cmd, []string{"task-1", "echo $HOSTNAME"}); err != nil {
		t.Fatalf("runExecSession: %v", err)
	}
	const want = `runuser -u sre -- bash -c 'echo $HOSTNAME'`
	if gotCommand != want {
		t.Fatalf("command sent to ECS = %q, want %q", gotCommand, want)
	}

	// The container's exec agent (SSM agent in container mode) tokenizes the
	// wire string with google/shlex and execs argv[0] directly. Reproduce
	// that here: argv[0] must be a program, and the trailing words must be
	// exactly the caller's command plus the sre shell wrapper.
	argv := shlexSplit(t, gotCommand)
	wantArgv := []string{"runuser", "-u", "sre", "--", "bash", "-c", "echo $HOSTNAME"}
	if len(argv) != len(wantArgv) {
		t.Fatalf("agent-side argv = %q, want %q", argv, wantArgv)
	}
	for i := range wantArgv {
		if argv[i] != wantArgv[i] {
			t.Fatalf("agent-side argv = %q, want %q", argv, wantArgv)
		}
	}
}

// TestExecSessionWireCommandMultiArg covers multiple arguments, including a
// nested bash -c script: the caller's words are quote-joined into one script
// token, preserving each word's exact content through the agent's shlex and
// the shell.
func TestExecSessionWireCommandMultiArg(t *testing.T) {
	previousExec, previousAuth, previousProfile := execSessionCommand, cachedAuthResult, selectedProfile
	t.Cleanup(func() {
		execSessionCommand, cachedAuthResult, selectedProfile = previousExec, previousAuth, previousProfile
	})
	selectedProfile = "stage"
	cachedAuthResult = &AuthResult{Config: testJoinConfig(), Credentials: &awsclient.TemporaryCredentials{}}
	execContainer = "rosa-boundary"

	var gotCommand string
	execSessionCommand = func(_ context.Context, _ *awsclient.ECSClient, _ string, _ *awsclient.TemporaryCredentials, _, _, command string) error {
		gotCommand = command
		return nil
	}

	cmd := commandAtPath(t, buildRootCommand(), "session", "exec")
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	if err := runExecSession(cmd, []string{"task-1", "bash", "-c", "exit 42"}); err != nil {
		t.Fatalf("runExecSession: %v", err)
	}
	const want = `runuser -u sre -- bash -c 'bash -c '\''exit 42'\'''`
	if gotCommand != want {
		t.Fatalf("command sent to ECS = %q, want %q", gotCommand, want)
	}
	argv := shlexSplit(t, gotCommand)
	wantArgv := []string{"runuser", "-u", "sre", "--", "bash", "-c", "bash -c 'exit 42'"}
	if len(argv) != len(wantArgv) {
		t.Fatalf("agent-side argv = %q, want %q", argv, wantArgv)
	}
	for i := range wantArgv {
		if argv[i] != wantArgv[i] {
			t.Fatalf("agent-side argv = %q, want %q (word %d)", argv, wantArgv, i)
		}
	}
}

// TestExecSessionPropagatesPluginFailure verifies an exec failure is returned
// to the caller (and thus surfaces as the CLI's nonzero exit).
func TestExecSessionPropagatesPluginFailure(t *testing.T) {
	previousExec, previousAuth, previousProfile := execSessionCommand, cachedAuthResult, selectedProfile
	t.Cleanup(func() {
		execSessionCommand, cachedAuthResult, selectedProfile = previousExec, previousAuth, previousProfile
	})
	selectedProfile = "stage"
	cachedAuthResult = &AuthResult{Config: testJoinConfig(), Credentials: &awsclient.TemporaryCredentials{}}

	execSessionCommand = func(context.Context, *awsclient.ECSClient, string, *awsclient.TemporaryCredentials, string, string, string) error {
		return errors.New("plugin exited 1")
	}
	cmd := commandAtPath(t, buildRootCommand(), "session", "exec")
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	err := runExecSession(cmd, []string{"task-1", "true"})
	if err == nil || !strings.Contains(err.Error(), "plugin exited 1") {
		t.Fatalf("err = %v, want plugin exited 1", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("failure emitted stdout: %q", stdout.String())
	}
}

// TestExecSessionEvaluatesWrappedLine runs the wrapped argv exactly as the
// container's exec agent would after shlex-splitting the wire string:
// bash -c <script>. Where runuser cannot switch to sre, the bash part runs
// directly; the variable must still expand to the real hostname.
func TestExecSessionEvaluatesWrappedLine(t *testing.T) {
	// Use the single-word form so the script token is the verbatim command
	// line the container's shell will evaluate.
	argv := execWrapArgs([]string{"echo $HOSTNAME"})
	if !canRunAs(argv[0], argv[2]) {
		argv = argv[4:] // runuser -u sre -- is container-only; run the bash part.
	}
	var out bytes.Buffer
	c := exec.Command(argv[0], argv[1:]...)
	c.Stdout = &out
	if err := c.Run(); err != nil {
		t.Fatalf("running wrapped argv %q: %v", argv, err)
	}
	hostname, _ := os.Hostname()
	if got := strings.TrimSpace(out.String()); got != hostname {
		t.Fatalf("evaluated output = %q, want hostname %q", got, hostname)
	}
}

// shellWords re-parses a command line the way a POSIX shell would: it asks
// /bin/sh to emit each word terminated by \001 so words containing newlines
// or spaces stay unambiguous.
func shellWords(t *testing.T, line string) []string {
	t.Helper()
	var out bytes.Buffer
	script := "for w in " + line + `; do printf '%s' "$w"; printf '\001'; done`
	c := exec.Command("/bin/sh", "-c", script)
	c.Stdout = &out
	if err := c.Run(); err != nil {
		t.Fatalf("re-parsing %q: %v", line, err)
	}
	if out.Len() == 0 {
		return nil
	}
	segments := strings.Split(out.String(), "\001")
	return segments[:len(segments)-1] // Drop the tail after the final separator.
}

// shlexSplit tokenizes like google/shlex, the tokenizer the container-side
// SSM exec agent applies to the command string in container mode before
// exec'ing argv[0] directly. shellQuoteJoin only emits plain words and
// single-quoted strings, which POSIX sh field-splitting tokenizes
// identically, so /bin/sh answers for shlex here.
func shlexSplit(t *testing.T, line string) []string {
	t.Helper()
	return shellWords(t, line)
}

// canRunAs reports whether runner can switch to name here. runuser needs root
// and an existing account, which only the container provides: macOS and CI
// images lack runuser, and Linux dev hosts have it but run tests unprivileged.
func canRunAs(runner, name string) bool {
	if _, err := exec.LookPath(runner); err != nil || os.Geteuid() != 0 {
		return false
	}
	_, err := user.Lookup(name)
	return err == nil
}
