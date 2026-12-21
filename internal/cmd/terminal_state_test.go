package cmd

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/term"
)

// fakeTerminalState replaces the terminal calls so the save, raw-mode and
// restore policy can be tested without a real terminal, and records what the
// code under test asked for.
type fakeTerminalState struct {
	isTerminal bool
	getErr     error
	makeRawErr error
	restoreErr error
	restored   []int
}

func (f *fakeTerminalState) install(t *testing.T) {
	t.Helper()
	previousIs, previousGet := terminalIsTerminal, terminalGetState
	previousMakeRaw, previousRestore := terminalMakeRaw, terminalRestore
	t.Cleanup(func() {
		terminalIsTerminal, terminalGetState = previousIs, previousGet
		terminalMakeRaw, terminalRestore = previousMakeRaw, previousRestore
	})
	terminalIsTerminal = func(int) bool { return f.isTerminal }
	terminalGetState = func(int) (*term.State, error) {
		if f.getErr != nil {
			return nil, f.getErr
		}
		return &term.State{}, nil
	}
	terminalMakeRaw = func(int) (*term.State, error) {
		if f.makeRawErr != nil {
			return nil, f.makeRawErr
		}
		return &term.State{}, nil
	}
	terminalRestore = func(fd int, _ *term.State) error {
		f.restored = append(f.restored, fd)
		return f.restoreErr
	}
}

func TestTerminalSettingsAreRestoredOnceForATerminal(t *testing.T) {
	for _, tc := range []struct {
		name       string
		restoreErr error
	}{
		{name: "restored"},
		// A restore that fails is reported, not retried: the second attempt
		// would fail the same way and the caller is already on its way out.
		{name: "restore failed", restoreErr: errors.New("ioctl failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeTerminalState{isTerminal: true, restoreErr: tc.restoreErr}
			fake.install(t)
			restore := saveTerminalState(7)
			if len(fake.restored) != 0 {
				t.Fatalf("restored before the terminal was handed back: %v", fake.restored)
			}
			restore()
			restore()
			if len(fake.restored) != 1 || fake.restored[0] != 7 {
				t.Fatalf("restored %v, want the saved descriptor exactly once", fake.restored)
			}
		})
	}
}

func TestNoTerminalSettingsAreRestoredWithoutAReadableTerminal(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeTerminalState
	}{
		{"not a terminal", &fakeTerminalState{isTerminal: false}},
		{"unreadable state", &fakeTerminalState{isTerminal: true, getErr: errors.New("ioctl failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.fake.install(t)
			saveTerminalState(7)()
			if len(tc.fake.restored) != 0 {
				t.Fatalf("restored %v without a saved state", tc.fake.restored)
			}
		})
	}
}

// The terminal sends Ctrl+C and Ctrl+\ to the whole foreground process group,
// which includes the CLI as well as the plugin that forwards them to the
// remote shell. Without a handler the default action would kill this test
// binary, so surviving the signals is the assertion.
func TestTheInteractiveShellSurvivesTerminalInterrupts(t *testing.T) {
	fake := &fakeTerminalState{isTerminal: true}
	fake.install(t)
	tty, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tty.Close(); err != nil {
			t.Errorf("close tty: %v", err)
		}
	})

	err = runInteractiveShell(tty, func() error {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT} {
			if err := syscall.Kill(os.Getpid(), sig); err != nil {
				return fmt.Errorf("send %v: %w", sig, err)
			}
		}
		// Signal delivery is asynchronous; give it time to arrive while the
		// session is still attached. The test cannot wait on its own
		// signal.Notify channel: any registration disables the default
		// action process-wide, so the test would pass without the fix.
		time.Sleep(200 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatalf("interactive shell: %v", err)
	}
}

// session-manager-plugin leaves the terminal configured for the remote shell.
// The close prompt runs on the same terminal afterwards, so the settings must
// be back before the attachment call returns, however the session ended.
func TestTheInteractiveShellHandsBackTheTerminalBeforeItReturns(t *testing.T) {
	for _, attachErr := range []error{nil, errors.New("plugin exited")} {
		t.Run(fmt.Sprintf("session ended with %v", attachErr), func(t *testing.T) {
			fake := &fakeTerminalState{isTerminal: true}
			fake.install(t)
			tty, err := os.CreateTemp(t.TempDir(), "tty")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tty.Close() })

			attached := false
			err = runInteractiveShell(tty, func() error {
				attached = true
				if len(fake.restored) != 0 {
					t.Error("terminal was restored while the session was still attached")
				}
				return attachErr
			})
			if !attached {
				t.Fatal("the interactive session was not attached")
			}
			if !errors.Is(err, attachErr) {
				t.Fatalf("attachment error = %v, want %v", err, attachErr)
			}
			if len(fake.restored) != 1 || fake.restored[0] != int(tty.Fd()) {
				t.Fatalf("restored %v, want the session terminal exactly once", fake.restored)
			}
		})
	}
}
