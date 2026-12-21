package cmd

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/openshift-online/rosa-boundary/internal/output"
)

// Terminal state access is indirected so tests can exercise the save, raw-mode
// and restore policy without a real terminal.
var (
	terminalIsTerminal = term.IsTerminal
	terminalGetState   = term.GetState
	terminalMakeRaw    = term.MakeRaw
	terminalRestore    = term.Restore
)

// restoreTerminalFunc returns the function that puts fd back into state. It is
// safe to call repeatedly, so a caller may restore as soon as it is done and
// still defer the same call for the paths it does not reach.
func restoreTerminalFunc(fd int, state *term.State) func() {
	var restoreOnce sync.Once
	return func() {
		restoreOnce.Do(func() {
			if err := terminalRestore(fd, state); err != nil {
				output.Warning("could not restore terminal state: %v", err)
			}
		})
	}
}

// saveTerminalState snapshots the settings of fd and returns the function that
// puts them back. A child process that reconfigures the terminal with stty —
// session-manager-plugin does — otherwise leaves it in whatever mode it exited
// with, so the next prompt on the same terminal reads Backspace and arrow keys
// as literal control characters instead of line edits.
//
// It is a no-op when fd is not a terminal or its state cannot be read: there
// is then nothing to put back, and the session must still run.
func saveTerminalState(fd int) func() {
	if !terminalIsTerminal(fd) {
		return func() {}
	}
	state, err := terminalGetState(fd)
	if err != nil {
		output.Warning("could not read terminal state: %v", err)
		return func() {}
	}
	return restoreTerminalFunc(fd, state)
}

// runInteractiveShell hands the terminal to the interactive session and takes
// it back afterwards, on every path out of the attachment, so the close prompt
// that follows runs on the terminal the SRE started with.
//
// The restore belongs here rather than in internal/aws: terminal policy is a
// CLI concern, and this is the only path that gives the plugin a terminal —
// the OCM credential transfer hands it pipes, and the process-replacing
// StartSessionManagerPlugin has no in-process life left to restore anything.
func runInteractiveShell(tty *os.File, attach func() error) error {
	restore := saveTerminalState(int(tty.Fd()))
	defer restore()
	// The plugin shares our process group, so the terminal delivers Ctrl+C
	// and Ctrl+\ to both. The plugin forwards them to the remote shell; catch
	// and discard them here so the default action does not kill the CLI.
	// Caught (not ignored) signals reset to default in the exec'd plugin.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGQUIT)
	defer signal.Stop(interrupts)
	return attach()
}
