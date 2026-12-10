package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Terminal decoration is best effort; only diagnostic payload writes return errors.
type operationProgress struct {
	out     io.Writer
	started time.Time
	stop    func()

	mu        sync.Mutex
	completed int
	frame     int
	label     string
}

const (
	sessionStartWaveInterval = 125 * time.Millisecond
	clearSessionStatusLine   = "\r\x1b[2K"
	removeSessionStatusRow   = clearSessionStatusLine + "\x1b[1A"
	waveBlue                 = "\x1b[94m"
	resetColor               = "\x1b[39m"
	scanlineTide             = "⎽⎽⎼⎻⎺⎺⎻⎼"
)

const (
	sandTan           = "\x1b[38;2;210;180;140m"
	trunkBrown        = "\x1b[38;2;139;90;43m"
	palmGreen         = "\x1b[92m"
	sessionReadyBeach = "                          " + palmGreen + `_\|/_` + resetColor + "\n" +
		"                           " + palmGreen + `/|\` + resetColor + "\n" +
		"Session ready!              " + trunkBrown + "|" + resetColor + "\n" +
		"                 " + sandTan + "___" + resetColor + "🦀" + sandTan + "______" + trunkBrown + "|" + sandTan + "___" + resetColor + "\n" +
		waveBlue + scanlineTide + scanlineTide + sandTan + "/" + resetColor
)

type operationProgressKey struct{}

// Opt in for user-visible workflows, not authentication, internal calls, or
// polling by itself. Shared phases stay silent on paths that do not opt in.
func usesOperationProgress(cmd *cobra.Command, args []string) bool {
	switch cmd.CommandPath() {
	case "rosa-boundary investigation close":
		return !flagBool(cmd, "status") && !flagBool(cmd, "dry-run") // preview, then submit
	case "rosa-boundary session create":
		return !flagBool(cmd, "no-wait") && (!flagBool(cmd, "no-connect") || flagString(cmd, "with-credentials") == "ocm")
	case "rosa-boundary session credentials configure ocm":
		return len(args) != 0 // authorize, then install
	default:
		return false
	}
}

func progressFor(ctx context.Context) *operationProgress {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(operationProgressKey{}).(*operationProgress)
	return p
}

func newOperationProgress(format string) *operationProgress {
	fd := int(os.Stderr.Fd())
	if format != "text" || os.Getenv("TERM") == "dumb" || !term.IsTerminal(fd) {
		return nil
	}
	width, _, _ := term.GetSize(fd)
	if width < 68 {
		return nil
	}
	return &operationProgress{out: os.Stderr}
}

func (p *operationProgress) draw() {
	track := sessionStartTrack(p.completed, p.frame)
	seconds := int(time.Since(p.started) / time.Second)
	_, _ = fmt.Fprintf(p.out, "%s%d:%02d  [%s]  %s", clearSessionStatusLine, seconds/60, seconds%60, track, p.label)
}

func sessionStartTrack(completed, frame int) string {
	crab := completed * 4
	wave := []rune(scanlineTide)
	var track strings.Builder
	track.WriteString(waveBlue)
	for i := 0; i <= 16; i++ {
		if i == crab {
			track.WriteString(resetColor + "🦀" + waveBlue)
		}
		if i < 16 {
			track.WriteRune(wave[(i+frame)%len(wave)])
		}
	}
	track.WriteString(resetColor)
	return track.String()
}

// Write prints a complete diagnostic above the live row, without adding a
// newline for the status itself. It serializes with animation ticks.
func (p *operationProgress) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.label == "" {
		return p.out.Write(b)
	}
	_, _ = fmt.Fprint(p.out, removeSessionStatusRow)
	n, err := p.out.Write(b)
	if err == nil {
		_, _ = fmt.Fprintln(p.out)
		p.draw()
	}
	return n, err
}

func (p *operationProgress) phase(completed int, label string) {
	if p == nil {
		return
	}
	if p.stop == nil {
		p.started = time.Now()
		p.stop = p.start()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.label == "" {
		_, _ = fmt.Fprintln(p.out) // Reserve a blank separator above the live row.
	}
	p.completed, p.label = max(p.completed, completed), label
	p.draw()
}

// pause removes the separator and live row before a prompt, shell, or result
// that writes directly to the terminal. A later phase can resume the display.
func (p *operationProgress) pause() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.label != "" {
		_, _ = fmt.Fprint(p.out, removeSessionStatusRow)
		p.label = ""
	}
}

func (p *operationProgress) close() {
	if p != nil && p.stop != nil {
		p.stop()
		p.stop = nil
	}
}

func (p *operationProgress) start() func() {
	restore := output.UseDiagnosticWriter(p)
	stopCh, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(sessionStartWaveInterval)
		defer tick.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tick.C:
				p.mu.Lock()
				if p.label != "" {
					p.frame++
					p.draw()
				}
				p.mu.Unlock()
			}
		}
	}()
	return func() {
		close(stopCh)
		<-done
		// Erase before subsequent diagnostics can bypass this writer.
		p.pause()
		restore()
	}
}
