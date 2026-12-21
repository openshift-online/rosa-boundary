package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
)

func TestSessionFileTransferStreamsLargeFile(t *testing.T) {
	const size = 18 << 20
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + i/17)
	}
	want := sha256.Sum256(data)

	transfer := &sessionFileTransfer{
		maxOutput: uploadMaxOutput,
		runPlugin: func(_ context.Context, _ string, _ *awsclient.ExecuteCommandSession, _ *awsclient.TemporaryCredentials, stdin io.Reader, stdout, _ io.Writer) error {
			if _, err := fmt.Fprintln(stdout, uploadReadyMarker); err != nil {
				return err
			}
			received := sha256.New()
			count, err := io.CopyN(received, stdin, size)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(stdout, "%s %d %x\n", uploadSuccessMarker, count, received.Sum(nil))
			return err
		},
	}

	got, err := transfer.upload(context.Background(), "us-east-1", &awsclient.ExecuteCommandSession{}, &awsclient.TemporaryCredentials{}, bytes.NewReader(data), size, io.Discard)
	if err != nil {
		t.Fatalf("upload large stream: %v", err)
	}
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want %x", got, want)
	}
}

// Session Manager ends the session once the plugin's stdin reaches EOF, so a
// receiver that has not yet printed its result is cut off. The fake plugin
// models that: if stdin closes before the receiver starts reporting, it
// writes nothing more.
func TestSessionFileTransferKeepsInputOpenUntilReceiverConfirms(t *testing.T) {
	const payload = "hello\n"
	want := sha256.Sum256([]byte(payload))
	var closedEarly atomic.Bool

	transfer := &sessionFileTransfer{
		maxOutput: uploadMaxOutput,
		runPlugin: func(_ context.Context, _ string, _ *awsclient.ExecuteCommandSession, _ *awsclient.TemporaryCredentials, stdin io.Reader, stdout, _ io.Writer) error {
			if _, err := fmt.Fprintln(stdout, uploadReadyMarker); err != nil {
				return err
			}
			received := sha256.New()
			count, err := io.CopyN(received, stdin, int64(len(payload)))
			if err != nil {
				return err
			}
			// stdout is a pipe, so this write returns only after the CLI has
			// read it. The CLI reads output again only after its post-stream
			// step, so any early close of stdin has already happened here.
			if _, err := io.WriteString(stdout, "\n"); err != nil {
				return err
			}
			var confirming atomic.Bool
			confirmed := make(chan error, 1)
			timer := time.AfterFunc(100*time.Millisecond, func() {
				confirming.Store(true)
				_, err := fmt.Fprintf(stdout, "%s %d %x\n", uploadSuccessMarker, count, received.Sum(nil))
				confirmed <- err
			})
			defer timer.Stop()
			// Blocks until the CLI closes stdin. An early close is already
			// pending, so this returns at once without waiting on the timer.
			if _, err := io.Copy(io.Discard, stdin); err != nil {
				return fmt.Errorf("drain upload input: %w", err)
			}
			if !confirming.Load() {
				closedEarly.Store(true)
				return nil // session ended before the receiver could report
			}
			return <-confirmed
		},
	}

	got, err := transfer.upload(context.Background(), "us-east-1", &awsclient.ExecuteCommandSession{}, &awsclient.TemporaryCredentials{}, strings.NewReader(payload), int64(len(payload)), io.Discard)
	if closedEarly.Load() {
		t.Fatal("upload closed stdin before the receiver confirmed the file")
	}
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want %x", got, want)
	}
}

func TestSessionFileTransferRejectsRemoteDigestMismatch(t *testing.T) {
	transfer := &sessionFileTransfer{
		maxOutput: uploadMaxOutput,
		runPlugin: func(_ context.Context, _ string, _ *awsclient.ExecuteCommandSession, _ *awsclient.TemporaryCredentials, stdin io.Reader, stdout, _ io.Writer) error {
			_, _ = fmt.Fprintln(stdout, uploadReadyMarker)
			if _, err := io.CopyN(io.Discard, stdin, 4); err != nil {
				return err
			}
			_, err := fmt.Fprintf(stdout, "%s 4 %064x\n", uploadSuccessMarker, 0)
			return err
		},
	}
	_, err := transfer.upload(context.Background(), "us-east-1", &awsclient.ExecuteCommandSession{}, &awsclient.TemporaryCredentials{}, strings.NewReader("data"), 4, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 differs") {
		t.Fatalf("expected remote digest mismatch, got %v", err)
	}
}

func TestSessionUploadCommandCarriesPathAsData(t *testing.T) {
	const remotePath = "/tmp/file 'with quotes'; $(touch /tmp/unintended)"
	command := sessionUploadCommand(remotePath, 1234, false)
	encodedPath := base64.StdEncoding.EncodeToString([]byte(remotePath))
	if strings.Contains(command, remotePath) || !strings.Contains(command, encodedPath) {
		t.Fatal("remote path was not carried as base64 data")
	}
	for _, expected := range []string{"stty raw -echo", "head -c 1234", "ln -T", uploadReadyMarker, uploadSuccessMarker} {
		if !strings.Contains(command, expected) {
			t.Errorf("receiver command is missing %q", expected)
		}
	}
}

func TestSessionUploadReceiverCommitsVerifiedBytes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("receiver depends on GNU coreutils used in the Boundary container")
	}
	remotePath := filepath.Join(t.TempDir(), "uploaded file 'with quotes'.bin")
	payload := []byte{0, 1, 0x7f, 0x80, 0xff, '\n', 0, 'x'}
	output, err := runLocalUploadReceiver(t, remotePath, payload, false)
	if err != nil {
		t.Fatalf("run upload receiver: %v; output %q", err, output)
	}
	got, err := os.ReadFile(remotePath)
	if err != nil {
		t.Fatalf("read committed file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("committed bytes = %v, want %v", got, payload)
	}
	digest := sha256.Sum256(payload)
	if !strings.Contains(string(output), fmt.Sprintf("%s %d %x", uploadSuccessMarker, len(payload), digest)) {
		t.Fatalf("receiver did not confirm size and SHA-256: %q", output)
	}

	rejectedOutput, err := runLocalUploadReceiver(t, remotePath, []byte("replacement"), false)
	if err == nil || !strings.Contains(string(rejectedOutput), uploadErrorMarker+" destination_exists") {
		t.Fatalf("existing destination was not rejected: err=%v output=%q", err, rejectedOutput)
	}
	got, err = os.ReadFile(remotePath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("rejected upload changed destination: bytes=%v err=%v", got, err)
	}

	replacement := []byte("replacement")
	output, err = runLocalUploadReceiver(t, remotePath, replacement, true)
	if err != nil {
		t.Fatalf("overwrite upload: %v; output %q", err, output)
	}
	got, err = os.ReadFile(remotePath)
	if err != nil || !bytes.Equal(got, replacement) {
		t.Fatalf("overwrite result = %v, want %v (err %v)", got, replacement, err)
	}
}

func runLocalUploadReceiver(t *testing.T, path string, payload []byte, overwrite bool) ([]byte, error) {
	t.Helper()
	binDir := t.TempDir()
	stty := filepath.Join(binDir, "stty")
	if err := os.WriteFile(stty, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/sh", "-c", sessionUploadScript(path, int64(len(payload)), overwrite))
	command.Env = []string{"HOME=" + t.TempDir(), "PATH=" + binDir + ":/usr/bin:/bin"}
	command.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, stderr.String())
	}
	return stdout.Bytes(), err
}

func TestSessionUploadRejectsFIFOWithoutWaitingForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runSessionUpload(&cobra.Command{}, []string{"session", path}) }()
	select {
	case err := <-done:
		if err == nil || err.Error() != "local source must be a regular file" {
			t.Fatalf("unexpected result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked opening a FIFO")
	}
}

func TestValidateSessionUploadPath(t *testing.T) {
	for _, path := range []string{"", "folder/", "file\nname", "file\x1bname"} {
		if err := validateSessionUploadPath(path); err == nil {
			t.Errorf("accepted invalid remote path %q", path)
		}
	}
	for _, path := range []string{"/tmp/file", "relative file.bin", "/tmp/file;$(id)"} {
		if err := validateSessionUploadPath(path); err != nil {
			t.Errorf("rejected valid literal path %q: %v", path, err)
		}
	}
}

func TestSessionUploadCommandIsAvailableWithoutAuthentication(t *testing.T) {
	stdout, err := runTestCLI(t, "session", "upload", "--help")
	if err != nil {
		t.Fatalf("show session upload help: %v", err)
	}
	for _, want := range []string{"upload <session-id> <local-file> [remote-path]", "--overwrite", "raw bytes", "SHA-256"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("session upload help missing %q: %s", want, stdout)
		}
	}
}
