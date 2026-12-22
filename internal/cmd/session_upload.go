package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

const (
	uploadReadyMarker   = "__ROSA_BOUNDARY_UPLOAD_READY__"
	uploadSuccessMarker = "__ROSA_BOUNDARY_UPLOAD_SUCCESS__"
	uploadErrorMarker   = "__ROSA_BOUNDARY_UPLOAD_ERROR__"
	uploadMaxOutput     = 64 * 1024
	uploadContainer     = "rosa-boundary"
)

type uploadPluginRunner func(context.Context, string, *awsclient.ExecuteCommandSession, *awsclient.TemporaryCredentials, io.Reader, io.Writer, io.Writer) error

type sessionFileTransfer struct {
	runPlugin uploadPluginRunner
	maxOutput int
}

func newSessionFileTransfer() *sessionFileTransfer {
	return &sessionFileTransfer{
		runPlugin: awsclient.RunSessionManagerPluginWithStreams,
		maxOutput: uploadMaxOutput,
	}
}

// upload streams one file through a single ECS Exec/Session Manager stdin
// channel. The receiver announces readiness only after disabling PTY line
// processing, then verifies the exact byte count and digest before commit.
func (t *sessionFileTransfer) upload(ctx context.Context, region string, session *awsclient.ExecuteCommandSession, credentials *awsclient.TemporaryCredentials, source io.Reader, size int64, stderr io.Writer) (string, error) {
	if size < 0 {
		return "", errors.New("local file has an invalid size")
	}
	runner := t.runPlugin
	if runner == nil {
		return "", errors.New("session upload runner is not configured")
	}
	if stderr == nil {
		stderr = io.Discard
	}
	maxOutput := t.maxOutput
	if maxOutput <= 0 {
		maxOutput = uploadMaxOutput
	}

	transferCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	pluginInput, inputWriter := io.Pipe()
	pluginOutput, outputWriter := io.Pipe()
	stopClosing := context.AfterFunc(transferCtx, func() {
		_ = inputWriter.CloseWithError(transferCtx.Err())
		_ = pluginOutput.CloseWithError(transferCtx.Err())
	})
	defer stopClosing()

	pluginResult := make(chan error, 1)
	go func() {
		err := runner(transferCtx, region, session, credentials, pluginInput, outputWriter, stderr)
		_ = outputWriter.CloseWithError(nil)
		pluginResult <- err
	}()
	defer func() {
		_ = inputWriter.Close()
		_ = pluginInput.Close()
		_ = pluginOutput.Close()
	}()

	var received bytes.Buffer
	buffer := make([]byte, 32*1024)
	localHash := sha256.New()
	readySent := false
	inputClosed := false
	var protocolErr error
	for {
		count, readErr := pluginOutput.Read(buffer)
		if count > 0 {
			if received.Len()+count > maxOutput {
				protocolErr = errors.New("session upload receiver output exceeded the safety limit")
				cancel()
				break
			}
			_, _ = received.Write(buffer[:count])
			data := received.Bytes()
			readyAt := bytes.Index(data, []byte(uploadReadyMarker))
			successAt := bytes.Index(data, []byte(uploadSuccessMarker))
			if bytes.Count(data, []byte(uploadReadyMarker)) > 1 || bytes.Count(data, []byte(uploadSuccessMarker)) > 1 {
				protocolErr = errors.New("session upload receiver sent duplicate protocol markers")
				cancel()
				break
			}
			if successAt >= 0 && (readyAt < 0 || successAt < readyAt) {
				protocolErr = errors.New("session upload receiver completed before accepting data")
				cancel()
				break
			}
			if bytes.Contains(data, []byte(uploadErrorMarker)) {
				protocolErr = remoteUploadError(data)
				cancel()
				break
			}
			if readyAt >= 0 && !readySent {
				written, err := io.CopyN(inputWriter, io.TeeReader(source, localHash), size)
				if err != nil {
					protocolErr = fmt.Errorf("cannot stream local file (%d of %d bytes sent): %w", written, size, err)
					_ = inputWriter.CloseWithError(err)
					cancel()
					break
				}
				// Keep plugin stdin open: closing it lets Session Manager end the
				// session before the receiver can report success.
				readySent = true
			}
			if readySent && !inputClosed && successAt >= 0 && bytes.IndexByte(data[successAt:], '\n') >= 0 {
				if err := inputWriter.Close(); err != nil {
					protocolErr = errors.New("cannot close session upload input")
					cancel()
					break
				}
				inputClosed = true
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				protocolErr = errors.New("cannot read session upload output")
			}
			break
		}
	}
	if !readySent {
		_ = inputWriter.CloseWithError(io.ErrClosedPipe)
	}
	if protocolErr != nil {
		cancel()
	}
	_ = pluginOutput.CloseWithError(io.ErrClosedPipe)
	pluginErr := <-pluginResult
	if protocolErr != nil {
		return "", protocolErr
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("session upload canceled: %w", err)
	}
	if pluginErr != nil {
		return "", fmt.Errorf("session manager plugin failed during upload: %w", pluginErr)
	}
	if !readySent {
		if err := remoteUploadError(received.Bytes()); err != nil {
			return "", err
		}
		return "", errors.New("session upload receiver did not become ready")
	}

	data := received.Bytes()
	successAt := bytes.Index(data, []byte(uploadSuccessMarker))
	if successAt < 0 {
		if err := remoteUploadError(data); err != nil {
			return "", err
		}
		return "", errors.New("session upload receiver did not confirm the file")
	}
	fields := strings.Fields(string(data[successAt+len(uploadSuccessMarker):]))
	if len(fields) < 2 {
		return "", errors.New("session upload receiver returned an invalid confirmation")
	}
	remoteSize, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || remoteSize != size {
		return "", errors.New("session upload verification failed: remote byte count differs")
	}
	remoteHash := strings.ToLower(fields[1])
	if len(remoteHash) != sha256.Size*2 {
		return "", errors.New("session upload receiver returned an invalid SHA-256 digest")
	}
	if _, err := hex.DecodeString(remoteHash); err != nil {
		return "", errors.New("session upload receiver returned an invalid SHA-256 digest")
	}
	localDigest := hex.EncodeToString(localHash.Sum(nil))
	if remoteHash != localDigest {
		return "", errors.New("session upload verification failed: remote SHA-256 differs")
	}
	return localDigest, nil
}

func remoteUploadError(output []byte) error {
	markerAt := bytes.Index(output, []byte(uploadErrorMarker))
	if markerAt < 0 {
		return nil
	}
	message := strings.Fields(string(output[markerAt+len(uploadErrorMarker):]))
	if len(message) == 0 {
		return errors.New("remote upload receiver failed")
	}
	switch message[0] {
	case "destination_exists":
		return errors.New("remote destination already exists; pass --overwrite to replace it")
	case "destination_is_directory":
		return errors.New("remote destination is a directory")
	case "staging_failed":
		return errors.New("remote upload could not create a temporary file")
	case "size_mismatch":
		return errors.New("remote upload received an incomplete file")
	case "install_failed":
		return errors.New("remote upload could not install the completed file")
	case "terminal_setup_failed":
		return errors.New("remote upload could not disable terminal line processing")
	default:
		return errors.New("remote upload receiver failed")
	}
}

func sessionUploadCommand(remotePath string, size int64, overwrite bool) string {
	return "runuser -u sre -- sh -c " + shellArgument(sessionUploadScript(remotePath, size, overwrite))
}

func sessionUploadScript(remotePath string, size int64, overwrite bool) string {
	pathEncoded := base64.StdEncoding.EncodeToString([]byte(remotePath))
	script := `set -eu
cd ~
fail() { printf '\n__ROSA_BOUNDARY_UPLOAD_ERROR__ %s\n' "$1"; exit 1; }
dest=$(printf %s ` + pathEncoded + ` | base64 -d) || fail invalid_path
[ -n "$dest" ] || fail invalid_path
[ ! -d "$dest" ] || fail destination_is_directory
`
	if !overwrite {
		script += `[ ! -e "$dest" ] && [ ! -L "$dest" ] || fail destination_exists
`
	}
	script += `tmp=$(mktemp -- "$dest.rosa-upload.XXXXXXXX") || fail staging_failed
committed=0
trap '[ "$committed" = 1 ] || rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
stty raw -echo || fail terminal_setup_failed
printf '\n__ROSA_BOUNDARY_UPLOAD_READY__\n'
head -c ` + strconv.FormatInt(size, 10) + ` > "$tmp"
actual_size=$(wc -c < "$tmp")
[ "$actual_size" -eq ` + strconv.FormatInt(size, 10) + ` ] || fail size_mismatch
hash_line=$(sha256sum -- "$tmp")
actual_hash=${hash_line%% *}
`
	if overwrite {
		script += `mv -fT -- "$tmp" "$dest" || fail install_failed
`
	} else {
		script += `ln -T -- "$tmp" "$dest" || fail destination_exists
rm -f -- "$tmp"
`
	}
	script += `committed=1
trap - EXIT
printf '\n__ROSA_BOUNDARY_UPLOAD_SUCCESS__ %s %s\n' "$actual_size" "$actual_hash"
`
	return script
}

func validateSessionUploadPath(path string) error {
	if path == "" || strings.HasSuffix(path, "/") || strings.ContainsFunc(path, unicode.IsControl) {
		return errors.New("remote path must name a file and cannot contain control characters")
	}
	return nil
}

func runSessionUpload(cmd *cobra.Command, args []string) (retErr error) {
	format, err := commandOutput(cmd)
	if err != nil {
		return err
	}
	localPath := args[1]
	remotePath := filepath.Base(localPath)
	if len(args) == 3 {
		remotePath = args[2]
	}
	if err := validateSessionUploadPath(remotePath); err != nil {
		return err
	}
	file, err := os.OpenFile(localPath, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- The operator explicitly selects the local upload source.
	if err != nil {
		return fmt.Errorf("cannot open local file: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("cannot close local upload source: %w", err))
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("cannot inspect local file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("local source must be a regular file")
	}

	authResult := getAuthResult(cmd)
	ecsClient := newCredentialECSClient(authResult)
	target, err := resolveSessionCloseTarget(cmd.Context(), ecsClient, args[0])
	if err != nil {
		return err
	}
	if err := requireSessionCreator(authResult.IDToken, target.CreatorSubject); err != nil {
		return err
	}
	newService := func(ctx context.Context) (closeService, error) { return newCloseService(ctx, cmd, authResult) }
	service, err := newService(cmd.Context())
	if err != nil {
		return fmt.Errorf("cannot verify close status; file was not uploaded: %w", err)
	}
	service, err = service.refreshIfExpired(cmd.Context(), newService)
	if err != nil {
		return fmt.Errorf("cannot verify close status; file was not uploaded: %w", err)
	}
	if err := requireOpenForJoin(cmd.Context(), service, target); err != nil {
		return err
	}

	progress := progressFor(cmd.Context())
	progress.phase(1, "Checking session readiness")
	task, err := ecsClient.DescribeTask(cmd.Context(), args[0])
	if err != nil {
		return fmt.Errorf("cannot describe session %s: %w", args[0], err)
	}
	if task.DesiredStatus != "RUNNING" {
		return fmt.Errorf("session %s is not intended to run (desired status: %q); file was not uploaded", args[0], task.DesiredStatus)
	}
	if task.Status != "RUNNING" {
		output.Status("Waiting for session to reach RUNNING state...")
		if err := ecsClient.WaitForRunning(cmd.Context(), args[0]); err != nil {
			return fmt.Errorf("session did not reach RUNNING state: %w", err)
		}
	}
	output.Status("Waiting for container exec agent...")
	if err := ecsClient.WaitForExecAgent(cmd.Context(), args[0], uploadContainer, 30*time.Second); err != nil {
		return fmt.Errorf("session exec agent is not ready: %w", err)
	}

	progress.phase(2, "Streaming file through ECS Exec")
	command := sessionUploadCommand(remotePath, info.Size(), flagBool(cmd, "overwrite"))
	session, err := ecsClient.ExecuteCommand(cmd.Context(), args[0], uploadContainer, command)
	if err != nil {
		return fmt.Errorf("ECS ExecuteCommand failed; file was not uploaded: %w", err)
	}
	progress.pause()
	transfer := newSessionFileTransfer()
	digest, err := transfer.upload(cmd.Context(), authResult.Config.AWSRegion, session, authResult.Credentials, file, info.Size(), cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	if format == "json" {
		return output.JSONTo(cmd.OutOrStdout(), map[string]any{
			"session_id": args[0], "remote_path": remotePath, "size_bytes": info.Size(), "sha256": digest, "status": "uploaded",
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Uploaded %q (%d bytes, sha256 %s)\n", remotePath, info.Size(), digest)
	return err
}

func validateSessionUploadArgs(cmd *cobra.Command, args []string) error {
	if len(args) < 2 || len(args) > 3 {
		return errors.New("expected <session-id> <local-file> [remote-path]")
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			return errors.New("session ID and file paths must not be empty")
		}
	}
	if len(args) == 3 {
		if err := validateSessionUploadPath(args[2]); err != nil {
			return err
		}
	}
	_, err := commandOutput(cmd)
	return err
}
