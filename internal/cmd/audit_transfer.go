package cmd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/spf13/cobra"
)

const auditTransferDir = ".boundary-download"

func approveAuditDownload(cmd *cobra.Command, source string, total int64, listedAll bool) error {
	size := fmt.Sprintf("%d bytes (%.2f MiB)", total, float64(total)/(1<<20))
	if !listedAll {
		size += " (accessible objects only; listing was incomplete)"
	}
	out := cmd.ErrOrStderr()
	if _, err := fmt.Fprintf(out, "Task escrow download from %s: %s\n", source, size); err != nil {
		return err
	}
	if flagBool(cmd, "yes") {
		return nil
	}
	if _, err := fmt.Fprint(out, "Proceed with download? [y/N] "); err != nil {
		return err
	}
	answer, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	default:
		return errors.New("download not approved (use --yes for unattended downloads)")
	}
}

func openAuditTransfer(dir, plan string, resume bool) (*os.Root, func(), error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, nil, errors.New("download directory must be a private directory (0700)")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	closeRoot := true
	defer func() {
		if closeRoot {
			_ = root.Close()
		}
	}()
	marker := auditTransferDir + "/plan"
	if resume {
		st, err := root.Lstat(auditTransferDir)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return nil, nil, errors.New("no private download checkpoint in --resume directory")
		}
	} else {
		if err := root.Mkdir(auditTransferDir, 0700); err != nil {
			return nil, nil, err
		}
		if err := root.WriteFile(marker, []byte(plan), 0600); err != nil {
			return nil, nil, err
		}
	}
	// shortcut: an ungraceful process kill can leave this lock; remove it only after checking no download is running.
	lock := auditTransferDir + "/lock"
	f, err := root.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, fmt.Errorf("lock private download directory: %w", err)
	}
	_ = f.Close()
	if saved, err := root.ReadFile(marker); err != nil || string(saved) != plan {
		_ = root.Remove(lock)
		return nil, nil, errors.New("download selection or S3 objects changed; start a new download with --out")
	}
	closeRoot = false
	return root, func() {
		_ = root.Remove(lock)
		_ = root.Close()
	}, nil
}

type auditTransferDiagnostic string

func (e auditTransferDiagnostic) Error() string { return string(e) }

func auditTransferCause(err error) error {
	// SDK and filesystem errors can contain private object names and paths.
	var safe auditTransferDiagnostic
	var response *smithyhttp.ResponseError
	var operation *smithy.OperationError
	var file *os.PathError
	var link *os.LinkError
	switch {
	case errors.As(err, &safe):
		return safe
	case errors.As(err, &file):
		return fmt.Errorf("local file %s: %w", file.Op, file.Err)
	case errors.As(err, &link):
		return fmt.Errorf("local file %s: %w", link.Op, link.Err)
	case errors.As(err, &response):
		return fmt.Errorf("S3 read failed (HTTP %d)", response.HTTPStatusCode())
	case errors.As(err, &operation):
		return errors.New("S3 read request failed")
	case errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("S3 response body: %w", io.ErrUnexpectedEOF)
	default:
		return errors.New("could not read S3 response body")
	}
}

func downloadAuditArtifact(ctx context.Context, client *s3.Client, root *os.Root, input s3.GetObjectInput, rel string, index int, size int64, measure bool, progress func(int64)) (auditMeasurement, string, error) {
	var result auditMeasurement
	// S3 keys are untrusted. Localize rejects traversal without normalizing it away.
	path, err := filepath.Localize(rel)
	if err != nil || strings.ContainsAny(rel, "\\\r\n") {
		return result, "", auditTransferDiagnostic("unsafe S3 artifact path")
	}
	partial := fmt.Sprintf("%s/%d.part", auditTransferDir, index)
	versionPath := partial + ".version"
	var offset int64
	st, err := root.Lstat(partial)
	if err == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > size {
			return result, "", auditTransferDiagnostic("invalid partial artifact")
		}
		offset = st.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, "", err
	}
	final, err := root.Lstat(path)
	switch {
	case err == nil:
		if st == nil || !final.Mode().IsRegular() || !os.SameFile(st, final) || offset != size {
			return result, "", auditTransferDiagnostic("artifact destination already exists or has changed")
		}
	case !errors.Is(err, os.ErrNotExist):
		return result, "", err
	}
	var version string
	if final != nil || (offset > 0 && offset < size) {
		data, err := root.ReadFile(versionPath)
		if err != nil {
			return result, "", err
		}
		version = string(data)
	}
	if final == nil {
		if offset == size {
			offset = 0 // A full-sized partial without a committed file was not verified.
		}
		progress(offset)
		var contentRange string
		if offset > 0 {
			input.Range = aws.String(fmt.Sprintf("bytes=%d-", offset))
			contentRange = fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size)
		}
		obj, err := client.GetObject(ctx, &input)
		if err != nil {
			return result, "", err
		}
		defer func() { _ = obj.Body.Close() }()
		remaining := size - offset
		if obj.ContentLength == nil || *obj.ContentLength != remaining || aws.ToString(obj.ContentRange) != contentRange ||
			aws.ToString(obj.ETag) != aws.ToString(input.IfMatch) || offset > 0 && aws.ToString(obj.VersionId) != version {
			return result, "", auditTransferDiagnostic("S3 artifact response does not match the download plan")
		}
		if offset == 0 {
			version = aws.ToString(obj.VersionId)
			if err := root.WriteFile(versionPath, []byte(version), 0600); err != nil {
				return result, "", err
			}
		}
		flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
		if offset == 0 {
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		}
		f, err := root.OpenFile(partial, flags, 0600)
		if err != nil {
			return result, "", err
		}
		w := &auditTransferWriter{file: f, bytes: offset, progress: progress}
		n, copyErr := io.Copy(w, io.LimitReader(obj.Body, remaining+1))
		if copyErr == nil && n != remaining {
			copyErr = auditTransferDiagnostic("S3 artifact body length changed")
		}
		if copyErr != nil && (ctx.Err() == nil || n >= remaining) {
			// Keep only a partial prefix from graceful cancellation, not bytes from a failed response.
			copyErr = errors.Join(copyErr, f.Truncate(offset))
		}
		if err := errors.Join(copyErr, f.Close()); err != nil {
			return result, "", err
		}
		if err := root.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return result, "", err
		}
		// Link without overwriting; the link also marks this exact checkpoint file complete.
		if err := root.Link(partial, path); err != nil {
			return result, "", err
		}
	}
	progress(size)
	if measure {
		f, err := root.Open(path)
		if err != nil {
			return result, "", err
		}
		digest := sha256.New()
		length, err := io.Copy(digest, f)
		if err := errors.Join(err, f.Close()); err != nil {
			return result, "", err
		}
		result = auditMeasurement{length, fmt.Sprintf("%x", digest.Sum(nil))}
	}
	return result, version, nil
}

type auditTransferWriter struct {
	file     *os.File
	bytes    int64
	last     time.Time
	progress func(int64)
}

func (w *auditTransferWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	w.bytes += int64(n)
	if now := time.Now(); now.Sub(w.last) >= sessionStartWaveInterval {
		w.last = now
		w.progress(w.bytes)
	}
	return n, err
}
