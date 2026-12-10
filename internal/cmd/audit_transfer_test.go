package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditTaskEscrowApprovalAndResume(t *testing.T) {
	parent := t.TempDir()
	const prefix = "cluster/INV-1/" + testAuditPath
	const payload = "abcdef"
	var mode atomic.Int32
	var reads atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			writeAuditFixture(t, w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case r.URL.Query().Has("list-type"):
			etag := `"test"`
			if mode.Load() == 2 {
				etag = `"changed"`
			}
			writeAuditFixture(t, w, `<ListBucketResult><Contents><Key>%s/workspace/a</Key><Size>6</Size><ETag>"test"</ETag></Contents><Contents><Key>%s/workspace/b</Key><Size>6</Size><ETag>%s</ETag></Contents></ListBucketResult>`, prefix, prefix, etag)
		default:
			reads.Add(1)
			if r.Header.Get("If-Match") != `"test"` {
				t.Errorf("GET missing ETag condition")
			}
			w.Header().Set("ETag", `"test"`)
			w.Header().Set("X-Amz-Version-Id", "original")
			switch mode.Load() {
			case 1:
				w.Header().Set("Content-Length", "6")
				if strings.HasSuffix(r.URL.Path, "/a") {
					writeAuditFixture(t, w, "%s", payload)
					return
				}
				writeAuditFixture(t, w, "%s", payload[:3])
				w.(http.Flusher).Flush()
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					parts, _ := filepath.Glob(filepath.Join(parent, "boundary-audit-*", auditTransferDir, "1.part"))
					if len(parts) == 1 {
						if st, err := os.Stat(parts[0]); err == nil && st.Size() == 3 {
							cancel()
							<-r.Context().Done()
							return
						}
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Error("did not observe the partial download")
				cancel()
			case 3, 4:
				if !strings.HasSuffix(r.URL.Path, "/b") || r.Header.Get("Range") != "bytes=3-" {
					t.Errorf("resume requested wrong object or offset: %s %q", r.URL.Path, r.Header.Get("Range"))
				}
				if mode.Load() == 4 {
					w.Header().Set("X-Amz-Version-Id", "different")
				}
				w.Header().Set("Content-Range", "bytes 3-5/6")
				w.Header().Set("Content-Length", "3")
				w.WriteHeader(http.StatusPartialContent)
				writeAuditFixture(t, w, "%s", payload[3:])
			default:
				t.Error("unexpected artifact GET")
				w.WriteHeader(http.StatusBadRequest)
			}
		}
	})
	run := func(ctx context.Context, answer string, dest ...string) (string, error) {
		root := buildRootCommand()
		var stderr bytes.Buffer
		root.SetErr(&stderr)
		root.SetOut(&bytes.Buffer{})
		root.SetIn(strings.NewReader(answer))
		root.SetArgs(append([]string{"audit", "artifacts", "--task-escrow", "--region", "us-east-1", "--stage", "dev", "--cluster-id", "cluster", "--investigation-id", "INV-1"}, dest...))
		err := root.ExecuteContext(ctx)
		return stderr.String(), err
	}
	if diag, err := run(context.Background(), "n\n", "--out", parent); err == nil || !strings.Contains(diag, "12 bytes") || reads.Load() != 0 {
		t.Fatalf("declined download: %v, %s, GETs=%d", err, diag, reads.Load())
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("decline created files: %v, %v", entries, err)
	}
	mode.Store(1)
	diag, err := run(ctx, "y\n", "--out", parent)
	if !errors.Is(err, context.Canceled) || !strings.Contains(diag, "--resume") || reads.Load() != 2 {
		t.Fatalf("interruption: %v, %s, GETs=%d", err, diag, reads.Load())
	}
	dirs, err := filepath.Glob(filepath.Join(parent, "boundary-audit-*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("saved download: %v, %v", dirs, err)
	}
	dir := dirs[0]
	if _, err := os.Stat(filepath.Join(dir, testAuditPath, "workspace", "b")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial file published as complete: %v", err)
	}
	mode.Store(2)
	if _, err := run(context.Background(), "", "--resume", dir, "--yes"); err == nil || !strings.Contains(err.Error(), "changed") || reads.Load() != 2 {
		t.Fatalf("changed object accepted: %v, GETs=%d", err, reads.Load())
	}
	mode.Store(4)
	if _, err := run(context.Background(), "", "--resume", dir, "--yes"); err == nil || reads.Load() != 3 {
		t.Fatalf("changed response version accepted: %v, GETs=%d", err, reads.Load())
	}
	mode.Store(3)
	if _, err := run(context.Background(), "", "--resume", dir, "--yes"); err != nil || reads.Load() != 4 {
		t.Fatalf("resume: %v, GETs=%d", err, reads.Load())
	}
	for _, name := range []string{"a", "b"} {
		data, err := os.ReadFile(filepath.Join(dir, testAuditPath, "workspace", name))
		if err != nil || string(data) != payload {
			t.Fatalf("final artifact %s: %q, %v", name, data, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, auditTransferDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checkpoint still present: %v", err)
	}
}
