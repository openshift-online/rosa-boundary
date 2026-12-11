package rta

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
)

//nolint:gocyclo // One scenario checks cursor and tracked state across multiple HTTP polls.
func TestExecutionTailPoll(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 123456000, time.UTC)
	makeRun := func(created time.Time, status openapi.ExecutionStatus) openapi.Execution {
		return openapi.Execution{Id: uuid.New(), Action: "get", CreatedAt: created, Status: status, TargetCluster: "one"}
	}
	old := makeRun(base, "pending")
	history := makeRun(base.Add(-time.Second), "succeeded")
	newTime := base.Add(time.Second)
	burst := make([]openapi.Execution, 0, 13)
	for range 13 {
		burst = append(burst, makeRun(newTime, "succeeded"))
	}
	missing, failed := burst[0], burst[1]
	failed.Status = "failed"
	reason := "action denied"
	failed.Reason = &reason
	burst[1] = failed
	lateTie := makeRun(newTime, "succeeded")
	var phase int
	outputReads := make(map[string]int)
	var pages []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test" {
			t.Errorf("expected authenticated GET: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, basePath+"/runs")
		switch {
		case path == "":
			q := r.URL.Query()
			wantSince := ""
			if phase == 1 || phase == 2 {
				wantSince = old.CreatedAt.Format(time.RFC3339Nano)
			} else if phase >= 3 {
				wantSince = newTime.Format(time.RFC3339Nano)
			}
			if q.Get("target") != "one" || q.Get("since") != wantSince || q.Get("limit") != "10" {
				t.Errorf("phase %d: incorrect list query: %s", phase, q.Encode())
			}
			page, _ := strconv.Atoi(q.Get("page"))
			pages = append(pages, page)
			if phase == 1 && page == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			items := []openapi.Execution{old, history}
			switch phase {
			case 1, 2:
				items = append(append([]openapi.Execution(nil), burst...), old)
			case 3, 4:
				items = append(append([]openapi.Execution(nil), burst...), lateTie)
			}
			start := max(0, page-1) * 10
			end := min(start+10, len(items))
			if start > end {
				t.Errorf("unexpected page %d", page)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = writeJSON(w, openapi.ExecutionList{Items: items[start:end], Total: len(items), HasMore: end < len(items)})
		case path == "/"+old.Id.String():
			updated := old
			updated.Status = "running"
			if phase >= 3 {
				updated.Status = "succeeded"
			}
			_ = writeJSON(w, updated)
		case strings.HasSuffix(path, "/output"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/output")
			outputReads[id]++
			if id == missing.Id.String() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = writeJSON(w, openapi.ExecutionOutput{Message: "output for " + id, Resources: []map[string]any{{"kind": "Pod"}}})
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, WithToken("test"))
	if err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	tail := executionTail{client: client, cluster: "one", out: &out, diagnostics: &diagnostics,
		seen: make(map[uuid.UUID]bool), tracked: make(map[uuid.UUID]openapi.Execution)}
	if err := tail.snapshot(t.Context(), tailDefaultLines, false); err != nil {
		t.Fatal(err)
	}
	snapshot := out.String()
	if lines := strings.Count(snapshot, "\n"); lines != 2 || !strings.Contains(snapshot, old.Id.String()+"  get  "+base.Format(time.RFC3339Nano)+"  pending") {
		t.Fatalf("unexpected snapshot: %q", snapshot)
	}
	for step := 1; step <= 4; step++ {
		phase = step
		pages = nil
		if err := tail.poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(pages) != "[1 2]" {
			t.Fatalf("phase %d: pages = %v", phase, pages)
		}
		if step == 1 && (out.String() != snapshot || !strings.Contains(diagnostics.String(), "503")) {
			t.Fatal("interrupted pagination should leave the snapshot intact and report a retry")
		}
	}
	for _, run := range append(burst, old, lateTie) {
		id := run.Id.String()
		if strings.Count(out.String(), id+"  get") != 1 || strings.Count(out.String(), id+"  result:") != 1 {
			t.Errorf("expected exactly one listing and result for %s", id)
		}
		if run.Status != "failed" && outputReads[id] != 1 {
			t.Errorf("expected one output request for %s, got %d", id, outputReads[id])
		}
	}
	if outputReads[history.Id.String()] != 0 || outputReads[failed.Id.String()] != 0 {
		t.Fatal("unexpected output fetch for historical terminal run or failure")
	}
	for _, want := range []string{`"kind": "Pod"`, "output for " + old.Id.String(), reason, "No output available."} {
		if strings.Count(out.String(), want) == 0 {
			t.Errorf("missing %q", want)
		}
	}
	if len(tail.tracked) != 0 {
		t.Errorf("finished runs still tracked: %d", len(tail.tracked))
	}
}

func TestExecutionTailCommand(t *testing.T) {
	cmd := NewCommand()
	cmd.SetArgs([]string{"execution", "tail", "--cluster", " "})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "--cluster") {
		t.Fatalf("expected cluster validation, got %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != basePath+"/runs" || r.URL.RawQuery != "limit=10&page=1&target=one" || r.Header.Get("Authorization") != "Bearer test" {
			t.Errorf("unexpected snapshot request: %s", r.URL)
		}
		_ = writeJSON(w, openapi.ExecutionList{})
	}))
	defer server.Close()
	var out bytes.Buffer
	cmd = NewCommand()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"execution", "tail", "--cluster", "one", "--no-follow", "--server", server.URL, "--token", "test"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if out.String() != "No runs yet.\n" {
		t.Errorf("unexpected snapshot: %q", out.String())
	}

	out.Reset()
	cmd = NewCommand()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"execution", "tail", "--cluster", "one", "-n", "0", "--no-follow"})
	if err := cmd.ExecuteContext(t.Context()); err != nil || out.Len() != 0 {
		t.Fatalf("zero-line snapshot: output %q, error %v", out.String(), err)
	}

	cmd = NewCommand()
	cmd.SetArgs([]string{"execution", "tail", "--cluster", "one", "--lines=-1"})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "--lines must be non-negative") {
		t.Fatalf("expected lines validation, got %v", err)
	}
}

func TestExecutionTailLookback(t *testing.T) {
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	runs := make([]openapi.Execution, 105)
	for i := range runs {
		runs[i] = openapi.Execution{Id: uuid.New(), Action: "get", CreatedAt: stamp.Add(-time.Duration(max(0, i-11)) * time.Second), Status: "failed"}
	}
	newRun := openapi.Execution{Id: uuid.New(), Action: "get", CreatedAt: stamp, Status: "failed"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		items := runs
		if q.Get("since") == stamp.Format(time.RFC3339Nano) {
			items = append(items[:12:12], newRun)
		}
		page, _ := strconv.Atoi(q.Get("page"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if page < 1 || limit < 1 || limit > 100 || (page-1)*limit >= len(items) {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		start, end := (page-1)*limit, min(page*limit, len(items))
		_ = writeJSON(w, openapi.ExecutionList{Items: items[start:end], Total: len(items), HasMore: end < len(items)})
	}))
	defer server.Close()

	t.Run("snapshot across pages", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewCommand()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"execution", "tail", "--cluster", "one", "-n", "102", "--no-follow", "--server", server.URL, "--token", "test"})
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		var want strings.Builder
		for _, run := range runs[:102] {
			fmt.Fprintf(&want, "%s  get  %s  failed\n", run.Id, run.CreatedAt.Format(time.RFC3339Nano))
		}
		if out.String() != want.String() {
			t.Fatalf("expected only the newest 102 runs in order, got:\n%s", out.String())
		}
	})

	t.Run("zero lines follows only new runs", func(t *testing.T) {
		client, err := NewClient(server.URL, WithToken("test"))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		var out bytes.Buffer
		tail := executionTail{client: client, cluster: "one", out: &out, diagnostics: &out,
			seen: make(map[uuid.UUID]bool), tracked: make(map[uuid.UUID]openapi.Execution)}
		if err := tail.snapshot(t.Context(), 0, false); err != nil || out.Len() != 0 {
			t.Fatalf("zero-line snapshot: output %q, error %v", out.String(), err)
		}
		if err := tail.poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("%s  get  %s  failed\n%s  result: failed\n", newRun.Id, stamp.Format(time.RFC3339Nano), newRun.Id)
		if out.String() != want {
			t.Fatalf("follow output = %q, want %q", out.String(), want)
		}
	})
}
