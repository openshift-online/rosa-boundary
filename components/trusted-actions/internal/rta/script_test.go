package rta

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
)

func TestScriptRun_UsageAndValidationAreJSON(t *testing.T) {
	valid := "parallel_groups: {a: [{name: first, action: get, on_error: stop}]}"
	for _, tc := range []struct {
		name string
		yaml string
		args []string
		key  string
	}{
		{name: "help", args: []string{"run", "--help"}, key: "help"},
		{name: "subcommand", args: []string{"unknown"}},
		{name: "missing file argument", args: []string{"run"}},
		{name: "missing flags", args: []string{"run", "missing.yaml"}},
		{name: "unknown flag", args: []string{"run", "missing.yaml", "--force"}},
		{name: "invalid global flag", args: []string{"--timeout=oops", "run", "missing.yaml"}},
		{name: "missing file", args: []string{"run", "missing.yaml", "--cluster=c", "--audit-reference-link=OHSS-1234"}},
		{name: "missing groups", yaml: "{}"},
		{name: "empty group", yaml: "parallel_groups: {a: []}"},
		{name: "missing name", yaml: "parallel_groups: {a: [{action: get, on_error: stop}]}"},
		{name: "missing on_error", yaml: "parallel_groups: {a: [{name: first, action: get}]}"},
		{name: "null action", yaml: "parallel_groups: {a: [null, {name: first, action: get, on_error: stop}]}"},
		{name: "invalid on_error", yaml: "parallel_groups: {a: [{name: first, action: get, on_error: abort}]}"},
		{name: "invalid params", yaml: "parallel_groups: {a: [{name: first, action: get, on_error: stop, params: [x]}]}"},
		{name: "invalid action identifier", yaml: "parallel_groups: {a: [{name: first, action: ../get, on_error: stop}]}"},
		{name: "unknown field", yaml: "parallel_groups: {a: [{name: first, action: get, on_error: stop, force: true}]}"},
		{name: "extra document", yaml: valid + "\n---\n{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.args
			if tc.yaml != "" {
				// A valid specification would fail at client setup instead.
				args = []string{"run", writeScriptFile(t, tc.yaml), "--cluster=c", "--audit-reference-link=OHSS-1234", "--token=test", "--server="}
			}
			stdout, err := execute(t, append([]string{"script"}, args...)...)
			key := tc.key
			if key == "" {
				key = "error"
				if !errors.Is(err, ErrReported) {
					t.Fatalf("expected reported error, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			var doc map[string]string
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil || doc[key] == "" {
				t.Fatalf("expected JSON %s, got %q (%v)", key, stdout, err)
			}
			if tc.yaml != "" && strings.Contains(doc[key], "server URL is required") {
				t.Fatalf("invalid YAML reached client setup: %s", stdout)
			}
		})
	}
}

func TestScriptRun_ParallelGroupsAndFailurePolicies(t *testing.T) {
	path := writeScriptFile(t, `parallel_groups:
  stopped:
    - {name: stop-first, action: stop-first, on_error: stop}
    - {name: never, action: never, on_error: continue}
  continued:
    - {name: continue-first, action: continue-first, on_error: continue}
    - {name: read-pods, action: get, on_error: stop, params: {resource: pods}}
`)
	server := scriptTestServer(t)
	stdout, err := execute(t, "script", "run", path, "--cluster=c", "-l", "https://example.pagerduty.com/incidents/PABC123", "--token=test", "--server="+server.URL, "--timeout=8s")
	if !errors.Is(err, ErrReported) {
		t.Fatalf("expected a failed batch, got %v", err)
	}
	var doc struct {
		Groups map[string][]scriptResult `json:"parallel_groups"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("invalid JSON report %q: %v", stdout, err)
	}
	for group, want := range map[string][]string{"stopped": {"stop-first:failed", "never:skipped"}, "continued": {"continue-first:failed", "read-pods:succeeded"}} {
		got := doc.Groups[group]
		if len(got) != len(want) {
			t.Fatalf("group %s: got %+v", group, got)
		}
		for i, result := range got {
			if result.Name+":"+result.Result != want[i] {
				t.Errorf("group %s result %d: got %+v, want %s", group, i, result, want[i])
			}
			if result.Result != "skipped" && (result.Output == nil || result.Output.Message != "server output") {
				t.Errorf("group %s result %d missing action output: %+v", group, i, result)
			}
		}
	}
}

func TestScriptRun_ExecutionResults(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failRequest string
	}{
		{name: "success"},
		{name: "submission failure", failRequest: http.MethodPost},
		{name: "output failure", failRequest: http.MethodGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.New()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == tc.failRequest:
					http.Error(w, "API unavailable", http.StatusServiceUnavailable)
				case r.Method == http.MethodPost && r.URL.Path == basePath+"/get/run":
					_ = json.NewEncoder(w).Encode(openapi.Execution{Id: id, Status: "succeeded"})
				case r.Method == http.MethodGet && r.URL.Path == basePath+"/runs/"+id.String()+"/output":
					_ = json.NewEncoder(w).Encode(openapi.ExecutionOutput{Message: "server output"})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			path := writeScriptFile(t, "parallel_groups: {reads: [{name: pods, action: get, on_error: stop}]}")
			stdout, err := execute(t, "script", "run", path, "--cluster=c", "-l", "OHSS-1234", "--token=test", "--server="+server.URL)
			want := scriptResult{Name: "pods", Result: "succeeded", Execution: &openapi.Execution{Id: id, Status: "succeeded"}, Output: &openapi.ExecutionOutput{Message: "server output"}}
			var wantErr error
			if tc.failRequest != "" {
				want.Result, want.Output, wantErr = "error", nil, ErrReported
			}
			if tc.failRequest == http.MethodPost {
				want.Execution = nil
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("got command error %v, want %v; stdout: %s", err, wantErr, stdout)
			}
			var doc struct {
				Groups map[string][]scriptResult `json:"parallel_groups"`
			}
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("invalid JSON report %q: %v", stdout, err)
			}
			got := doc.Groups["reads"]
			if len(got) != 1 {
				t.Fatalf("missing action result: %s", stdout)
			}
			if (got[0].Error != "") != (wantErr != nil) {
				t.Errorf("unexpected error field: %s", stdout)
			}
			got[0].Error = ""
			if !reflect.DeepEqual(got[0], want) {
				t.Errorf("unexpected action result: %s", stdout)
			}
		})
	}
}

func TestScriptRun_SkipsAfterUnknownOutcome(t *testing.T) {
	for _, failPoll := range []bool{false, true} {
		name := "submission"
		if failPoll {
			name = "polling"
		}
		t.Run(name, func(t *testing.T) {
			id := uuid.New()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case basePath + "/get/run":
					if failPoll {
						_ = json.NewEncoder(w).Encode(openapi.Execution{Id: id, Status: "running"})
					} else {
						http.Error(w, "bad gateway", http.StatusBadGateway)
					}
				case basePath + "/runs/" + id.String():
					http.Error(w, "forbidden", http.StatusForbidden)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			path := writeScriptFile(t, `parallel_groups:
  reads:
    - {name: first, action: get, on_error: continue}
    - {name: next, action: never, on_error: continue}
`)
			stdout, err := execute(t, "script", "run", path, "--cluster=c", "-l", "OHSS-1234", "--token=test", "--server="+server.URL, "--timeout=8s")
			if !errors.Is(err, ErrReported) {
				t.Fatalf("expected a failed batch, got %v", err)
			}
			var doc struct {
				Groups map[string][]scriptResult `json:"parallel_groups"`
			}
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("invalid JSON report %q: %v", stdout, err)
			}
			got := doc.Groups["reads"]
			if len(got) != 2 || got[0].Result != "error" || !strings.Contains(got[0].Error, "outcome unknown") || got[1].Result != "skipped" {
				t.Fatalf("expected an unknown outcome and skipped successor: %s", stdout)
			}
		})
	}
}

func scriptTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	firstID := uuid.New()
	var firstRequests atomic.Int32
	var polls atomic.Int32
	var polled atomic.Bool
	bothSubmitted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, basePath)
		encoder := json.NewEncoder(w)
		switch {
		case r.Method == http.MethodPost:
			checkScriptRequest(t, r, path)
			if path == "/stop-first/run" || path == "/continue-first/run" {
				if firstRequests.Add(1) == 2 {
					close(bothSubmitted)
				}
				select {
				case <-bothSubmitted:
				case <-r.Context().Done():
					return
				}
			}
			status, id := openapi.ExecutionStatus("succeeded"), uuid.New()
			switch path {
			case "/stop-first/run":
				status = "failed"
			case "/continue-first/run":
				status, id = "running", firstID
			case "/get/run":
				if !polled.Load() {
					t.Error("next action submitted before the first reached a terminal status")
				}
			case "/never/run":
				t.Error("stopped group submitted another action")
			}
			_ = encoder.Encode(openapi.Execution{Id: id, Status: status})
		case path == "/runs/"+firstID.String():
			if polls.Add(1) == 1 {
				// Simulate a connection dropping before the full response arrives.
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				return
			}
			polled.Store(true)
			_ = encoder.Encode(openapi.Execution{Id: firstID, Status: "timed_out"})
		case strings.HasSuffix(path, "/output"):
			_ = encoder.Encode(openapi.ExecutionOutput{Message: "server output"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func checkScriptRequest(t *testing.T, r *http.Request, path string) {
	t.Helper()
	if r.Header.Get("Authorization") != "Bearer test" {
		t.Error("request did not use the configured token")
	}
	var req openapi.ExecutionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TargetCluster != "c" || req.AuditReferenceLink != "https://example.pagerduty.com/incidents/PABC123" {
		t.Errorf("invalid execution request: %+v (%v)", req, err)
	}
	if path == "/get/run" && (req.Params == nil || (*req.Params)["resource"] != "pods" || (*req.Params)["version"] != "v1") {
		t.Errorf("unexpected parameters: %+v", req.Params)
	}
}

func writeScriptFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "actions.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
