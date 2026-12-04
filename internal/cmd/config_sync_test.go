package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openshift-online/rosa-boundary/internal/config"
)

func TestConfigSyncHTTPS(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	catalog, err := os.ReadFile("../config/testdata/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(catalog), "example-stage\n", "example-stage-new\n", 1)
	_, newProfile, ok := strings.Cut(string(catalog), "  stage-east:\n")
	if !ok {
		t.Fatal("catalog fixture is missing stage-east")
	}
	updated += "  stage-west:\n" + newProfile
	var serveUpdate atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/valid":
			if serveUpdate.Load() {
				_, _ = w.Write([]byte(updated))
			} else {
				_, _ = w.Write(catalog)
			}
		case "/invalid":
			_, _ = w.Write([]byte("<html>not YAML</html>"))
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	if err := saveTestProfile("stage-east", config.Config{Project: "local-collision"}, true, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rosa-boundary", "config.yaml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, route string
		args        []string
		wantStatus  int
		wantJSON    map[string]any
	}{
		{"dry run", "/valid", []string{"--dry-run"}, 0, map[string]any{"blocked": true, "saved": false}},
		{"conflict", "/valid", nil, 1, nil},
		{"invalid response", "/invalid", nil, 1, nil},
		{"redirect", "/redirect", nil, 1, nil},
		{"approved import", "/valid", []string{"--overwrite"}, 0, map[string]any{"saved": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := buildRootCommand()
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetIn(strings.NewReader("fixture-token\n"))
			args := []string{"config", "sync-profiles", "--url", server.URL + tc.route, "--token-stdin", "--output=json"}
			if status := executeRoot(root, append(args, tc.args...)...); status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (stdout: %s)", status, tc.wantStatus, &out)
			}
			assertOneJSON(t, out.String(), tc.wantJSON)
			if tc.wantStatus != 0 {
				var result map[string]json.RawMessage
				if err := json.Unmarshal(out.Bytes(), &result); err != nil || result["error"] == nil {
					t.Fatalf("expected JSON error envelope; got %s (%v)", &out, err)
				}
			}
			if tc.wantJSON["saved"] != true {
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("config changed without an approved import: %v", err)
				}
			}
		})
	}
	t.Run("text preview names new and clean updates", func(t *testing.T) {
		serveUpdate.Store(true)
		root := buildRootCommand()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetIn(strings.NewReader("fixture-token\n"))
		if status := executeRoot(root, "config", "sync-profiles", "--url", server.URL+"/valid", "--token-stdin", "--dry-run"); status != 0 {
			t.Fatalf("status = %d (stdout: %s)", status, &out)
		}
		for _, want := range []string{"  stage-east: update\n", "  stage-west: new\n"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("text preview missing %q: %s", want, &out)
			}
		}
	})
}
