package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestAuditArtifactsCutoff(t *testing.T) {
	const prefix = "cluster/INV-1/"
	const report = `{"status":"unverified","transfer_rc":0}`
	const key = "private-name.txt"
	const content = "cutoff"
	workspace := prefix + testAuditPath + "/workspace/"
	expected := fmt.Sprintf(`[{"key":%q,"length":%d,"sha256":"%x"}]`, key, len(content), sha256.Sum256([]byte(content)))
	secondReport := prefix + testAuditPath[:len(testAuditPath)-36] + "22222222-2222-3333-4444-555555555555/report.json"
	for _, tc := range []struct {
		name, manifest, want, problem, download string
		diagnostic, reportStatus                string
		files                                   []string
		selectAttempt, fail, noReads            bool
	}{
		{name: "no manifest", files: []string{key}, want: "not_checked"},
		{name: "text without manifest", files: []string{key}, want: "not_checked"},
		{name: "exact", manifest: expected, files: []string{key}, want: "matched"},
		{name: "missing", manifest: expected, want: "mismatch", problem: "missing"},
		{name: "extra", manifest: expected, files: []string{key, "extra.txt"}, want: "mismatch", problem: "extra"},
		{name: "workspace marker is extra", manifest: expected, files: []string{key, ""}, want: "mismatch", problem: "extra", download: "incomplete"},
		{name: "changed at same length", manifest: expected, files: []string{key}, want: "mismatch", problem: "changed"},
		{name: "ambiguous", manifest: expected, files: []string{key}, fail: true, noReads: true},
		{name: "explicit attempt", manifest: expected, files: []string{key}, selectAttempt: true, want: "matched"},
		{name: "get denied", manifest: `[]`, files: []string{key}, want: "not_checked", download: "incomplete"},
		{name: "report denied", manifest: expected, files: []string{key}, want: "matched", download: "incomplete", reportStatus: "not checked: access denied"},
		{name: "invalid report", files: []string{key}, want: "not_checked", reportStatus: "invalid"},
		{name: "traversal", files: []string{key, "../" + key}, fail: true, diagnostic: "unsafe S3 artifact path"},
		{name: "backslash", files: []string{key, `dir\` + key}, fail: true, diagnostic: "unsafe S3 artifact path"},
		{name: "duplicate destination", files: []string{key, key}, fail: true, diagnostic: "artifact destination already exists"},
		{name: "list denied after first page", manifest: expected, files: []string{key}, fail: true, noReads: true},
		{name: "truncated", manifest: expected, files: []string{key}, fail: true, diagnostic: "S3 response body: unexpected EOF"},
		{name: "changed ETag", files: []string{key}, fail: true, diagnostic: "S3 read failed (HTTP 412)"},
		{name: "malformed", manifest: `null`, fail: true, noReads: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := report
			if tc.name == "invalid report" {
				report = `not JSON`
			}
			auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
				write := func(format string, args ...any) { writeAuditFixture(t, w, format, args...) }
				switch {
				case r.Method == http.MethodPost:
					write(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
				case r.URL.Query().Has("list-type"):
					if r.URL.Query().Has("continuation-token") {
						w.WriteHeader(http.StatusForbidden)
						write(`<Error><Code>AccessDenied</Code></Error>`)
						return
					}
					write(`<ListBucketResult>`)
					if tc.name == "list denied after first page" {
						write(`<IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken>`)
					}
					list := func(key string, size int) {
						write(`<Contents><Key>%s</Key><Size>%d</Size><ETag>"test"</ETag></Contents>`, key, size)
					}
					if tc.name == "ambiguous" || tc.selectAttempt {
						list(secondReport, len(report))
					}
					list(prefix+testAuditPath+"/report.json", len(report))
					for _, name := range tc.files {
						size := len(content)
						if tc.name == "truncated" {
							size = 20
						}
						list(workspace+name, size)
					}
					write(`</ListBucketResult>`)
				default:
					if tc.noReads || strings.HasSuffix(r.URL.Path, secondReport) || strings.Contains(r.URL.Path, "../") || strings.Contains(r.URL.Path, `\`) {
						t.Errorf("unexpected artifact download")
					}
					w.Header().Set("X-Amz-Version-Id", "observed-version")
					w.Header().Set("ETag", `"test"`)
					isReport := strings.HasSuffix(r.URL.Path, "/report.json")
					switch {
					case tc.name == "report denied" && isReport, tc.name == "get denied" && !isReport:
						w.WriteHeader(http.StatusForbidden)
						write(`<Error><Code>AccessDenied</Code></Error>`)
					case isReport:
						write("%s", report)
					case tc.name == "changed ETag":
						w.WriteHeader(http.StatusPreconditionFailed)
						write(`<Error><Code>PreconditionFailed</Code><Message>%s</Message></Error>`, key)
					case tc.name == "truncated":
						w.Header().Set("Content-Length", "20")
						write(content)
					case tc.problem == "changed":
						write("edited")
					default:
						write(content)
					}
				}
			})
			parent := t.TempDir()
			root := buildRootCommand()
			var out, stderr bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&stderr)
			args := []string{"audit", "artifacts", "--task-escrow", "--cluster-id", "cluster", "--investigation-id", "INV-1", "--stage", "dev", "--region", "us-east-1", "--out", parent, "--yes"}
			if tc.name != "text without manifest" {
				args = append(args, "--output", "json")
			}
			if tc.manifest != "" {
				manifest := filepath.Join(t.TempDir(), "cutoff.json")
				if err := os.WriteFile(manifest, []byte(tc.manifest), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--manifest", manifest)
			}
			if tc.selectAttempt {
				args = append(args, "--attempt-id", filepath.Base(testAuditPath))
			}
			status := executeRoot(root, args...)
			if (status != 0) != tc.fail || strings.Contains(out.String()+stderr.String(), key) || !strings.Contains(out.String(), tc.diagnostic) {
				t.Fatalf("unexpected exit %d: %s %s", status, &out, &stderr)
			}
			if tc.fail {
				if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
					t.Fatalf("failed download left output: %v, %v", entries, err)
				}
				return
			}
			if tc.name == "text without manifest" {
				if !strings.Contains(out.String(), "Downloaded; completeness not checked.") {
					t.Fatal(out.String())
				}
				return
			}
			var result struct {
				Attempts   []auditAttempt
				Directory  string
				Comparison string `json:"comparison_file"`
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Attempts) != 1 {
				t.Fatalf("unexpected result: %s (%v)", &out, err)
			}
			attempt := result.Attempts[0]
			wantDownload := tc.download
			if wantDownload == "" {
				wantDownload = "downloaded"
			}
			wantReport := tc.reportStatus
			if wantReport == "" {
				wantReport = "unverified"
			}
			if attempt.Verification != tc.want || attempt.Download != wantDownload || attempt.Report != wantReport ||
				(wantReport == "unverified" && (attempt.TransferRC == nil || *attempt.TransferRC != 0)) {
				t.Fatalf("unexpected attempt: %+v", attempt)
			}
			for name, want := range map[string]string{"workspace/" + key: content, "report.json": report} {
				data, err := os.ReadFile(filepath.Join(result.Directory, testAuditPath, name))
				if (name == "report.json" && tc.name == "report denied") || (name != "report.json" && (!slices.Contains(tc.files, key) || tc.name == "get denied")) {
					if !errors.Is(err, os.ErrNotExist) {
						t.Errorf("unexpected file %s: %v", name, err)
					}
					continue
				}
				if name != "report.json" && tc.problem == "changed" {
					want = "edited"
				}
				if err != nil || string(data) != want {
					t.Errorf("incorrect downloaded %s: %v", name, err)
				}
			}
			if tc.want == "not_checked" {
				if result.Comparison != "" {
					t.Fatal("comparison emitted without complete verification")
				}
				return
			}
			if st, err := os.Stat(result.Comparison); err != nil || st.Mode().Perm() != 0600 {
				t.Fatalf("comparison not private: %v, %v", st, err)
			}
			data, err := os.ReadFile(result.Comparison)
			if err != nil {
				t.Fatal(err)
			}
			var evidence struct {
				Missing, Extra, Changed []string
				Versions                map[string]string `json:"version_ids_by_attempt_relative_key"`
			}
			if err := json.Unmarshal(data, &evidence); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(tc.files, key) && evidence.Versions["workspace/"+key] != "observed-version" {
				t.Fatal("comparison omitted observed version")
			}
			want := map[string][]string{"missing": {key}, "changed": {key}, "extra": {"extra.txt"}}
			if tc.name == "workspace marker is extra" {
				want["extra"] = []string{""}
			}
			for problem, got := range map[string][]string{"missing": evidence.Missing, "extra": evidence.Extra, "changed": evidence.Changed} {
				var expected []string
				if tc.problem == problem {
					expected = want[problem]
				}
				if !slices.Equal(got, expected) {
					t.Errorf("%s = %q, want %q", problem, got, expected)
				}
			}
		})
	}
}

func TestReadAuditManifestRejectsSpecialAndOversizedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuditManifest(t.Context(), path); !errors.Is(err, errAuditManifestFile) {
		t.Fatalf("FIFO: %v", err)
	}
	path += ".json"
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readAuditManifest(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read: %v", err)
	}
	if err := os.Truncate(path, auditManifestLimit+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuditManifest(t.Context(), path); !errors.Is(err, errAuditManifestFile) {
		t.Fatalf("oversized read: %v", err)
	}
}

func TestParseAuditManifestRejectsInvalidEntries(t *testing.T) {
	digest := strings.Repeat("0", 64)
	entry := fmt.Sprintf(`{"key":"file","length":0,"sha256":%q}`, digest)
	for _, item := range []string{
		strings.Replace(entry, `"length":0`, `"length":null`, 1),
		strings.Replace(entry, `"length":0`, `"length":-1`, 1),
		strings.Replace(entry, `"length":0`, `"length":0,"length":0`, 1),
		strings.Replace(entry, `"length":0`, `"length":0,"extra":0`, 1),
		strings.Replace(entry, digest, strings.Repeat("A", 64), 1),
		strings.Replace(entry, "file", `.kube/config`, 1),
		strings.Replace(entry, "file", `.config/ocm/ocm.json`, 1),
		strings.Replace(entry, "file", `escape/../file`, 1),
		strings.Replace(entry, "file", `\ud800`, 1),
		entry + "," + entry,
	} {
		if _, err := parseAuditManifest([]byte("[" + item + "]")); err == nil {
			t.Errorf("accepted invalid manifest: %s", item)
		}
	}
}
