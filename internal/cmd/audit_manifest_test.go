package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		{name: "list denied after first page", manifest: expected, files: []string{key}, fail: true, noReads: true},
		{name: "truncated", manifest: expected, files: []string{key}, fail: true},
		{name: "malformed", manifest: `null`, fail: true, noReads: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost:
					_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
				case r.URL.Query().Has("list-type"):
					if r.URL.Query().Has("continuation-token") {
						w.WriteHeader(http.StatusForbidden)
						_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code></Error>`)
						return
					}
					_, _ = fmt.Fprint(w, `<ListBucketResult>`)
					if tc.name == "list denied after first page" {
						_, _ = fmt.Fprint(w, `<IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken>`)
					}
					list := func(key string, size int) {
						_, _ = fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><ETag>"test"</ETag></Contents>`, key, size)
					}
					if tc.name == "ambiguous" || tc.selectAttempt {
						list(secondReport, len(report))
					}
					list(prefix+testAuditPath+"/report.json", len(report))
					for _, name := range tc.files {
						size := len(content)
						if tc.problem == "changed" {
							size = len("edited")
						}
						list(workspace+name, size)
					}
					_, _ = fmt.Fprint(w, `</ListBucketResult>`)
				default:
					if tc.noReads || strings.HasSuffix(r.URL.Path, secondReport) {
						t.Errorf("unexpected artifact download")
					}
					w.Header().Set("X-Amz-Version-Id", "observed-version")
					w.Header().Set("ETag", `"test"`)
					switch {
					case strings.HasSuffix(r.URL.Path, "/report.json"):
						_, _ = fmt.Fprint(w, report)
					case tc.name == "get denied":
						w.WriteHeader(http.StatusForbidden)
						_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code></Error>`)
					case tc.name == "truncated":
						w.Header().Set("Content-Length", "20")
						_, _ = fmt.Fprint(w, content)
					case tc.problem == "changed":
						_, _ = fmt.Fprint(w, "edited")
					default:
						_, _ = fmt.Fprint(w, content)
					}
				}
			})
			parent := t.TempDir()
			root := buildRootCommand()
			var out bytes.Buffer
			root.SetOut(&out)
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
			if (status != 0) != tc.fail || strings.Contains(out.String(), key) {
				t.Fatalf("unexpected exit %d: %s", status, &out)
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
			if attempt.Verification != tc.want || attempt.Download != wantDownload || attempt.Report != "unverified" || attempt.TransferRC == nil || *attempt.TransferRC != 0 {
				t.Fatalf("unexpected attempt: %+v", attempt)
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
