package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAuditArtifactsDefaultsToCloseEvidence(t *testing.T) {
	const (
		bucket     = "123456789012-rosa-boundary-dev-us-east-1"
		ap         = "fsap-1234abcd"
		statusKey  = "_boundary-close/status/cluster/INV-1.json"
		receiptKey = "_boundary-close/" + ap + "/" + testSeal + ".json"
		prefix     = "_boundary-close/evidence/" + ap + "/attempts/" + testAttempt + "/"
		manifest   = `{"kind":"close_source_manifest","entries":[{"key":"private-file"}]}`
	)
	digest := strings.Repeat("ab", 32)
	verification := fmt.Sprintf(`{"kind":"close_verification","source_sha256":"%x","manifest_sha256":%q}`, sha256.Sum256([]byte(manifest)), digest)
	status := fmt.Sprintf(`{"schema_version":1,"kind":"close_status","cluster_id":"cluster","investigation_id":"INV-1","status":"completed","access_point_id":%q,"attempt_id":%q,"request_token":%q,"receipt_key":%q,"verification_sha256":"%x"}`,
		ap, testAttempt, testRequest, receiptKey, sha256.Sum256([]byte(verification)))
	receipt := fmt.Sprintf(`{"schema_version":2,"assurance":"observed-quiescence","status":"verified","cleanup_complete":true,"cluster_id":"cluster","investigation_id":"INV-1","deployment":"rosa-boundary-dev","access_point_id":%q,"attempt_id":%q,"request_token":%q,"seal":%q,"manifest_ref":%q,"verification_ref":%q,"manifest_sha256":%q}`,
		ap, testAttempt, testRequest, testSeal, "s3://"+bucket+"/"+prefix+"source-manifest.json", "s3://"+bucket+"/"+prefix+"verification.json", digest)
	for _, tc := range []struct{ name, want string }{
		{"closed", "downloaded"}, {"pending", "not_published"}, {"missing", "not_published"}, {"denied", "access_denied"},
		{"cleanup incomplete", "downloaded"}, {"cleanup out of sync", ""}, {"cleanup fields disagree", ""},
		{"wrong investigation", ""}, {"redirected receipt", ""}, {"redirected manifest", ""}, {"changed proof", ""}, {"changed manifest", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, receipt := status, receipt
			if tc.name == "cleanup incomplete" || tc.name == "cleanup out of sync" {
				status = strings.Replace(status, `"completed"`, `"cleanup_incomplete"`, 1)
			}
			if tc.name == "cleanup incomplete" {
				receipt = strings.Replace(receipt, `"cleanup_complete":true`, `"cleanup_complete":false`, 1)
			}
			if tc.name == "cleanup fields disagree" {
				receipt = strings.Replace(receipt, `"cleanup_complete":true`, `"cleanup_complete":true,"access_point_deleted":true`, 1)
			}
			var reads atomic.Int32
			auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					writeAuditFixture(t, w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")
					return
				}
				if r.URL.Query().Has("list-type") || r.Header.Get("X-Amz-Expected-Bucket-Owner") != "123456789012" {
					t.Error("unexpected listing or unbound bucket owner")
				}
				key := strings.TrimPrefix(r.URL.Path, "/"+bucket+"/")
				reads.Add(1)
				var body string
				switch key {
				case statusKey:
					body = status
					switch tc.name {
					case "missing":
						w.WriteHeader(http.StatusNotFound)
						body = `<Error><Code>NoSuchKey</Code></Error>`
					case "denied":
						w.WriteHeader(http.StatusForbidden)
						body = `<Error><Code>AccessDenied</Code></Error>`
					case "pending":
						body = `{"schema_version":1,"kind":"close_status","cluster_id":"cluster","investigation_id":"INV-1","status":"verifying"}`
					case "wrong investigation":
						body = strings.ReplaceAll(status, "INV-1", "INV-2")
					case "redirected receipt":
						body = strings.ReplaceAll(status, receiptKey, "cluster/INV-1/report.json")
					}
				case receiptKey:
					body = receipt
					if tc.name == "redirected manifest" {
						body = strings.ReplaceAll(receipt, bucket, "unrelated-bucket")
					}
				case prefix + "verification.json":
					body = verification
					if tc.name == "changed proof" {
						body += " "
					}
				case prefix + "source-manifest.json":
					body = manifest
					if tc.name == "changed manifest" {
						body += " "
					}
				default:
					t.Errorf("unexpected read: %s", key)
				}
				writeAuditFixture(t, w, "%s", body)
			})
			root := buildRootCommand()
			var out bytes.Buffer
			root.SetOut(&out)
			parent := t.TempDir()
			code := executeRoot(root, "audit", "artifacts", "--region", "us-east-1", "--stage", "dev", "--cluster-id", "cluster", "--investigation-id", "INV-1", "--out", parent, "--output", "json")
			if got := strings.Contains(out.String(), "private-file"); got || (code == 0) != (tc.want != "") {
				t.Fatalf("exit %d: %s", code, &out)
			}
			if tc.want == "" {
				if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
					t.Fatalf("failed retrieval wrote files: %v, %v", entries, err)
				}
				return
			}
			var result struct {
				Evidence  string `json:"close_evidence"`
				Directory string
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Evidence != tc.want {
				t.Fatalf("result: %s (%v)", &out, err)
			}
			if tc.want != "downloaded" {
				if n := reads.Load(); n != 1 {
					t.Fatalf("got %d reads, want only the close status", n)
				}
				return
			}
			for name, want := range map[string]string{"close-status.json": status, "close-receipt.json": receipt, "source-manifest.json": manifest, "verification.json": verification} {
				path := filepath.Join(result.Directory, name)
				if b, err := os.ReadFile(path); err != nil || string(b) != want {
					t.Fatalf("incorrect %s: %v", name, err)
				}
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
					t.Fatalf("%s not private: %v, %v", name, info, err)
				}
			}
		})
	}
}
