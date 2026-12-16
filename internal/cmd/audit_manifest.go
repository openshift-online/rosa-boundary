package cmd

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"
)

const auditManifestLimit = 8 << 20

var errAuditManifestFile = errors.New("cutoff manifest must be a readable regular file no larger than 8 MiB")

type auditManifestReader struct {
	ctx context.Context
	io.Reader
}

func (r auditManifestReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func readAuditManifest(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errAuditManifestFile
	}
	// Nonblocking open also rejects a FIFO substituted after the path check.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- The operator explicitly selects the local manifest.
	if err != nil {
		return nil, errAuditManifestFile
	}
	defer func() { _ = f.Close() }()
	st, err = f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > auditManifestLimit {
		return nil, errAuditManifestFile
	}
	data, err := io.ReadAll(io.LimitReader(auditManifestReader{ctx, f}, auditManifestLimit+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(data) > auditManifestLimit {
		return nil, errAuditManifestFile
	}
	return data, nil
}

var auditSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validAuditWorkspaceKey(key string) bool {
	if strings.ContainsAny(key, "\\") || strings.HasPrefix(key, ".config/ocm/") || strings.HasPrefix(key, ".kube/") {
		return false
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsFunc(part, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
	}
	return true
}

type auditMeasurement struct {
	Length int64
	SHA256 string
}

func parseAuditManifest(data []byte) (map[string]auditMeasurement, error) {
	invalid := errors.New("invalid cutoff manifest: expected unique eligible keys with nonnegative byte lengths and lowercase SHA-256 digests")
	var entries []struct {
		Key    string `json:"key"`
		Length *int64 `json:"length"`
		SHA256 string `json:"sha256"`
	}
	// JSON v2 rejects duplicate fields and invalid Unicode by default.
	if json.Unmarshal(data, &entries, json.RejectUnknownMembers(true)) != nil || entries == nil {
		return nil, invalid
	}
	expected := make(map[string]auditMeasurement, len(entries))
	for _, entry := range entries {
		if !validAuditWorkspaceKey(entry.Key) || entry.Length == nil || *entry.Length < 0 || !auditSHA256.MatchString(entry.SHA256) {
			return nil, invalid
		}
		if _, exists := expected[entry.Key]; exists {
			return nil, invalid
		}
		expected[entry.Key] = auditMeasurement{*entry.Length, entry.SHA256}
	}
	return expected, nil
}

const auditComparisonFile = "workspace-comparison.json"

func saveAuditComparison(root *os.Root, attemptURI, manifestDigest string, expected, actual map[string]auditMeasurement, versions map[string]string) (string, error) {
	result := struct {
		AttemptURI     string            `json:"attempt_uri"`
		ManifestSHA256 string            `json:"manifest_sha256"`
		Verification   string            `json:"verification"`
		Missing        []string          `json:"missing"`
		Extra          []string          `json:"extra"`
		Changed        []string          `json:"changed"`
		Versions       map[string]string `json:"version_ids_by_attempt_relative_key"`
	}{attemptURI, manifestDigest, "matched", []string{}, []string{}, []string{}, versions}
	for key, want := range expected {
		if got, exists := actual[key]; !exists {
			result.Missing = append(result.Missing, key)
		} else if want != got {
			result.Changed = append(result.Changed, key)
		}
	}
	for key := range actual {
		if _, exists := expected[key]; !exists {
			result.Extra = append(result.Extra, key)
		}
	}
	if len(result.Missing)+len(result.Extra)+len(result.Changed) > 0 {
		result.Verification = "mismatch"
	}
	slices.Sort(result.Missing)
	slices.Sort(result.Extra)
	slices.Sort(result.Changed)
	data, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	if err := root.WriteFile(auditComparisonFile, append(data, '\n'), 0600); err != nil {
		return "", err
	}
	return result.Verification, nil
}
