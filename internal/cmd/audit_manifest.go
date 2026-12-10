package cmd

import (
	"encoding/json/v2"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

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
