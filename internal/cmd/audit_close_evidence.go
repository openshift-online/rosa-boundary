package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

var auditAccessPoint = regexp.MustCompile(`^fsap-[0-9a-f]{8,}$`)

type auditCloseAttempt struct {
	AccessPoint  string `json:"access_point_id"`
	Attempt      string `json:"attempt_id"`
	RequestToken string `json:"request_token"`
}

type auditCloseCleanup struct {
	DirectoryRetained  bool `json:"directory_retained"`
	AccessPointDeleted bool `json:"access_point_deleted"`
}

func runAuditCloseEvidence(cmd *cobra.Command, cluster, investigation string) error {
	cfg, deployment, account, err := auditConfig(cmd, true)
	if err != nil {
		return err
	}
	bucket := account + "-" + deployment + "-" + cfg.Region
	client := s3.NewFromConfig(cfg)
	get := func(key string, limit int64) ([]byte, error) {
		return readAuditCloseDocument(cmd.Context(), client, bucket, account, key, limit)
	}
	result := struct {
		Status    string `json:"close_status"`
		Evidence  string `json:"close_evidence"`
		Directory string `json:"directory,omitempty"`
		Note      string `json:"note"`
	}{Status: "unknown", Evidence: "not_published", Note: "Reaper close evidence describes the investigation at close, not any task upload. This command does not recheck backup bytes."}
	if flagString(cmd, "out") == "" {
		return inputError(cmd, errors.New("--out is required"))
	}
	statusBytes, err := get("_boundary-close/status/"+cluster+"/"+investigation+".json", 16<<10)
	var missing *types.NoSuchKey
	switch {
	case errors.As(err, &missing):
	case auditAccessDenied(err):
		result.Evidence = "access_denied"
	case err != nil:
		return errors.New("could not read close status")
	default:
		var status struct {
			auditCloseAttempt
			auditCloseCleanup
			Version            int    `json:"schema_version"`
			Kind               string `json:"kind"`
			Cluster            string `json:"cluster_id"`
			Investigation      string `json:"investigation_id"`
			Status             string `json:"status"`
			ReceiptKey         string `json:"receipt_key"`
			VerificationSHA256 string `json:"verification_sha256"`
		}
		if json.Unmarshal(statusBytes, &status) != nil || status.Version != 1 || status.Kind != "close_status" ||
			status.Cluster != cluster || status.Investigation != investigation || status.Status == "" {
			return errors.New("invalid close status for this investigation")
		}
		result.Status = status.Status
		files := map[string][]byte{"close-status.json": statusBytes}
		if status.ReceiptKey != "" {
			bundle, err := readAuditCloseBundle(get, bucket, deployment, cluster, investigation, status.auditCloseAttempt, status.ReceiptKey, status.VerificationSHA256, status.Status, status.auditCloseCleanup)
			if err != nil {
				return err
			}
			for name, data := range bundle {
				files[name] = data
			}
			result.Evidence = "downloaded"
		}
		result.Directory, err = auditDownloadDir(cmd)
		if err != nil {
			return err
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(result.Directory, name), data, 0600); err != nil {
				writeErr := fmt.Errorf("could not save private close evidence: %w", err)
				if err := os.RemoveAll(result.Directory); err != nil {
					return errors.Join(writeErr, fmt.Errorf("could not remove incomplete private export %q: %w", result.Directory, err))
				}
				return writeErr
			}
		}
	}
	return auditOutput(cmd, result, func() error {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Close status: %s; close evidence: %s\n%s\n", result.Status, result.Evidence, result.Note)
		if err == nil && result.Directory != "" {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Private download: %s\n", result.Directory)
		}
		return err
	})
}

func readAuditCloseBundle(get func(string, int64) ([]byte, error), bucket, deployment, cluster, investigation string, attempt auditCloseAttempt, receiptKey, verificationDigest, status string, cleanup auditCloseCleanup) (map[string][]byte, error) {
	invalid := errors.New("close evidence does not match the investigation's recorded attempt")
	if !auditAccessPoint.MatchString(attempt.AccessPoint) || !auditAttemptID.MatchString(attempt.Attempt) ||
		!auditAttemptID.MatchString(attempt.RequestToken) || !auditSHA256.MatchString(verificationDigest) {
		return nil, invalid
	}
	receiptDir := "_boundary-close/" + attempt.AccessPoint + "/"
	// Derive every key locally; never follow an arbitrary location from a record.
	receiptFile, underAccessPoint := strings.CutPrefix(receiptKey, receiptDir)
	seal, isJSON := strings.CutSuffix(receiptFile, ".json")
	if !underAccessPoint || !isJSON || !auditAttemptID.MatchString(seal) {
		return nil, invalid
	}
	receiptBytes, err := get(receiptKey, 16<<10)
	if err != nil {
		return nil, auditCloseReadError(err)
	}
	var receipt struct {
		auditCloseAttempt
		auditCloseCleanup
		CleanupComplete *bool  `json:"cleanup_complete"`
		Version         int    `json:"schema_version"`
		Assurance       string `json:"assurance"`
		Status          string `json:"status"`
		Cluster         string `json:"cluster_id"`
		Investigation   string `json:"investigation_id"`
		Deployment      string `json:"deployment"`
		Seal            string `json:"seal"`
		ManifestRef     string `json:"manifest_ref"`
		VerificationRef string `json:"verification_ref"`
		ManifestSHA256  string `json:"manifest_sha256"`
	}
	prefix := "_boundary-close/evidence/" + attempt.AccessPoint + "/attempts/" + attempt.Attempt + "/"
	const source = "source-manifest.json"
	const proof = "verification.json"
	uri := "s3://" + bucket + "/" + prefix
	if json.Unmarshal(receiptBytes, &receipt) != nil || receipt.auditCloseAttempt != attempt || receipt.Version != 2 ||
		receipt.Assurance != "observed-quiescence" || receipt.Status != "verified" || receipt.Seal != seal ||
		receipt.Cluster != cluster || receipt.Investigation != investigation || receipt.Deployment != deployment ||
		receipt.ManifestRef != uri+source || receipt.VerificationRef != uri+proof || !auditSHA256.MatchString(receipt.ManifestSHA256) {
		return nil, invalid
	}
	if receipt.CleanupComplete == nil || (status != "completed" && status != "cleanup_incomplete") ||
		*receipt.CleanupComplete != (status == "completed") || receipt.auditCloseCleanup != cleanup {
		return nil, errors.New("close status and receipt cleanup results are out of sync; retry the export")
	}
	verification, err := get(prefix+proof, 8<<20)
	if err != nil {
		return nil, auditCloseReadError(err)
	}
	var verified struct {
		Kind           string `json:"kind"`
		SourceSHA256   string `json:"source_sha256"`
		ManifestSHA256 string `json:"manifest_sha256"`
	}
	if fmt.Sprintf("%x", sha256.Sum256(verification)) != verificationDigest || json.Unmarshal(verification, &verified) != nil ||
		verified.Kind != "close_verification" || verified.ManifestSHA256 != receipt.ManifestSHA256 {
		return nil, invalid
	}
	manifest, err := get(prefix+source, 8<<20)
	if err != nil {
		return nil, auditCloseReadError(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(manifest)) != verified.SourceSHA256 {
		return nil, invalid
	}
	return map[string][]byte{"close-receipt.json": receiptBytes, source: manifest, proof: verification}, nil
}

func auditCloseReadError(err error) error {
	if auditAccessDenied(err) {
		return errors.New("access denied reading published close evidence")
	}
	return errors.New("published close evidence is missing or unreadable")
}

func readAuditCloseDocument(ctx context.Context, client *s3.Client, bucket, account, key string, limit int64) ([]byte, error) {
	obj, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key, ExpectedBucketOwner: &account})
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(obj.Body, limit+1))
	closeErr := obj.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || obj.ContentLength != nil && int64(len(data)) != *obj.ContentLength {
		return nil, errors.New("incomplete or oversized close evidence document")
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}
