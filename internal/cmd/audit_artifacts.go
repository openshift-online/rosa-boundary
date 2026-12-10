package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/spf13/cobra"
)

var auditAttemptID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

const auditReceiptWarning = "A workspace match is not investigation closure; authoritative close receipts are under _boundary-close/."

type auditAttempt struct {
	Path         string `json:"path"`
	Download     string `json:"download_status"`
	Verification string `json:"verification"`
	Report       string `json:"report_status"`
	TransferRC   *int   `json:"transfer_rc,omitempty"`
}

func auditArtifactPath(key, prefix, task string) (string, string) {
	rel, ok := strings.CutPrefix(key, prefix)
	if !ok {
		return "", ""
	}
	p := strings.SplitN(rel, "/", 5)
	if len(p) != 5 || !auditDay.MatchString(p[0]) || !auditTaskID.MatchString(p[1]) ||
		(task != "" && p[1] != task) || p[2] != "attempts" || !auditAttemptID.MatchString(p[3]) {
		return "", ""
	}
	if p[4] != "report.json" && !strings.HasPrefix(p[4], "workspace/") {
		return "", ""
	}
	return strings.Join(p[:4], "/"), rel
}

func auditArtifactPrefixes(ctx context.Context, client *s3.Client, input s3.ListObjectsV2Input, task string) ([]string, error) {
	prefix := aws.ToString(input.Prefix)
	if task == "" {
		return []string{prefix}, nil
	}
	// The task ID doesn't encode the UTC upload date (which can differ from launch day).
	input.Delimiter = aws.String("/")
	pages := s3.NewListObjectsV2Paginator(client, &input)
	var prefixes []string
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, item := range page.CommonPrefixes {
			day, ok := strings.CutPrefix(aws.ToString(item.Prefix), prefix)
			if ok && auditDay.MatchString(strings.TrimSuffix(day, "/")) {
				prefixes = append(prefixes, prefix+strings.TrimSuffix(day, "/")+"/"+task+"/attempts/")
			}
		}
	}
	return prefixes, nil
}

func runAuditArtifacts(cmd *cobra.Command, _ []string) error {
	cluster, investigation, task := flagString(cmd, "cluster-id"), flagString(cmd, "investigation-id"), flagString(cmd, "task-id")
	if !auditID.MatchString(cluster) || !auditID.MatchString(investigation) || task != "" && !auditTaskID.MatchString(task) {
		return inputError(cmd, errors.New("valid --cluster-id and --investigation-id are required; --task-id must be a 32-character ECS task ID"))
	}
	attemptID := flagString(cmd, "attempt-id")
	if cmd.Flags().Changed("attempt-id") && !auditAttemptID.MatchString(attemptID) {
		return inputError(cmd, errors.New("--attempt-id must be an audit attempt UUID"))
	}
	if !flagBool(cmd, "task-escrow") && task == "" && attemptID == "" && !cmd.Flags().Changed("manifest") {
		return runAuditCloseEvidence(cmd, cluster, investigation)
	}
	var expected map[string]auditMeasurement
	var manifestDigest string
	if cmd.Flags().Changed("manifest") {
		data, err := os.ReadFile(flagString(cmd, "manifest"))
		if err != nil {
			return inputError(cmd, errors.New("cannot read private cutoff manifest"))
		}
		expected, err = parseAuditManifest(data)
		if err != nil {
			return inputError(cmd, err)
		}
		manifestDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	cfg, deployment, account, err := auditConfig(cmd, true)
	if err != nil {
		return err
	}
	dir, err := auditDownloadDir(cmd)
	if err != nil {
		return err
	}
	// Remove incomplete exports on fatal errors; never remove the caller's parent directory.
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	ctx := cmd.Context()
	bucket := account + "-" + deployment + "-" + cfg.Region
	prefix := cluster + "/" + investigation + "/"
	client := s3.NewFromConfig(cfg)
	input := s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix, ExpectedBucketOwner: &account}
	result := struct {
		Directory  string         `json:"directory"`
		Source     auditSource    `json:"source"`
		Note       string         `json:"note"`
		Attempts   []auditAttempt `json:"attempts"`
		Comparison string         `json:"comparison_file,omitempty"`
	}{Directory: dir, Source: auditSource{Source: "s3://" + bucket + "/" + prefix, Status: "checked"}, Note: auditReceiptWarning, Attempts: []auditAttempt{}}
	prefixes, err := auditArtifactPrefixes(ctx, client, input, task)
	if err != nil {
		if !auditAccessDenied(err) {
			return fmt.Errorf("list audit artifacts: %w", err)
		}
		result.Source.Status = "not checked: access denied"
	}
	type artifact struct {
		attempt int
		rel     string
	}
	var artifacts []artifact
	seen := map[string]int{}
	for _, narrowed := range prefixes {
		input.Prefix = &narrowed
		pages := s3.NewListObjectsV2Paginator(client, &input)
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if auditAccessDenied(err) {
				result.Source.Status = "not checked: access denied"
				break
			}
			if err != nil {
				return fmt.Errorf("list audit artifacts: %w", err)
			}
			for _, obj := range page.Contents {
				path, rel := auditArtifactPath(aws.ToString(obj.Key), prefix, task)
				if rel == "" || attemptID != "" && !strings.HasSuffix(path, "/"+attemptID) ||
					expected == nil && strings.HasSuffix(rel, "/") {
					continue
				}
				i, ok := seen[path]
				if !ok {
					i = len(result.Attempts)
					seen[path] = i
					result.Attempts = append(result.Attempts, auditAttempt{
						Path: path, Download: "downloaded", Verification: "not_checked", Report: "missing",
					})
				}
				artifacts = append(artifacts, artifact{i, rel})
			}
		}
	}
	listedAll := result.Source.Status == "checked"
	if expected != nil {
		if !listedAll {
			return errors.New("cannot select one audit attempt: listing not checked (access denied)")
		}
		if len(result.Attempts) != 1 {
			return inputError(cmd, errors.New("--manifest requires exactly one audit attempt; narrow the selection with --task-id and --attempt-id"))
		}
	}
	actual := map[string]auditMeasurement{}
	versions := map[string]string{}
	for _, item := range artifacts {
		attempt := &result.Attempts[item.attempt]
		name := strings.TrimPrefix(item.rel, attempt.Path+"/")
		workspaceKey, workspace := strings.CutPrefix(name, "workspace/")
		if expected != nil && workspace && !validAuditWorkspaceKey(workspaceKey) {
			// The listing proves an extra key, but it is not safe to materialize locally.
			attempt.Download = "incomplete"
			actual[workspaceKey] = auditMeasurement{}
			continue
		}
		key := prefix + item.rel
		measurement, version, err := downloadAuditArtifact(ctx, client, root, s3.GetObjectInput{
			Bucket: &bucket, Key: &key, ExpectedBucketOwner: &account,
		}, item.rel, expected != nil && workspace)
		if err != nil {
			if !auditAccessDenied(err) {
				return errors.New("could not download audit artifact completely")
			}
			attempt.Download = "incomplete"
			result.Source.Status = "not checked: access denied"
			if !workspace {
				attempt.Report = result.Source.Status
			}
			continue
		}
		result.Source.Count++
		if !workspace {
			attempt.Report, attempt.TransferRC = readAuditReport(root, item.rel)
		} else if expected != nil {
			actual[workspaceKey] = measurement
		}
		if expected != nil && version != "" && version != "null" {
			versions[name] = version
		}
	}
	for i := range result.Attempts {
		if !listedAll {
			result.Attempts[i].Download = "incomplete"
		}
	}
	if expected != nil && result.Source.Status == "checked" {
		attempt := &result.Attempts[0]
		var err error
		attempt.Verification, err = saveAuditComparison(root, result.Source.Source+attempt.Path+"/", manifestDigest, expected, actual, versions)
		if err != nil {
			return err
		}
		result.Comparison = filepath.Join(dir, auditComparisonFile)
	}
	keep = true
	return auditOutput(cmd, result, func() error {
		out := cmd.OutOrStdout()
		if _, err := fmt.Fprintf(out, "%s: %s (%d files) → %s\n%s\n", result.Source.Source, result.Source.Status, result.Source.Count, dir, result.Note); err != nil {
			return err
		}
		if result.Comparison != "" {
			if _, err := fmt.Fprintf(out, "Private comparison: %s\n", result.Comparison); err != nil {
				return err
			}
		}
		for _, attempt := range result.Attempts {
			rc := "unknown"
			if attempt.TransferRC != nil {
				rc = fmt.Sprint(*attempt.TransferRC)
			}
			summary := "Downloaded; completeness not checked."
			switch attempt.Verification {
			case "matched":
				summary = "Downloaded; matched cutoff manifest."
			case "mismatch":
				summary = "Cutoff manifest mismatch; see private comparison."
			default:
				if attempt.Download != "downloaded" {
					summary = "Download incomplete; completeness not checked."
				}
			}
			if _, err := fmt.Fprintf(out, "%s: %s report_status=%s transfer_rc=%s\n", attempt.Path, summary, attempt.Report, rc); err != nil {
				return err
			}
		}
		return nil
	})
}

func downloadAuditArtifact(ctx context.Context, client *s3.Client, root *os.Root, input s3.GetObjectInput, rel string, measure bool) (auditMeasurement, string, error) {
	var result auditMeasurement
	// S3 keys are untrusted. Localize rejects traversal without normalizing it away.
	path, err := filepath.Localize(rel)
	if err != nil || strings.ContainsAny(rel, "\\\r\n") {
		return result, "", errors.New("unsafe S3 artifact path")
	}
	obj, err := client.GetObject(ctx, &input)
	if err != nil {
		return result, "", err
	}
	defer func() { _ = obj.Body.Close() }()
	if err := root.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return result, "", err
	}
	f, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return result, "", err
	}
	var dst io.Writer = f
	digest := sha256.New()
	if measure {
		dst = io.MultiWriter(f, digest)
	}
	length, copyErr := io.Copy(dst, obj.Body)
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return result, "", err
	}
	if obj.ContentLength != nil && length != *obj.ContentLength {
		return result, "", errors.New("S3 artifact length differs from response")
	}
	if measure {
		result = auditMeasurement{length, hex.EncodeToString(digest.Sum(nil))}
	}
	return result, aws.ToString(obj.VersionId), nil
}

func readAuditReport(root *os.Root, path string) (string, *int) {
	f, err := root.Open(filepath.FromSlash(path))
	if err != nil {
		return "unreadable", nil
	}
	defer func() { _ = f.Close() }()
	var report struct {
		Status string `json:"status"`
		RC     *int   `json:"transfer_rc"`
	}
	data, err := io.ReadAll(io.LimitReader(f, 16*1024+1))
	if err != nil || len(data) > 16*1024 || json.Unmarshal(data, &report) != nil || report.Status != "unverified" || report.RC == nil {
		return "invalid", nil
	}
	return report.Status, report.RC
}
