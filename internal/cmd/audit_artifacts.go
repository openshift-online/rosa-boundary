package cmd

import (
	"context"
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
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/spf13/cobra"
)

var auditAttemptID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

const auditReceiptWarning = "Task escrow is unverified; authoritative close receipts are under _boundary-close/."

type auditAttempt struct {
	Path       string `json:"path"`
	Status     string `json:"status"`
	Report     string `json:"report_status"`
	TransferRC *int   `json:"transfer_rc,omitempty"`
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
	if p[4] != "report.json" && !strings.HasPrefix(p[4], "workspace/") || strings.HasSuffix(rel, "/") {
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
	cfg, deployment, err := auditConfig(cmd)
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
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return fmt.Errorf("identify caller's AWS account: %w", err)
	}
	account := aws.ToString(identity.Account)
	bucket := account + "-" + deployment + "-" + cfg.Region
	prefix := cluster + "/" + investigation + "/"
	client := s3.NewFromConfig(cfg)
	input := s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix, ExpectedBucketOwner: &account}
	result := struct {
		Directory string         `json:"directory"`
		Source    auditSource    `json:"source"`
		Note      string         `json:"note"`
		Attempts  []auditAttempt `json:"attempts"`
	}{dir, auditSource{Source: "s3://" + bucket + "/" + prefix, Status: "checked"}, auditReceiptWarning, []auditAttempt{}}
	prefixes, err := auditArtifactPrefixes(ctx, client, input, task)
	if err != nil {
		if !auditAccessDenied(err) {
			return fmt.Errorf("list audit artifacts: %w", err)
		}
		result.Source.Status = "not checked: access denied"
	}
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
				if rel == "" {
					continue
				}
				i, ok := seen[path]
				if !ok {
					i = len(result.Attempts)
					seen[path] = i
					result.Attempts = append(result.Attempts, auditAttempt{Path: path, Status: "unverified", Report: "missing"})
				}
				report := rel == path+"/report.json"
				if err := downloadAuditArtifact(ctx, client, root, s3.GetObjectInput{Bucket: &bucket, Key: obj.Key, ExpectedBucketOwner: &account}, rel); err != nil {
					if !auditAccessDenied(err) {
						return err
					}
					result.Source.Status = "not checked: access denied"
					if report {
						result.Attempts[i].Report = result.Source.Status
					}
					continue
				}
				result.Source.Count++
				if report {
					result.Attempts[i].Report, result.Attempts[i].TransferRC = readAuditReport(root, rel)
				}
			}
		}
	}
	keep = true
	return auditOutput(cmd, result, func() error {
		out := cmd.OutOrStdout()
		if _, err := fmt.Fprintf(out, "%s: %s (%d files) → %s\n%s\n", result.Source.Source, result.Source.Status, result.Source.Count, dir, result.Note); err != nil {
			return err
		}
		for _, attempt := range result.Attempts {
			rc := "unknown"
			if attempt.TransferRC != nil {
				rc = fmt.Sprint(*attempt.TransferRC)
			}
			if _, err := fmt.Fprintf(out, "%s: unverified escrow; report_status=%s transfer_rc=%s\n", attempt.Path, attempt.Report, rc); err != nil {
				return err
			}
		}
		return nil
	})
}

func downloadAuditArtifact(ctx context.Context, client *s3.Client, root *os.Root, input s3.GetObjectInput, rel string) error {
	// S3 keys are untrusted. Localize rejects traversal without normalizing it away.
	path, err := filepath.Localize(rel)
	if err != nil || strings.ContainsAny(rel, "\\\r\n") {
		return errors.New("unsafe S3 artifact path")
	}
	obj, err := client.GetObject(ctx, &input)
	if err != nil {
		return fmt.Errorf("read S3 artifact: %w", err)
	}
	defer func() { _ = obj.Body.Close() }()
	if err := root.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, obj.Body)
	return errors.Join(copyErr, f.Close())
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
