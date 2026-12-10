package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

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
		if cmd.Flags().Changed("resume") || cmd.Flags().Changed("yes") {
			return inputError(cmd, errors.New("--resume and --yes are only for task escrow downloads"))
		}
		return runAuditCloseEvidence(cmd, cluster, investigation)
	}
	resume := flagString(cmd, "resume")
	if cmd.Flags().Changed("resume") && (resume == "" || cmd.Flags().Changed("out")) || resume == "" && flagString(cmd, "out") == "" {
		return inputError(cmd, errors.New("provide either --out or --resume (not both)"))
	}
	var expected map[string]auditMeasurement
	var manifestDigest string
	if cmd.Flags().Changed("manifest") {
		data, err := readAuditManifest(cmd.Context(), flagString(cmd, "manifest"))
		if errors.Is(err, errAuditManifestFile) {
			return inputError(cmd, err)
		}
		if err != nil {
			return err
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
	}{Source: auditSource{Source: "s3://" + bucket + "/" + prefix, Status: "checked"}, Note: auditReceiptWarning, Attempts: []auditAttempt{}}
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
		size    *int64
		etag    string
	}
	// shortcut: retain the preflight plan for size approval and resume; spool it privately if it outgrows memory.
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
				artifacts = append(artifacts, artifact{i, rel, obj.Size, aws.ToString(obj.ETag)})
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
	plan := sha256.New()
	_, _ = fmt.Fprintf(plan, "%q %q %q %q %q\n", bucket, prefix, task, attemptID, manifestDigest)
	var total int64
	for _, item := range artifacts {
		if strings.HasPrefix(item.rel, result.Attempts[item.attempt].Path+"/workspace/") && expected != nil &&
			!validAuditWorkspaceKey(strings.TrimPrefix(item.rel, result.Attempts[item.attempt].Path+"/workspace/")) {
			continue
		}
		if item.size == nil || *item.size < 0 || *item.size >= math.MaxInt64-total || item.etag == "" {
			return errors.New("S3 listing did not provide a valid artifact size and ETag")
		}
		total += *item.size
		_, _ = fmt.Fprintf(plan, "%q %d %q\n", item.rel, *item.size, item.etag)
	}
	if len(artifacts) > 0 {
		if err := approveAuditDownload(cmd, result.Source.Source, total, listedAll); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir := resume
	if dir == "" {
		dir, err = auditDownloadDir(cmd)
		if err != nil {
			return err
		}
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if ctx.Err() != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Download interrupted; saved in %q. Repeat the command with --resume instead of --out.\n", dir)
		} else if resume == "" {
			_ = os.RemoveAll(dir)
		}
	}()
	root, unlock, err := openAuditTransfer(dir, fmt.Sprintf("%x", plan.Sum(nil)), resume != "")
	if err != nil {
		return err
	}
	defer unlock()
	result.Directory = dir
	progress := progressFor(ctx)
	defer progress.close()
	workspaceComplete := listedAll
	var downloaded int64
	actual := map[string]auditMeasurement{}
	versions := map[string]string{}
	for index, item := range artifacts {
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
			Bucket: &bucket, Key: &key, ExpectedBucketOwner: &account, IfMatch: &item.etag,
		}, item.rel, index, *item.size, expected != nil && workspace, func(n int64) {
			if progress != nil {
				done := downloaded + n
				phase := 0
				if total > 0 {
					phase = min(4, int(4*float64(done)/float64(total)))
				}
				progress.phase(phase, fmt.Sprintf("%d / %d bytes", done, total))
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !auditAccessDenied(err) {
				return fmt.Errorf("could not download audit artifact %d completely: %w", index+1, auditTransferCause(err))
			}
			attempt.Download = "incomplete"
			result.Source.Status = "not checked: access denied"
			if workspace {
				workspaceComplete = false
			} else {
				attempt.Report = result.Source.Status
			}
			continue
		}
		downloaded += *item.size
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
	if expected != nil && workspaceComplete {
		attempt := &result.Attempts[0]
		var err error
		attempt.Verification, err = saveAuditComparison(root, result.Source.Source+attempt.Path+"/", manifestDigest, expected, actual, versions)
		if err != nil {
			return err
		}
		result.Comparison = filepath.Join(dir, auditComparisonFile)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	progress.close()
	if err := root.RemoveAll(auditTransferDir); err != nil {
		return err
	}
	finished = true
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
				summary = "Workspace matched cutoff manifest."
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
