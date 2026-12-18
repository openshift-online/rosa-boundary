package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/openshift-online/rosa-boundary/internal/config"
	"github.com/openshift-online/rosa-boundary/internal/output"
	"github.com/spf13/cobra"
)

func isAuditCommand(cmd *cobra.Command) bool {
	for ; cmd.Parent() != nil; cmd = cmd.Parent() {
		if cmd.Name() == "audit" {
			return true
		}
	}
	return false
}

var (
	auditID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	auditTaskID  = regexp.MustCompile(`^[a-f0-9]{32}$`)
	auditSession = regexp.MustCompile(`^ecs-execute-command-[A-Za-z0-9-]{1,128}$`)
	auditDay     = regexp.MustCompile(`^[0-9]{8}$`)
)

func buildAuditCommand() *cobra.Command {
	audit := commandGroup("audit", "Read Boundary evidence using your AWS credentials (no Boundary login)")
	audit.Aliases = []string{"audits"}
	audit.PersistentFlags().String("stage", "", "Boundary deployment: dev, stage, prod, or an alias (production/prd, staging/stg; detected from the account and region if omitted)")
	audit.PersistentFlags().String("region", "", "AWS region override (defaults to the selected Boundary profile's region)")
	artifacts := commandLeaf("artifacts", "Download reaper close evidence or task escrow", cobra.NoArgs, runAuditArtifacts)
	artifacts.Aliases = []string{"artifact"}
	artifacts.Flags().String("cluster-id", "", "ROSA cluster ID")
	artifacts.Flags().String("investigation-id", "", "Investigation ID")
	artifacts.Flags().Bool("task-escrow", false, "Download task attempts instead of investigation close evidence")
	artifacts.Flags().String("task-id", "", "Only download attempts from this ECS task ID")
	artifacts.Flags().String("attempt-id", "", "Only download this audit attempt UUID")
	artifacts.Flags().String("manifest", "", "Private source cutoff manifest for exactly one attempt")
	artifacts.Flags().String("out", "", "Parent directory for a new private download directory")
	artifacts.Flags().String("resume", "", "Resume task escrow in the private directory printed by the interrupted download")
	artifacts.Flags().Bool("yes", false, "Approve task escrow download without prompting")
	logs := commandLeaf("logs", "Download correlated CloudWatch log events as JSON Lines", cobra.NoArgs, runAuditLogs)
	logs.Aliases = []string{"log"}
	logs.Flags().String("investigation-id", "", "Investigation ID (Lambda log message match)")
	logs.Flags().String("task-id", "", "ECS task ID (container streams and Lambda messages)")
	logs.Flags().String("session-id", "", "Confirmed ECS Exec session ID for the selected task (transcript stream)")
	logs.Flags().String("group", "all", "Log source: sessions, container, lambda, or all")
	logs.Flags().String("out", "", "Parent directory for a new private download directory")
	metrics := commandLeaf("metrics", "Query Boundary CloudWatch metrics", cobra.NoArgs, runAuditMetrics)
	metrics.Aliases = []string{"metric"}
	for _, cmd := range []*cobra.Command{logs, metrics} {
		cmd.Flags().String("since", "", "Start (RFC3339 or duration ago; default 1h before --until)")
		cmd.Flags().String("until", "", "End (RFC3339 or duration ago; default now)")
	}
	audit.AddCommand(artifacts, logs, metrics)
	return audit
}

func auditConfig(cmd *cobra.Command, needAccount bool) (aws.Config, string, string, error) {
	stage, region := flagString(cmd, "stage"), flagString(cmd, "region")
	if cmd.Flags().Changed("stage") {
		normalized, err := config.NormalizeEnvironment(stage)
		if err != nil {
			return aws.Config{}, "", "", inputError(cmd, fmt.Errorf("--stage: %w", err))
		}
		stage = normalized
	}
	var profileAccount string
	if cmd.Flags().Changed("profile") || !cmd.Flags().Changed("region") {
		flags := map[string]string{}
		if cmd.Flags().Changed("region") {
			flags["aws_region"] = region
		}
		_, profile, err := config.ResolveWithFlags(flagString(cmd, "profile"), flags)
		if err != nil {
			return aws.Config{}, "", "", err
		}
		region, profileAccount = profile.AWSRegion, profile.AccountID
	}
	if region == "" {
		return aws.Config{}, "", "", inputError(cmd, errors.New("set a region in the Boundary profile or pass --region"))
	}
	ctx := cmd.Context()
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return aws.Config{}, "", "", err
	}
	var account string
	if needAccount || stage == "" || profileAccount != "" {
		identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			return aws.Config{}, "", "", fmt.Errorf("identify caller's AWS account: %w", err)
		}
		account = aws.ToString(identity.Account)
		if account == "" {
			return aws.Config{}, "", "", errors.New("AWS caller identity did not include an account ID")
		}
		if profileAccount != "" && account != profileAccount {
			return aws.Config{}, "", "", errors.New("AWS audit credentials do not belong to the selected Boundary profile's account")
		}
	}
	if stage == "" {
		stage, err = discoverAuditStage(ctx, cfg, account)
		if err != nil {
			return aws.Config{}, "", "", err
		}
	}
	return cfg, "rosa-boundary-" + stage, account, nil
}

func validAuditStage(stage string) bool {
	return stage == "dev" || stage == "stage" || stage == "prod"
}

func discoverAuditStage(ctx context.Context, cfg aws.Config, account string) (string, error) {
	prefix := account + "-rosa-boundary-"
	pages := s3.NewListBucketsPaginator(s3.NewFromConfig(cfg), &s3.ListBucketsInput{
		Prefix: &prefix, BucketRegion: &cfg.Region,
	})
	var found string
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if auditAccessDenied(err) {
			return "", errors.New("deployment discovery not checked: access denied; pass --stage dev, stage, or prod explicitly")
		}
		if err != nil {
			return "", fmt.Errorf("discover Boundary deployment in %s (or pass --stage explicitly): %w", cfg.Region, err)
		}
		for _, bucket := range page.Buckets {
			name, hasPrefix := strings.CutPrefix(aws.ToString(bucket.Name), prefix)
			stage, hasRegion := strings.CutSuffix(name, "-"+cfg.Region)
			if !hasPrefix || !hasRegion || !validAuditStage(stage) {
				continue
			}
			if found != "" && found != stage {
				return "", fmt.Errorf("multiple Boundary deployments in %s; pass --stage dev, stage, or prod explicitly", cfg.Region)
			}
			found = stage
		}
	}
	if found == "" {
		return "", fmt.Errorf("no Boundary audit bucket found in %s; check --region or pass --stage explicitly", cfg.Region)
	}
	return found, nil
}

func auditWindow(cmd *cobra.Command, now time.Time) (time.Time, time.Time, error) {
	parse := func(flag string, fallback time.Time) (time.Time, error) {
		value := flagString(cmd, flag)
		if value == "" {
			return fallback, nil
		}
		if d, err := time.ParseDuration(value); err == nil && d >= 0 {
			return now.Add(-d), nil
		}
		if t, err := time.Parse(time.RFC3339, value); err == nil {
			return t, nil
		}
		return time.Time{}, inputError(cmd, fmt.Errorf("--%s must be an RFC3339 timestamp or a nonnegative duration ago", flag))
	}
	end, err := parse("until", now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	start, err := parse("since", end.Add(-time.Hour))
	if err == nil && !start.Before(end) {
		err = inputError(cmd, errors.New("--since must be earlier than --until"))
	}
	return start, end, err
}

type auditSource struct {
	Source string `json:"source"`
	Status string `json:"status"`
	Count  int    `json:"count"`
	File   string `json:"file,omitempty"`
}

func auditAccessDenied(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "403":
			return true
		}
	}
	return false
}

func auditOutput(cmd *cobra.Command, result any, printText func() error) error {
	if flagString(cmd, "output") == "json" {
		return output.JSONTo(cmd.OutOrStdout(), result)
	}
	return printText()
}

func auditDownloadDir(cmd *cobra.Command) (string, error) {
	parent := flagString(cmd, "out")
	if parent == "" {
		return "", inputError(cmd, errors.New("--out is required"))
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, "boundary-audit-")
}
