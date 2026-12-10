package cmd

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go"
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
	audit.PersistentFlags().String("stage", "", "Boundary deployment (stage, prod, or personal dev)")
	audit.PersistentFlags().String("region", "", "AWS region (us-east-1 or us-west-2)")
	artifacts := commandLeaf("artifacts", "Download unverified task escrow attempts", cobra.NoArgs, runAuditArtifacts)
	artifacts.Flags().String("cluster-id", "", "ROSA cluster ID")
	artifacts.Flags().String("investigation-id", "", "Investigation ID")
	artifacts.Flags().String("task-id", "", "Only download attempts from this ECS task ID")
	artifacts.Flags().String("out", "", "Parent directory for a new private download directory")
	logs := commandLeaf("logs", "Download correlated CloudWatch log events as JSON Lines", cobra.NoArgs, runAuditLogs)
	logs.Flags().String("investigation-id", "", "Investigation ID (Lambda log message match)")
	logs.Flags().String("task-id", "", "ECS task ID (container streams and Lambda messages)")
	logs.Flags().String("session-id", "", "Confirmed ECS Exec session ID for the selected task (transcript stream)")
	logs.Flags().String("group", "all", "Log source: sessions, container, lambda, or all")
	logs.Flags().String("out", "", "Parent directory for a new private download directory")
	metrics := commandLeaf("metrics", "Query Boundary CloudWatch metrics", cobra.NoArgs, runAuditMetrics)
	for _, cmd := range []*cobra.Command{logs, metrics} {
		cmd.Flags().String("since", "", "Start (RFC3339 or duration ago; default 1h before --until)")
		cmd.Flags().String("until", "", "End (RFC3339 or duration ago; default now)")
	}
	audit.AddCommand(artifacts, logs, metrics)
	return audit
}

func auditConfig(cmd *cobra.Command) (aws.Config, string, error) {
	stage, region := flagString(cmd, "stage"), flagString(cmd, "region")
	if stage != "stage" && stage != "prod" && stage != "dev" {
		return aws.Config{}, "", inputError(cmd, errors.New("--stage must be stage, prod, or dev"))
	}
	if region != "us-east-1" && region != "us-west-2" {
		return aws.Config{}, "", inputError(cmd, errors.New("--region must be us-east-1 or us-west-2"))
	}
	cfg, err := awsconfig.LoadDefaultConfig(cmd.Context(), awsconfig.WithRegion(region))
	return cfg, "rosa-boundary-" + stage, err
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
