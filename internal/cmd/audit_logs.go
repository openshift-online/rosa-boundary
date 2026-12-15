package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	logtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/spf13/cobra"
)

func auditLogStreams(deployment, group, task, session string) (string, []string) {
	name := "/ecs/" + deployment
	if group == "sessions" {
		return name + "/ssm-sessions", []string{session}
	}
	return name, []string{"rosa-boundary/rosa-boundary/" + task, "kube-proxy/kube-proxy/" + task}
}

func runAuditLogs(cmd *cobra.Command, _ []string) (retErr error) {
	investigation, task, session := flagString(cmd, "investigation-id"), flagString(cmd, "task-id"), flagString(cmd, "session-id")
	if investigation == "" && task == "" || investigation != "" && !auditID.MatchString(investigation) || task != "" && !auditTaskID.MatchString(task) {
		return inputError(cmd, errors.New("provide a valid --investigation-id or --task-id"))
	}
	group := flagString(cmd, "group")
	switch group {
	case "all", "sessions", "container", "lambda":
	default:
		return inputError(cmd, errors.New("--group must be sessions, container, lambda, or all"))
	}
	if session != "" && (task == "" || !auditSession.MatchString(session) || group != "all" && group != "sessions") || group == "sessions" && session == "" {
		return inputError(cmd, errors.New("sessions require --task-id and the confirmed --session-id (ecs-execute-command-…); the task ID alone does not identify a transcript"))
	}
	if group == "container" && task == "" {
		return inputError(cmd, errors.New("container logs require --task-id"))
	}
	start, end, err := auditWindow(cmd, time.Now())
	if err != nil {
		return err
	}
	cfg, deployment, _, err := auditConfig(cmd, false)
	if err != nil {
		return err
	}
	dir, err := auditDownloadDir(cmd)
	if err != nil {
		return err
	}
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
	defer func() {
		if err := root.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close audit download directory: %w", err))
		}
	}()
	client := cloudwatchlogs.NewFromConfig(cfg)
	ctx := cmd.Context()
	result := struct {
		Directory string        `json:"directory"`
		Since     time.Time     `json:"since"`
		Until     time.Time     `json:"until"`
		Sources   []auditSource `json:"sources"`
	}{Directory: dir, Since: time.UnixMilli(start.UnixMilli()).UTC(), Until: time.UnixMilli(end.UnixMilli()).UTC()}
	read := func(input cloudwatchlogs.FilterLogEventsInput, match *regexp.Regexp, filename string) error {
		input.StartTime, input.EndTime = aws.Int64(result.Since.UnixMilli()), aws.Int64(result.Until.UnixMilli())
		name := aws.ToString(input.LogGroupName)
		source, err := downloadAuditLogs(ctx, client, &input, match, root, filename+".jsonl")
		if len(input.LogStreamNames) == 1 {
			source.Source = name + ":" + input.LogStreamNames[0]
		}
		result.Sources = append(result.Sources, source)
		return err
	}
	for _, kind := range []string{"sessions", "container"} {
		if group != "all" && group != kind {
			continue
		}
		name, streams := auditLogStreams(deployment, kind, task, session)
		if kind == "sessions" && session == "" {
			result.Sources = append(result.Sources, auditSource{Source: name, Status: "not checked: confirmed session ID required"})
		} else if kind == "container" && task == "" {
			result.Sources = append(result.Sources, auditSource{Source: name, Status: "not checked: task ID required"})
		} else {
			for _, stream := range streams {
				filename := kind
				if kind == "container" {
					filename = filepath.Base(filepath.Dir(stream))
				}
				if err := read(cloudwatchlogs.FilterLogEventsInput{LogGroupName: &name, LogStreamNames: []string{stream}}, nil, filename); err != nil {
					return err
				}
			}
		}
	}
	if group == "all" || group == "lambda" {
		prefix := "/aws/lambda/" + deployment + "-"
		pages := cloudwatchlogs.NewDescribeLogGroupsPaginator(client, &cloudwatchlogs.DescribeLogGroupsInput{LogGroupNamePrefix: &prefix}, func(o *cloudwatchlogs.DescribeLogGroupsPaginatorOptions) { o.StopOnDuplicateToken = true })
		// Lambda matching yields only matching messages, not whole invocations.
		selector := task
		if investigation != "" {
			selector = investigation
		}
		match := regexp.MustCompile(`(^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(selector) + `($|[^A-Za-z0-9_-])`)
		count := 0
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if auditAccessDenied(err) {
				result.Sources = append(result.Sources, auditSource{Source: prefix + "*", Status: "not checked: access denied"})
				count++
				break
			}
			if err != nil {
				return fmt.Errorf("discover Boundary Lambda log groups: %w", err)
			}
			for _, g := range page.LogGroups {
				if err := read(cloudwatchlogs.FilterLogEventsInput{LogGroupName: g.LogGroupName, FilterPattern: aws.String(strconv.Quote(selector))}, match, filepath.Base(aws.ToString(g.LogGroupName))); err != nil {
					return err
				}
				count++
			}
		}
		if count == 0 {
			result.Sources = append(result.Sources, auditSource{Source: prefix + "*", Status: "checked: no log groups found"})
		}
	}
	keep = true
	return auditOutput(cmd, result, func() error {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Log window (UTC): %s to %s\n", result.Since.Format(time.RFC3339Nano), result.Until.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		for _, source := range result.Sources {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%d events) %s\n", source.Source, source.Status, source.Count, source.File); err != nil {
				return err
			}
		}
		return nil
	})
}

func downloadAuditLogs(ctx context.Context, client *cloudwatchlogs.Client, input *cloudwatchlogs.FilterLogEventsInput, match *regexp.Regexp, root *os.Root, name string) (auditSource, error) {
	source := auditSource{Source: aws.ToString(input.LogGroupName), Status: "checked"}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return source, err
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	pages := cloudwatchlogs.NewFilterLogEventsPaginator(client, input, func(o *cloudwatchlogs.FilterLogEventsPaginatorOptions) { o.StopOnDuplicateToken = true })
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		var missing *logtypes.ResourceNotFoundException
		switch {
		case auditAccessDenied(err):
			source.Status = "not checked: access denied"
		case errors.As(err, &missing):
			source.Status = "not checked: log group or stream not found"
		case err != nil:
			return source, fmt.Errorf("filter %s: %w", source.Source, err)
		}
		if err != nil {
			source.Count = 0
			return source, errors.Join(f.Close(), root.Remove(name))
		}
		for _, event := range page.Events {
			if match != nil && !match.MatchString(aws.ToString(event.Message)) {
				continue
			}
			if err := enc.Encode(event); err != nil {
				return source, err
			}
			source.Count++
		}
	}
	source.File = filepath.Join(root.Name(), name)
	return source, f.Close()
}
