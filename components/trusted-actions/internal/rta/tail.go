package rta

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/timefilter"
	"github.com/spf13/cobra"
)

const (
	tailDefaultLines = 10
	tailPageSize     = 10
	tailMaxPageSize  = 100
	tailInterval     = 5 * time.Second
	tailReadTimeout  = 30 * time.Second
)

func (g *commandGroup) executionTailCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tail",
		Short: "Show recent runs for a cluster and follow their results",
		Long:  "Show recent runs for a cluster, then poll for new runs and results.\nThis is best-effort polling, not a lossless event feed or live stdout stream.",
		Args:  rejectUnknownArgsAndSuggestSimilar,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cluster := strings.TrimSpace(fromFlag(cmd, "cluster"))
			if cluster == "" {
				return invalidUsage(cmd, "--cluster is required and must not be blank")
			}
			lines, _ := cmd.Flags().GetInt("lines")
			if lines < 0 {
				return invalidUsage(cmd, "--lines must be non-negative")
			}
			var cursor time.Time
			if cmd.Flags().Changed("since") {
				since, err := timefilter.ParseSince(fromFlag(cmd, "since"))
				if err != nil {
					return invalidUsage(cmd, "invalid --since: %v", err)
				}
				cursor = *since
				if !cmd.Flags().Changed("lines") {
					lines = math.MaxInt // Show every matching run unless a count was explicitly requested.
				}
			}
			noFollow, _ := cmd.Flags().GetBool("no-follow")
			if noFollow && lines == 0 {
				return nil
			}
			client, err := g.newClient(cmd, true)
			if err != nil {
				return err
			}
			defer client.Close()

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if g.explicitTimeout() {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, g.timeout("timeout"))
				defer cancel()
			}
			t := executionTail{
				client: client, cluster: cluster, out: cmd.OutOrStdout(), diagnostics: cmd.ErrOrStderr(), cursor: cursor,
				seen: make(map[uuid.UUID]bool), tracked: make(map[uuid.UUID]openapi.Execution),
			}
			err = t.snapshot(ctx, lines, noFollow)
			if err == nil && !noFollow {
				err = t.follow(ctx)
			}
			if ctx.Err() == context.Canceled {
				return nil
			}
			return err
		},
	}
	cmd.Flags().String("cluster", "", "Target cluster ID (required)")
	cmd.Flags().IntP("lines", "n", tailDefaultLines, "Maximum recent runs to show (0 to skip history; all matching runs with --since unless set)")
	cmd.Flags().String("since", "", "Show runs since an RFC3339 timestamp or a duration ago (e.g. 1h or 7d)")
	cmd.Flags().Bool("no-follow", false, "Print the recent runs and exit")
	return cmd
}

type executionTail struct {
	client      *Client
	cluster     string
	out         io.Writer
	diagnostics io.Writer
	cursor      time.Time
	seen        map[uuid.UUID]bool // IDs at the inclusive cursor (or in the initial snapshot)
	tracked     map[uuid.UUID]openapi.Execution
}

func (t *executionTail) snapshot(ctx context.Context, lines int, noFollow bool) error {
	pageSize := min(max(lines, tailPageSize), tailMaxPageSize)
	runs, err := t.readPages(ctx, pageSize, func(runs []openapi.Execution) bool {
		// Baseline every ID at the newest timestamp, including undisplayed ties.
		return len(runs) >= lines && (noFollow || runs[len(runs)-1].CreatedAt.Before(runs[0].CreatedAt))
	})
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		if lines == 0 {
			return nil
		}
		_, err := fmt.Fprintln(t.out, "No runs yet.")
		return err
	}
	t.cursor = runs[0].CreatedAt
	for _, run := range runs {
		if !run.CreatedAt.Equal(t.cursor) {
			break
		}
		t.seen[run.Id] = true
	}
	for _, run := range runs[:min(lines, len(runs))] {
		if err := t.printRun(run); err != nil {
			return err
		}
		if !tailTerminal(run.Status) {
			t.tracked[run.Id] = run
		}
	}
	return nil
}

func (t *executionTail) follow(ctx context.Context) error {
	for {
		if err := t.poll(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tailInterval):
		}
	}
}

var errTailListingChanged = errors.New("runs changed during pagination")

func (t *executionTail) readPages(ctx context.Context, pageSize int, enough func([]openapi.Execution) bool) ([]openapi.Execution, error) {
	ctx, cancel := context.WithTimeout(ctx, tailReadTimeout)
	defer cancel()
	query := url.Values{"target": {t.cluster}, "limit": {strconv.Itoa(pageSize)}}
	if !t.cursor.IsZero() {
		query.Set("since", t.cursor.UTC().Format(time.RFC3339Nano))
	}
	var runs []openapi.Execution
	ids := make(map[uuid.UUID]bool)
	total := 0
	for page := 1; ; page++ {
		query.Set("page", strconv.Itoa(page))
		list, err := t.client.ListExecutions(ctx, query)
		if err != nil {
			return nil, err
		}
		if page == 1 {
			total = list.Total
		}
		// shortcut: offset pages aren't a snapshot; a server cursor is needed
		// to guarantee delivery under concurrent writes.
		if list.Total != total || (list.HasMore && len(list.Items) != pageSize) {
			return nil, errTailListingChanged
		}
		for _, run := range list.Items {
			if ids[run.Id] {
				return nil, errTailListingChanged
			}
			ids[run.Id] = true
			runs = append(runs, run)
		}
		if !list.HasMore {
			if len(runs) != total {
				return nil, errTailListingChanged
			}
			return runs, nil
		}
		if enough != nil && enough(runs) {
			return runs, nil
		}
	}
}

func (t *executionTail) poll(ctx context.Context) error {
	runs, err := t.readPages(ctx, tailPageSize, nil)
	if err != nil {
		if !errors.Is(err, errTailListingChanged) && !tailRetryable(err) {
			return err
		}
		fmt.Fprintf(t.diagnostics, "Could not list runs: %s\n", err)
	} else if len(runs) > 0 {
		// The API lists newest first. Display the newly discovered runs oldest first.
		for i := len(runs) - 1; i >= 0; i-- {
			run := runs[i]
			if !t.seen[run.Id] {
				if err := t.printRun(run); err != nil {
					return err
				}
				t.tracked[run.Id] = run
			}
		}
		t.cursor = runs[0].CreatedAt
		clear(t.seen)
		for _, run := range runs {
			if !run.CreatedAt.Equal(t.cursor) {
				break
			}
			t.seen[run.Id] = true
		}
	}

	for _, run := range t.tracked {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		readCtx, cancel := context.WithTimeout(ctx, tailReadTimeout)
		err := t.result(readCtx, run)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

func (t *executionTail) printRun(run openapi.Execution) error {
	_, err := fmt.Fprintf(t.out, "%s  %s  %s  %s\n", run.Id, run.Action, run.CreatedAt.UTC().Format(time.RFC3339Nano), run.Status)
	return err
}

func (t *executionTail) result(ctx context.Context, run openapi.Execution) error {
	if !tailTerminal(run.Status) {
		updated, err := t.client.GetExecution(ctx, run.Id.String())
		if err != nil {
			if tailNotFound(err) {
				delete(t.tracked, run.Id)
				fmt.Fprintf(t.diagnostics, "%s: run no longer available\n", run.Id)
				return nil
			}
			return t.resultReadError(run, err)
		}
		if !tailTerminal(updated.Status) {
			return nil
		}
		run = *updated
		t.tracked[run.Id] = run
	}

	var output *openapi.ExecutionOutput
	if run.Status == openapi.ExecutionStatusSucceeded {
		var err error
		output, err = t.client.GetExecutionOutput(ctx, run.Id.String())
		if err != nil && !tailNotFound(err) {
			return t.resultReadError(run, err)
		}
	}
	if _, err := fmt.Fprintf(t.out, "%s  result: %s\n", run.Id, run.Status); err != nil {
		return err
	}
	delete(t.tracked, run.Id)
	switch {
	case output != nil:
		return writeJSON(t.out, output)
	case run.Reason != nil && *run.Reason != "":
		_, err := fmt.Fprintln(t.out, *run.Reason)
		return err
	case run.Status == openapi.ExecutionStatusSucceeded:
		_, err := fmt.Fprintln(t.out, "No output available.")
		return err
	}
	return nil
}

func (t *executionTail) resultReadError(run openapi.Execution, err error) error {
	if tailRetryable(err) {
		fmt.Fprintf(t.diagnostics, "%s: will retry result: %s\n", run.Id, err)
		return nil
	}
	return err
}

func tailRetryable(err error) bool {
	return retryablePollError(err) || errors.Is(err, context.DeadlineExceeded)
}

func tailNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func tailTerminal(status openapi.ExecutionStatus) bool {
	switch status {
	case openapi.ExecutionStatusSucceeded, openapi.ExecutionStatusFailed, openapi.ExecutionStatusTimedOut:
		return true
	case openapi.ExecutionStatusPending, openapi.ExecutionStatusRunning:
		return false
	}
	return false
}
