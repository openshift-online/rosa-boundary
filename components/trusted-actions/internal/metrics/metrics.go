// Package metrics emits the server's CloudWatch metrics in Embedded Metric
// Format (EMF): request metrics from the action middleware and execution
// counts from a background refresher.
package metrics

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

const (
	// EMFNamespace is the CloudWatch namespace for every metric this server
	// emits. Environments are told apart by the Environment dimension, not by
	// namespace, so this is the same in every deployment.
	EMFNamespace = "ROSA/TrustedActions"

	// DefaultExecutionMetricsPollInterval is how often the background runner
	// refreshes execution counts from the store.
	DefaultExecutionMetricsPollInterval = 15 * time.Second

	executionMetricsTimeout = 5 * time.Second
)

// UnknownActionLabel is the action label value used when the requested action
// is not in the catalog. The action path segment is caller-controlled, so
// bounding this label keeps rejected requests from creating unbounded metrics.
const UnknownActionLabel = "unknown"

// ActionRequestLogger records one action endpoint request. *EMFLogger
// implements it.
type ActionRequestLogger interface {
	LogActionRequest(action string, status int, duration time.Duration)
}

// ExecutionCountLogger records execution count refreshes. *EMFLogger
// implements it.
type ExecutionCountLogger interface {
	LogExecutionCounts(pending, running int)
	LogExecutionRefreshFailure()
}

// ActionMiddleware records request counts and latency for the action
// execution endpoint (POST /{action}/run). It must run ahead of the API and
// per-action authorization middlewares so denied requests, and the time spent
// authorizing, are observed too.
//
// Those middlewares can respond before chi matches a route, so the action is
// read from the request path rather than from a route pattern or URL param.
// isKnownAction bounds the action label to catalog names; anything else is
// reported as UnknownActionLabel.
func ActionMiddleware(recorder ActionRequestLogger, isKnownAction func(string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action, ok := runAction(r)
			if r.Method != http.MethodPost || !ok {
				next.ServeHTTP(w, r)
				return
			}
			if !isKnownAction(action) {
				action = UnknownActionLabel
			}

			statusRec := &statusRecorder{ResponseWriter: w}
			start := time.Now()
			completed := false
			defer func() {
				status := statusRec.status
				if status == 0 {
					// net/http sends 200 when a handler returns without
					// writing. Reaching here without completing means a panic
					// is unwinding, which the outer recoverer answers with 500.
					status = http.StatusOK
					if !completed {
						status = http.StatusInternalServerError
					}
				}
				recorder.LogActionRequest(action, status, time.Since(start))
			}()

			next.ServeHTTP(statusRec, r)
			completed = true
		})
	}
}

// runAction returns the action segment if the request path is /{action}/run.
// Inside a mounted chi router the path is the router-relative RoutePath, which
// chi sets before running the router's middlewares; otherwise, like chi itself,
// it falls back to the URL path.
func runAction(r *http.Request) (string, bool) {
	path := r.URL.Path
	if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePath != "" {
		path = rctx.RoutePath
	}

	segments := strings.Split(path, "/")
	if len(segments) != 3 || segments[0] != "" || segments[1] == "" || segments[2] != "run" {
		return "", false
	}
	return segments[1], true
}

// ExecutionCounter is the store subset needed to refresh execution counts.
type ExecutionCounter interface {
	CountExecutions(ctx context.Context, filter store.ExecutionCountFilter) (*store.ExecutionCountResult, error)
}

// executionCountRefresher periodically reads execution counts from the store
// and emits them. It runs in its own goroutine, off the request path.
type executionCountRefresher struct {
	store        ExecutionCounter
	recorder     ExecutionCountLogger
	logger       *logrus.Logger
	pollInterval time.Duration
	wg           sync.WaitGroup
}

// NewExecutionQueueMetricRunner creates a runner. A non-positive
// pollInterval uses DefaultExecutionMetricsPollInterval.
func NewExecutionQueueMetricRunner(s ExecutionCounter, recorder ExecutionCountLogger, logger *logrus.Logger, pollInterval time.Duration) *executionCountRefresher {
	if pollInterval <= 0 {
		pollInterval = DefaultExecutionMetricsPollInterval
	}
	return &executionCountRefresher{
		store:        s,
		recorder:     recorder,
		logger:       logger,
		pollInterval: pollInterval,
	}
}

// Start launches the background refresh goroutine and returns immediately.
func (e *executionCountRefresher) Start(ctx context.Context) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.ExecutionQueueMetricLoop(ctx)
	}()
}

// Wait blocks until the background refresh goroutine has exited.
func (e *executionCountRefresher) Wait() {
	e.wg.Wait()
}

// ExecutionQueueMetricLoop refreshes once immediately, then on every poll
// interval until ctx is cancelled.
func (e *executionCountRefresher) ExecutionQueueMetricLoop(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	e.updateMetrics(ctx)

	ticker := time.NewTicker(e.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.updateMetrics(ctx)
		}
	}
}

// updateMetrics queries the database and emits execution counts. On error, it
// emits a refresh failure instead, so no stale counts are reported. Missing
// count datapoints signal staleness.
func (e *executionCountRefresher) updateMetrics(ctx context.Context) {
	updateCtx, cancel := context.WithTimeout(ctx, executionMetricsTimeout)
	defer cancel()

	result, err := e.store.CountExecutions(updateCtx, store.ExecutionCountFilter{
		Status: []string{string(openapi.ExecutionStatusPending), string(openapi.ExecutionStatusRunning)},
	})
	if err != nil {
		// A cancelled context is not a refresh failure (for example on shutdown),
		// so don't report anything here.
		if ctx.Err() != nil {
			return
		}
		e.recorder.LogExecutionRefreshFailure()
		e.logger.WithError(err).Error("refreshing execution metrics")
		return
	}
	if result == nil {
		e.recorder.LogExecutionRefreshFailure()
		e.logger.Error("refreshing execution metrics: store returned nil result")
		return
	}

	var pending, running int
	for _, item := range result.Items {
		switch openapi.ExecutionStatus(item.Status) {
		case openapi.ExecutionStatusPending:
			pending += item.Total
		case openapi.ExecutionStatusRunning:
			running += item.Total
		}
	}

	e.recorder.LogExecutionCounts(pending, running)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
