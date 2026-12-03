// Package metrics exposes the Prometheus scrape endpoint and the server's
// Prometheus collectors.
package metrics

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

const (
	// namespace prefixes every metric name exposed by this package.
	namespace = "rosa_trusted_actions"

	// DefaultExecutionMetricsPollInterval is how often the background runner
	// refreshes execution counts from the store.
	DefaultExecutionMetricsPollInterval = 15 * time.Second

	executionMetricsTimeout = 5 * time.Second
)

// UnknownActionLabel is the action label value used when the requested action
// is not in the catalog. The action path segment is caller-controlled, so
// bounding this label keeps rejected requests from creating unbounded series.
const UnknownActionLabel = "unknown"

var (
	registry = prometheus.NewRegistry()

	actionRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "action_requests_total",
		Help:      "Number of Trusted Action endpoint requests by action and HTTP status.",
	}, []string{"action", "status"})

	actionRequestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "action_request_duration_seconds",
		Help:      "Latency of Trusted Action endpoint requests by action and HTTP status.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"action", "status"})

	executionQueueDepth = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "execution_queue_depth",
		Help:      "Current number of executions waiting to be claimed.",
	})

	// Counts rows in running status, not in-flight work. A task killed
	// mid-execution leaves its row running indefinitely.
	executionsRunning = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "executions_running",
		Help:      "Current number of executions in running status, including rows stranded by a task that stopped mid-execution.",
	})

	executionCountsUp = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "execution_counts_up",
		Help:      "Whether the last execution count refresh from the store succeeded (1) or not (0).",
	})

	executionCountsLastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "execution_counts_last_success_timestamp_seconds",
		Help:      "Unix timestamp of the last successful execution count refresh.",
	})
)

func init() {
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		actionRequests,
		actionRequestDuration,
		executionQueueDepth,
		executionsRunning,
		executionCountsUp,
		executionCountsLastSuccess,
	)
}

// NewHandler returns a handler that serves the server's Prometheus metrics.
func NewHandler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

// ActionMiddleware records request counts and latency for the action
// execution endpoint (POST /{action}/run). It must wrap the per-action
// authorization middleware so denied requests are observed too.
//
// isKnownAction bounds the action label to catalog names; anything else is
// reported as UnknownActionLabel.
func ActionMiddleware(isKnownAction func(string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				next.ServeHTTP(w, r)
				return
			}

			recorder := &statusRecorder{ResponseWriter: w}
			start := time.Now()
			defer func() {
				if !strings.HasSuffix(chi.RouteContext(r.Context()).RoutePattern(), "/{action}/run") {
					return
				}

				action := chi.URLParam(r, "action")
				if action == "" || !isKnownAction(action) {
					action = UnknownActionLabel
				}

				status := recorder.status
				if status == 0 {
					status = http.StatusInternalServerError
				}
				ObserveAction(action, status, time.Since(start))
			}()

			next.ServeHTTP(recorder, r)
		})
	}
}

// ExecutionCounter is the store subset needed to refresh execution gauges.
type ExecutionCounter interface {
	CountExecutions(ctx context.Context, filter store.ExecutionCountFilter) (*store.ExecutionCountResult, error)
}

// executionCountRefresher periodically refreshes execution counts from the
// store. It runs in its own goroutine so scrapes never touch the database.
type executionCountRefresher struct {
	store        ExecutionCounter
	logger       *logrus.Logger
	pollInterval time.Duration
	wg           sync.WaitGroup
}

// NewExecutionQueueMetricRunner creates a runner. A non-positive
// pollInterval uses DefaultExecutionMetricsPollInterval.
func NewExecutionQueueMetricRunner(s ExecutionCounter, logger *logrus.Logger, pollInterval time.Duration) *executionCountRefresher {
	if pollInterval <= 0 {
		pollInterval = DefaultExecutionMetricsPollInterval
	}
	return &executionCountRefresher{
		store:        s,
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

// updateMetrics queries the store and sets the execution gauges. On error it
// keeps the last successful counts and marks execution_counts_up as 0.
func (e *executionCountRefresher) updateMetrics(ctx context.Context) {
	updateCtx, cancel := context.WithTimeout(ctx, executionMetricsTimeout)
	defer cancel()

	result, err := e.store.CountExecutions(updateCtx, store.ExecutionCountFilter{
		Status: []string{string(openapi.ExecutionStatusPending), string(openapi.ExecutionStatusRunning)},
	})
	if err != nil {
		executionCountsUp.Set(0)
		e.logger.WithError(err).Error("refreshing execution metrics")
		return
	}
	if result == nil {
		executionCountsUp.Set(0)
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

	executionQueueDepth.Set(float64(pending))
	executionsRunning.Set(float64(running))
	executionCountsUp.Set(1)
	executionCountsLastSuccess.SetToCurrentTime()
}

// ObserveAction records one action endpoint request. Callers must pass a
// bounded action label, never a raw path segment.
func ObserveAction(action string, status int, duration time.Duration) {
	statusLabel := strconv.Itoa(status)
	actionRequests.WithLabelValues(action, statusLabel).Inc()
	actionRequestDuration.WithLabelValues(action, statusLabel).Observe(duration.Seconds())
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
