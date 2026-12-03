package metrics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

func TestNewHandler_ServesPrometheusMetrics(t *testing.T) {
	body := scrape(t)

	if !strings.Contains(body, "go_goroutines") {
		t.Errorf("expected go_goroutines in metrics output, got %q", body)
	}
}

func TestObserveAction_RecordsCountAndLatency(t *testing.T) {
	ObserveAction("test-action", http.StatusAccepted, 150*time.Millisecond)

	body := scrape(t)
	for _, want := range []string{
		`rosa_trusted_actions_action_requests_total{action="test-action",status="202"} 1`,
		`rosa_trusted_actions_action_request_duration_seconds_count{action="test-action",status="202"} 1`,
		`rosa_trusted_actions_action_request_duration_seconds_sum{action="test-action",status="202"} 0.15`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected %q in metrics output, got %q", want, body)
		}
	}
}

func TestActionMiddleware_RecordsActionAndStatus(t *testing.T) {
	known := func(name string) bool { return name == "get" }

	router := chi.NewRouter()
	router.Use(ActionMiddleware(known))
	router.Post("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})

	requestsBefore := sampleValue(t, "rosa_trusted_actions_action_requests_total", "get", http.StatusAccepted)
	durationBefore := sampleValue(t, "rosa_trusted_actions_action_request_duration_seconds_count", "get", http.StatusAccepted)

	req := httptest.NewRequest(http.MethodPost, "/get/run", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected status %d, got %d", http.StatusAccepted, rec.Code)
	}
	if got := sampleValue(t, "rosa_trusted_actions_action_requests_total", "get", http.StatusAccepted); got != requestsBefore+1 {
		t.Errorf("action request count: got %v, want %v", got, requestsBefore+1)
	}
	if got := sampleValue(t, "rosa_trusted_actions_action_request_duration_seconds_count", "get", http.StatusAccepted); got != durationBefore+1 {
		t.Errorf("action latency count: got %v, want %v", got, durationBefore+1)
	}
}

func TestActionMiddleware_BoundsUnknownActionLabel(t *testing.T) {
	router := chi.NewRouter()
	router.Use(ActionMiddleware(func(string) bool { return false }))
	router.Post("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	requestsBefore := sampleValue(t, "rosa_trusted_actions_action_requests_total", UnknownActionLabel, http.StatusNotFound)

	const requested = "not-a-real-action"
	req := httptest.NewRequest(http.MethodPost, "/"+requested+"/run", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status %d, got %d", http.StatusNotFound, rec.Code)
	}
	if got := sampleValue(t, "rosa_trusted_actions_action_requests_total", UnknownActionLabel, http.StatusNotFound); got != requestsBefore+1 {
		t.Errorf("unknown action request count: got %v, want %v", got, requestsBefore+1)
	}
	if body := scrape(t); strings.Contains(body, fmt.Sprintf(`action=%q`, requested)) {
		t.Errorf("raw requested action must not become a label, got %q", body)
	}
}

// fakeExecutionCounter is safe for concurrent use so loop tests can swap the
// result while the refresh goroutine is running.
type fakeExecutionCounter struct {
	mu     sync.Mutex
	result *store.ExecutionCountResult
	err    error
	calls  int
}

func (f *fakeExecutionCounter) CountExecutions(context.Context, store.ExecutionCountFilter) (*store.ExecutionCountResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.result, f.err
}

func (f *fakeExecutionCounter) set(result *store.ExecutionCountResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.result, f.err = result, err
}

func (f *fakeExecutionCounter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func countResult(pending, running int) *store.ExecutionCountResult {
	return &store.ExecutionCountResult{Items: []store.ExecutionCountStatusTotal{
		{Status: "pending", Total: pending},
		{Status: "running", Total: running},
	}}
}

func TestExecutionQueueMetricRunner_UpdateMetrics(t *testing.T) {
	counter := &fakeExecutionCounter{result: &store.ExecutionCountResult{
		Items: []store.ExecutionCountStatusTotal{
			{Status: "pending", Total: 3},
			{Status: "running", Total: 2},
		},
	}}
	runner := NewExecutionQueueMetricRunner(counter, logrus.New(), time.Hour)

	runner.updateMetrics(t.Context())

	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 3 {
		t.Errorf("queue depth: got %v, want 3", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_executions_running"); got != 2 {
		t.Errorf("running: got %v, want 2", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_counts_up"); got != 1 {
		t.Errorf("counts up: got %v, want 1", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_counts_last_success_timestamp_seconds"); got <= 0 {
		t.Errorf("last success timestamp: got %v, want > 0", got)
	}
}

func TestExecutionQueueMetricRunner_UpdateMetrics_ErrorKeepsLastValues(t *testing.T) {
	counter := &fakeExecutionCounter{result: &store.ExecutionCountResult{
		Items: []store.ExecutionCountStatusTotal{
			{Status: "pending", Total: 4},
			{Status: "running", Total: 1},
		},
	}}
	runner := NewExecutionQueueMetricRunner(counter, logrus.New(), time.Hour)
	runner.updateMetrics(t.Context())

	counter.result = nil
	counter.err = errors.New("database unavailable")
	runner.updateMetrics(t.Context())

	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 4 {
		t.Errorf("queue depth after error: got %v, want 4", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_executions_running"); got != 1 {
		t.Errorf("running after error: got %v, want 1", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_counts_up"); got != 0 {
		t.Errorf("counts up after error: got %v, want 0", got)
	}
}

func TestExecutionQueueMetricRunner_UpdateMetrics_NilResultKeepsLastValues(t *testing.T) {
	counter := &fakeExecutionCounter{result: countResult(6, 2)}
	runner := NewExecutionQueueMetricRunner(counter, logrus.New(), time.Hour)
	runner.updateMetrics(t.Context())

	counter.set(nil, nil)
	runner.updateMetrics(t.Context())

	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 6 {
		t.Errorf("queue depth after nil result: got %v, want 6", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_executions_running"); got != 2 {
		t.Errorf("running after nil result: got %v, want 2", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_counts_up"); got != 0 {
		t.Errorf("counts up after nil result: got %v, want 0", got)
	}
}

// A status absent from the store result means no rows, so its gauge must
// drop to zero rather than keep the previous value. Statuses other than
// pending and running are ignored.
func TestExecutionQueueMetricRunner_UpdateMetrics_MissingStatusReadsZero(t *testing.T) {
	counter := &fakeExecutionCounter{result: countResult(5, 3)}
	runner := NewExecutionQueueMetricRunner(counter, logrus.New(), time.Hour)
	runner.updateMetrics(t.Context())

	counter.set(&store.ExecutionCountResult{Items: []store.ExecutionCountStatusTotal{
		{Status: "failed", Total: 9},
		{Status: "pending", Total: 1},
		{Status: "succeeded", Total: 7},
	}}, nil)
	runner.updateMetrics(t.Context())

	if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 1 {
		t.Errorf("queue depth: got %v, want 1", got)
	}
	if got := unlabeledMetricValue(t, "rosa_trusted_actions_executions_running"); got != 0 {
		t.Errorf("running: got %v, want 0", got)
	}
}

func TestNewExecutionQueueMetricRunner_NonPositiveIntervalUsesDefault(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		runner := NewExecutionQueueMetricRunner(&fakeExecutionCounter{}, logrus.New(), interval)
		if runner.pollInterval != DefaultExecutionMetricsPollInterval {
			t.Errorf("interval %v: got poll interval %v, want %v", interval, runner.pollInterval, DefaultExecutionMetricsPollInterval)
		}
	}
}

func TestExecutionQueueMetricRunner_RefreshesOnStartAndEachTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 10 * time.Second
		counter := &fakeExecutionCounter{result: countResult(2, 1)}
		runner := NewExecutionQueueMetricRunner(counter, logrus.New(), interval)

		ctx, cancel := context.WithCancel(t.Context())
		runner.Start(ctx)

		synctest.Wait()
		if got := counter.callCount(); got != 1 {
			t.Fatalf("calls after start: got %d, want 1", got)
		}
		if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 2 {
			t.Errorf("queue depth after start: got %v, want 2", got)
		}

		counter.set(countResult(8, 4), nil)
		time.Sleep(interval)
		synctest.Wait()
		if got := counter.callCount(); got != 2 {
			t.Fatalf("calls after one tick: got %d, want 2", got)
		}
		if got := unlabeledMetricValue(t, "rosa_trusted_actions_execution_queue_depth"); got != 8 {
			t.Errorf("queue depth after tick: got %v, want 8", got)
		}
		if got := unlabeledMetricValue(t, "rosa_trusted_actions_executions_running"); got != 4 {
			t.Errorf("running after tick: got %v, want 4", got)
		}

		cancel()
		runner.Wait()

		time.Sleep(3 * interval)
		synctest.Wait()
		if got := counter.callCount(); got != 2 {
			t.Errorf("calls after stop: got %d, want 2", got)
		}
	})
}

func TestExecutionQueueMetricRunner_CancelledContextSkipsRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counter := &fakeExecutionCounter{result: countResult(1, 1)}
		runner := NewExecutionQueueMetricRunner(counter, logrus.New(), time.Second)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		runner.Start(ctx)
		runner.Wait()

		if got := counter.callCount(); got != 0 {
			t.Errorf("calls with cancelled context: got %d, want 0", got)
		}
	})
}

// sampleValue reads a labeled counter or histogram sample from the metrics
// endpoint. A missing series reads as zero.
func sampleValue(t *testing.T, metric, action string, status int) float64 {
	t.Helper()

	prefix := fmt.Sprintf(`%s{action=%q,status=%q} `, metric, action, strconv.Itoa(status))
	for _, line := range strings.Split(scrape(t), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimPrefix(line, prefix), 64)
		if err != nil {
			t.Fatalf("parse metric %q: %v", line, err)
		}
		return value
	}
	return 0
}

// unlabeledMetricValue reads an unlabeled gauge sample and fails if absent.
func unlabeledMetricValue(t *testing.T, metric string) float64 {
	t.Helper()

	prefix := metric + " "
	for _, line := range strings.Split(scrape(t), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimPrefix(line, prefix), 64)
		if err != nil {
			t.Fatalf("parse metric %q: %v", line, err)
		}
		return value
	}
	t.Fatalf("metric %q not found", metric)
	return 0
}

func scrape(t *testing.T) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()

	NewHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("expected Prometheus text content type, got %q", got)
	}
	return rec.Body.String()
}
