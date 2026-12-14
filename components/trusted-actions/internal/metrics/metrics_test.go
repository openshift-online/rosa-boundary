package metrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

type actionRequest struct {
	action string
	status int
}

type executionCounts struct {
	pending int
	running int
}

// fakeRecorder captures metric calls. It is safe for concurrent use so loop
// tests can read it while the refresh goroutine is running.
type fakeRecorder struct {
	mu        sync.Mutex
	requests  []actionRequest
	counts    []executionCounts
	failures  int
	durations []time.Duration
}

func (f *fakeRecorder) LogActionRequest(action string, status int, duration time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, actionRequest{action: action, status: status})
	f.durations = append(f.durations, duration)
}

func (f *fakeRecorder) LogExecutionCounts(pending, running int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts = append(f.counts, executionCounts{pending: pending, running: running})
}

func (f *fakeRecorder) LogExecutionRefreshFailure() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures++
}

func (f *fakeRecorder) snapshot() ([]actionRequest, []executionCounts, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]actionRequest(nil), f.requests...), append([]executionCounts(nil), f.counts...), f.failures
}

func TestActionMiddleware_RecordsActionAndStatus(t *testing.T) {
	recorder := &fakeRecorder{}
	known := func(name string) bool { return name == "get" }

	router := chi.NewRouter()
	router.Use(ActionMiddleware(recorder, known))
	router.Post("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})

	req := httptest.NewRequest(http.MethodPost, "/get/run", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected status %d, got %d", http.StatusAccepted, rec.Code)
	}
	requests, _, _ := recorder.snapshot()
	want := []actionRequest{{action: "get", status: http.StatusAccepted}}
	if len(requests) != 1 || requests[0] != want[0] {
		t.Errorf("recorded requests = %v, want %v", requests, want)
	}
	if recorder.durations[0] < 0 {
		t.Errorf("recorded duration = %v, want non-negative", recorder.durations[0])
	}
}

func TestActionMiddleware_BoundsUnknownActionLabel(t *testing.T) {
	recorder := &fakeRecorder{}

	router := chi.NewRouter()
	router.Use(ActionMiddleware(recorder, func(string) bool { return false }))
	router.Post("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	req := httptest.NewRequest(http.MethodPost, "/not-a-real-action/run", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status %d, got %d", http.StatusNotFound, rec.Code)
	}
	requests, _, _ := recorder.snapshot()
	want := actionRequest{action: UnknownActionLabel, status: http.StatusNotFound}
	if len(requests) != 1 || requests[0] != want {
		t.Errorf("recorded requests = %v, want [%v]", requests, want)
	}
}

func TestActionMiddleware_IgnoresOtherRoutesAndMethods(t *testing.T) {
	recorder := &fakeRecorder{}

	router := chi.NewRouter()
	router.Use(ActionMiddleware(recorder, func(string) bool { return true }))
	router.Get("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {})
	router.Post("/runs", func(w http.ResponseWriter, _ *http.Request) {})

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/get/run", nil),
		httptest.NewRequest(http.MethodPost, "/runs", nil),
	} {
		router.ServeHTTP(httptest.NewRecorder(), req)
	}

	if requests, _, _ := recorder.snapshot(); len(requests) != 0 {
		t.Errorf("recorded requests = %v, want none", requests)
	}
}

// In the server, the middleware runs in a mounted router ahead of
// authorization middlewares that can respond before chi matches a route. Those
// responses must still be recorded under the action from the path.
func TestActionMiddleware_MountedAheadOfAuthorization(t *testing.T) {
	recorder := &fakeRecorder{}
	known := func(name string) bool { return name == "get" }
	denyUnless := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Allow") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	router := chi.NewRouter()
	router.Route("/api/v0/trusted-actions", func(r chi.Router) {
		r.Use(ActionMiddleware(recorder, known))
		r.Use(denyUnless)
		r.Post("/{action}/run", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		})
		r.Get("/runs/{id}", func(http.ResponseWriter, *http.Request) {})
	})

	send := func(method, path string, allow bool) {
		req := httptest.NewRequest(method, path, nil)
		if allow {
			req.Header.Set("X-Allow", "1")
		}
		router.ServeHTTP(httptest.NewRecorder(), req)
	}
	send(http.MethodPost, "/api/v0/trusted-actions/get/run", false)
	send(http.MethodPost, "/api/v0/trusted-actions/not-a-real-action/run", false)
	send(http.MethodPost, "/api/v0/trusted-actions/get/run", true)
	// Not the run endpoint: never recorded.
	send(http.MethodGet, "/api/v0/trusted-actions/runs/abc", true)
	send(http.MethodPost, "/api/v0/trusted-actions/get/run/extra", true)

	requests, _, _ := recorder.snapshot()
	want := []actionRequest{
		{action: "get", status: http.StatusForbidden},
		{action: UnknownActionLabel, status: http.StatusForbidden},
		{action: "get", status: http.StatusAccepted},
	}
	if len(requests) != len(want) {
		t.Fatalf("recorded requests = %v, want %v", requests, want)
	}
	for i := range want {
		if requests[i] != want[i] {
			t.Errorf("request %d = %v, want %v", i, requests[i], want[i])
		}
	}
}

// A handler that returns without writing a status is sent as 200 by net/http,
// so that is what must be recorded.
func TestActionMiddleware_MissingStatusReportedAs200(t *testing.T) {
	recorder := &fakeRecorder{}

	router := chi.NewRouter()
	router.Use(ActionMiddleware(recorder, func(string) bool { return true }))
	router.Post("/{action}/run", func(http.ResponseWriter, *http.Request) {})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/get/run", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("client status = %d, want %d", rec.Code, http.StatusOK)
	}
	requests, _, _ := recorder.snapshot()
	want := actionRequest{action: "get", status: http.StatusOK}
	if len(requests) != 1 || requests[0] != want {
		t.Errorf("recorded requests = %v, want [%v]", requests, want)
	}
}

// A panicking handler is answered with 500 by a recoverer further out; the
// middleware must record 500 while the panic unwinds past it.
func TestActionMiddleware_PanicReportedAs500(t *testing.T) {
	recorder := &fakeRecorder{}
	recoverer := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}

	router := chi.NewRouter()
	router.Use(recoverer)
	router.Use(ActionMiddleware(recorder, func(string) bool { return true }))
	router.Post("/{action}/run", func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/get/run", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("client status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	requests, _, _ := recorder.snapshot()
	want := actionRequest{action: "get", status: http.StatusInternalServerError}
	if len(requests) != 1 || requests[0] != want {
		t.Errorf("recorded requests = %v, want [%v]", requests, want)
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
	counter := &fakeExecutionCounter{result: countResult(3, 2)}
	recorder := &fakeRecorder{}
	runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), time.Hour)

	runner.updateMetrics(t.Context())

	_, counts, failures := recorder.snapshot()
	if want := (executionCounts{pending: 3, running: 2}); len(counts) != 1 || counts[0] != want {
		t.Errorf("recorded counts = %v, want [%v]", counts, want)
	}
	if failures != 0 {
		t.Errorf("recorded failures = %d, want 0", failures)
	}
}

// A failed refresh must report a failure and no counts, so stale values are
// never emitted as fresh datapoints.
func TestExecutionQueueMetricRunner_UpdateMetrics_FailureRecordsNoCounts(t *testing.T) {
	tests := []struct {
		name   string
		result *store.ExecutionCountResult
		err    error
	}{
		{name: "store error", err: errors.New("database unavailable")},
		{name: "nil result"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			counter := &fakeExecutionCounter{result: tt.result, err: tt.err}
			recorder := &fakeRecorder{}
			runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), time.Hour)

			runner.updateMetrics(t.Context())

			_, counts, failures := recorder.snapshot()
			if len(counts) != 0 {
				t.Errorf("recorded counts = %v, want none", counts)
			}
			if failures != 1 {
				t.Errorf("recorded failures = %d, want 1", failures)
			}
		})
	}
}

// Shutdown cancels the refresher's context, aborting any in-flight query. That
// must not be reported as a refresh failure, or every deploy could trip an
// alarm on ExecutionCountRefreshFailures.
func TestExecutionQueueMetricRunner_UpdateMetrics_CancelledContextRecordsNothing(t *testing.T) {
	counter := &fakeExecutionCounter{err: context.Canceled}
	recorder := &fakeRecorder{}
	runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), time.Hour)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	runner.updateMetrics(ctx)

	_, counts, failures := recorder.snapshot()
	if len(counts) != 0 || failures != 0 {
		t.Errorf("recorded counts = %v, failures = %d, want none", counts, failures)
	}
}

// A status absent from the store result means no rows, so it must be reported
// as zero. Statuses other than pending and running are ignored.
func TestExecutionQueueMetricRunner_UpdateMetrics_MissingStatusReadsZero(t *testing.T) {
	counter := &fakeExecutionCounter{result: &store.ExecutionCountResult{Items: []store.ExecutionCountStatusTotal{
		{Status: "failed", Total: 9},
		{Status: "pending", Total: 1},
		{Status: "succeeded", Total: 7},
	}}}
	recorder := &fakeRecorder{}
	runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), time.Hour)

	runner.updateMetrics(t.Context())

	_, counts, _ := recorder.snapshot()
	if want := (executionCounts{pending: 1, running: 0}); len(counts) != 1 || counts[0] != want {
		t.Errorf("recorded counts = %v, want [%v]", counts, want)
	}
}

func TestNewExecutionQueueMetricRunner_NonPositiveIntervalUsesDefault(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		runner := NewExecutionQueueMetricRunner(&fakeExecutionCounter{}, &fakeRecorder{}, logrus.New(), interval)
		if runner.pollInterval != DefaultExecutionMetricsPollInterval {
			t.Errorf("interval %v: got poll interval %v, want %v", interval, runner.pollInterval, DefaultExecutionMetricsPollInterval)
		}
	}
}

func TestExecutionQueueMetricRunner_RefreshesOnStartAndEachTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 10 * time.Second
		counter := &fakeExecutionCounter{result: countResult(2, 1)}
		recorder := &fakeRecorder{}
		runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), interval)

		ctx, cancel := context.WithCancel(t.Context())
		runner.Start(ctx)

		synctest.Wait()
		if got := counter.callCount(); got != 1 {
			t.Fatalf("calls after start: got %d, want 1", got)
		}

		counter.set(countResult(8, 4), nil)
		time.Sleep(interval)
		synctest.Wait()
		if got := counter.callCount(); got != 2 {
			t.Fatalf("calls after one tick: got %d, want 2", got)
		}
		_, counts, _ := recorder.snapshot()
		want := []executionCounts{{pending: 2, running: 1}, {pending: 8, running: 4}}
		if len(counts) != len(want) || counts[0] != want[0] || counts[1] != want[1] {
			t.Errorf("recorded counts = %v, want %v", counts, want)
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
		recorder := &fakeRecorder{}
		runner := NewExecutionQueueMetricRunner(counter, recorder, logrus.New(), time.Second)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		runner.Start(ctx)
		runner.Wait()

		if got := counter.callCount(); got != 0 {
			t.Errorf("calls with cancelled context: got %d, want 0", got)
		}
		if _, counts, failures := recorder.snapshot(); len(counts) != 0 || failures != 0 {
			t.Errorf("recorded counts = %v, failures = %d, want none", counts, failures)
		}
	})
}
