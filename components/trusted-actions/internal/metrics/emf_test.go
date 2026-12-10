package metrics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	testEMFNamespace   = "ROSATrustedActions"
	testEMFEnvironment = "stage"
)

var testEMFTime = time.UnixMilli(1559748430481)

func newEMFTestLogger(t *testing.T) (*EMFLogger, *bytes.Buffer) {
	t.Helper()
	logger, out, _ := newEMFTestLoggerWithLogs(t)
	return logger, out
}

func newEMFTestLoggerWithLogs(t *testing.T) (*EMFLogger, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()

	out := &bytes.Buffer{}
	logs := &bytes.Buffer{}
	errorLogger := logrus.New()
	errorLogger.SetOutput(logs)
	errorLogger.SetLevel(logrus.WarnLevel)

	logger := newEMFLogger(out, func() time.Time { return testEMFTime }, errorLogger, testEMFNamespace, testEMFEnvironment)
	cleanupEMFLogger(t, logger)
	return logger, out, logs
}

func closeEMFLogger(t *testing.T, logger *EMFLogger) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := logger.Close(ctx); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func cleanupEMFLogger(t *testing.T, logger *EMFLogger) {
	t.Helper()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = logger.Close(ctx)
	})
}

func TestNewEMFLoggerValidatesConfig(t *testing.T) {
	tests := []struct {
		name        string
		namespace   string
		environment string
		want        string
	}{
		{
			name:        "empty namespace",
			namespace:   "",
			environment: testEMFEnvironment,
			want:        "namespace must not be empty",
		},
		{
			name:        "whitespace namespace",
			namespace:   "   ",
			environment: testEMFEnvironment,
			want:        "namespace must not contain only whitespace",
		},
		{
			name:        "long namespace",
			namespace:   strings.Repeat("n", emfNamespaceMaxLength+1),
			environment: testEMFEnvironment,
			want:        "namespace must be at most 255 characters",
		},
		{
			name:        "non-ASCII namespace",
			namespace:   "ROS\u00c9Boundary",
			environment: testEMFEnvironment,
			want:        "namespace must contain only printable ASCII",
		},
		{
			name:        "control character namespace",
			namespace:   "ROSA\nBoundary",
			environment: testEMFEnvironment,
			want:        "namespace must contain only printable ASCII",
		},
		{
			name:        "empty environment",
			namespace:   testEMFNamespace,
			environment: "",
			want:        "environment must not be empty",
		},
		{
			name:        "whitespace environment",
			namespace:   testEMFNamespace,
			environment: "   ",
			want:        "environment must not contain only whitespace",
		},
		{
			name:        "long environment",
			namespace:   testEMFNamespace,
			environment: strings.Repeat("e", emfDimensionValueMaxLength+1),
			want:        "environment must be at most 1024 characters",
		},
		{
			name:        "non-ASCII environment",
			namespace:   testEMFNamespace,
			environment: "st\u00e4ge",
			want:        "environment must contain only printable ASCII",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logger, err := NewEMFLogger(logrus.New(), test.namespace, test.environment)
			if err == nil {
				if logger != nil {
					closeEMFLogger(t, logger)
				}
				t.Fatal("NewEMFLogger() error = nil, want error")
			}
			if logger != nil {
				t.Errorf("NewEMFLogger() logger = %v, want nil", logger)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("NewEMFLogger() error = %q, want substring %q", err, test.want)
			}
		})
	}
}

func TestNewEMFLoggerAcceptsValidConfig(t *testing.T) {
	tests := []struct {
		name        string
		namespace   string
		environment string
	}{
		{name: "normal", namespace: testEMFNamespace, environment: testEMFEnvironment},
		{
			name:        "maximum lengths",
			namespace:   strings.Repeat("n", emfNamespaceMaxLength),
			environment: strings.Repeat("e", emfDimensionValueMaxLength),
		},
		{name: "spaces inside", namespace: "ROSA Boundary", environment: "stage one"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logger, err := NewEMFLogger(logrus.New(), test.namespace, test.environment)
			if err != nil {
				t.Fatalf("NewEMFLogger() error = %v", err)
			}
			closeEMFLogger(t, logger)
		})
	}
}

func TestNewEMFLoggerRequiresLogger(t *testing.T) {
	logger, err := NewEMFLogger(nil, testEMFNamespace, testEMFEnvironment)
	if err == nil {
		if logger != nil {
			closeEMFLogger(t, logger)
		}
		t.Fatal("NewEMFLogger() error = nil, want error")
	}
	if logger != nil {
		t.Errorf("NewEMFLogger() logger = %v, want nil", logger)
	}
	if !strings.Contains(err.Error(), "logger must not be nil") {
		t.Errorf("NewEMFLogger() error = %q, want nil logger error", err)
	}
}

func TestEMFLogger_LogActionRequest(t *testing.T) {
	logger, out := newEMFTestLogger(t)

	logger.LogActionRequest("get", 202, 125*time.Millisecond)
	closeEMFLogger(t, logger)

	document := decodeEMFDocument(t, out.String())
	assertRootValue(t, document, "Environment", testEMFEnvironment)
	assertRootValue(t, document, "Action", "get")
	assertRootValue(t, document, "Status", "202")
	assertRootValue(t, document, "ActionRequests", float64(1))
	assertRootValue(t, document, "ActionRequestDuration", 0.125)

	directive := singleDirective(t, document)
	if got := directive["Namespace"]; got != testEMFNamespace {
		t.Errorf("Namespace = %v, want %q", got, testEMFNamespace)
	}
	assertDimensionSets(t, directive, [][]string{{"Action", "Status", "Environment"}})

	metrics := arrayField(t, directive, "Metrics")
	if len(metrics) != 2 {
		t.Fatalf("Metrics length = %d, want 2", len(metrics))
	}
	assertMetric(t, metrics, "ActionRequests", emfUnitCount)
	assertMetric(t, metrics, "ActionRequestDuration", emfUnitSeconds)
}

func TestEMFLogger_LogExecutionCounts(t *testing.T) {
	logger, out := newEMFTestLogger(t)

	logger.LogExecutionCounts(3, 2)
	closeEMFLogger(t, logger)

	document := decodeEMFDocument(t, out.String())
	assertRootValue(t, document, "Environment", testEMFEnvironment)
	assertRootValue(t, document, "ExecutionQueueDepth", float64(3))
	assertRootValue(t, document, "ExecutionsRunning", float64(2))

	directive := singleDirective(t, document)
	assertDimensionSets(t, directive, [][]string{{"Environment"}})

	metrics := arrayField(t, directive, "Metrics")
	if len(metrics) != 2 {
		t.Fatalf("Metrics length = %d, want 2", len(metrics))
	}
	assertMetric(t, metrics, "ExecutionQueueDepth", emfUnitCount)
	assertMetric(t, metrics, "ExecutionsRunning", emfUnitCount)
}

func TestEMFLogger_LogExecutionRefreshFailure(t *testing.T) {
	logger, out := newEMFTestLogger(t)

	logger.LogExecutionRefreshFailure()
	closeEMFLogger(t, logger)

	document := decodeEMFDocument(t, out.String())
	assertRootValue(t, document, "Environment", testEMFEnvironment)
	assertRootValue(t, document, "ExecutionCountRefreshFailures", float64(1))

	directive := singleDirective(t, document)
	assertDimensionSets(t, directive, [][]string{{"Environment"}})

	metrics := arrayField(t, directive, "Metrics")
	if len(metrics) != 1 {
		t.Fatalf("Metrics length = %d, want 1", len(metrics))
	}
	assertMetric(t, metrics, "ExecutionCountRefreshFailures", emfUnitCount)
}

func TestEMFLogger_EnvironmentIsLoggerOwned(t *testing.T) {
	group := emfMetricGroup{
		name:       "test",
		metrics:    emfMetrics{{Name: "Value", Unit: emfUnitCount}},
		dimensions: []emfDimensionSet{{emfEnvironmentDimension}},
	}
	logger, out := newEMFTestLogger(t)

	logger.emit(group, map[string]any{
		"Value":       1,
		"Environment": "production",
	})
	closeEMFLogger(t, logger)

	document := decodeEMFDocument(t, out.String())
	assertRootValue(t, document, "Environment", testEMFEnvironment)
	directive := singleDirective(t, document)
	assertDimensionSets(t, directive, [][]string{{"Environment"}})
}

func TestEMFLogger_AcceptsNumericArray(t *testing.T) {
	group := emfMetricGroup{
		name:       "test",
		metrics:    emfMetrics{{Name: "Samples", Unit: emfUnitCount}},
		dimensions: []emfDimensionSet{{emfEnvironmentDimension}},
	}
	logger, out := newEMFTestLogger(t)

	logger.emit(group, map[string]any{"Samples": []float64{1.5, 2.5}})
	closeEMFLogger(t, logger)

	document := decodeEMFDocument(t, out.String())
	samples, ok := document["Samples"].([]any)
	if !ok {
		t.Fatalf("Samples = %T, want array", document["Samples"])
	}
	if !reflect.DeepEqual(samples, []any{1.5, 2.5}) {
		t.Errorf("Samples = %v, want [1.5 2.5]", samples)
	}
}

func TestEMFMetricGroupDefinitions(t *testing.T) {
	groups := []emfMetricGroup{actionRequestMetricGroup, executionMetricGroup, executionRefreshFailureMetricGroup}

	for _, group := range groups {
		t.Run(group.name, func(t *testing.T) {
			if group.name == "" {
				t.Error("group name is empty")
			}
			if len(group.metrics) == 0 {
				t.Fatal("group has no metrics")
			}
			if len(group.metrics) > 100 {
				t.Errorf("group has %d metrics, want at most 100", len(group.metrics))
			}

			metricNames := make(map[string]struct{}, len(group.metrics))
			for _, metric := range group.metrics {
				if metric.Name == "" {
					t.Error("metric name is empty")
					continue
				}
				if _, exists := metricNames[metric.Name]; exists {
					t.Errorf("duplicate metric %q", metric.Name)
				}
				metricNames[metric.Name] = struct{}{}
			}

			if len(group.dimensions) == 0 {
				t.Fatal("group has no dimension sets")
			}

			dimensionSets := make(map[string]struct{}, len(group.dimensions))
			for _, set := range group.dimensions {
				if len(set) > 30 {
					t.Errorf("dimension set has %d names, want at most 30", len(set))
				}

				names := make(map[string]struct{}, len(set))
				hasEnvironment := false
				for _, name := range set {
					if name == "" {
						t.Error("dimension name is empty")
						continue
					}
					if _, exists := names[name]; exists {
						t.Errorf("duplicate dimension %q", name)
					}
					names[name] = struct{}{}
					if _, collides := metricNames[name]; collides {
						t.Errorf("dimension %q collides with a metric name", name)
					}
					if name == emfEnvironmentDimension {
						hasEnvironment = true
					}
				}
				if !hasEnvironment {
					t.Errorf("dimension set %v does not include %q", set, emfEnvironmentDimension)
				}

				key := strings.Join(set, "\x00")
				if _, exists := dimensionSets[key]; exists {
					t.Errorf("duplicate dimension set %v", set)
				}
				dimensionSets[key] = struct{}{}
			}
		})
	}
}

func TestEMFLogger_WriteErrorsAreLogged(t *testing.T) {
	tests := []struct {
		name   string
		writer io.Writer
		want   string
	}{
		{name: "write error", writer: failingEMFWriter{}, want: "write failed"},
		{name: "short write", writer: shortEMFWriter{}, want: "short write"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			errorLogger := logrus.New()
			errorLogger.SetOutput(logs)
			errorLogger.SetLevel(logrus.ErrorLevel)

			logger := newEMFLogger(test.writer, func() time.Time { return testEMFTime }, errorLogger, testEMFNamespace, testEMFEnvironment)
			cleanupEMFLogger(t, logger)

			logger.LogActionRequest("get", 202, time.Second)
			closeEMFLogger(t, logger)

			output := logs.String()
			if strings.Count(output, "emitting EMF metric") != 1 {
				t.Errorf("logged %d emission errors, want 1: %q", strings.Count(output, "emitting EMF metric"), output)
			}
			if !strings.Contains(output, test.want) {
				t.Errorf("log output = %q, want substring %q", output, test.want)
			}
			if !strings.Contains(output, `metric_group=action_request`) {
				t.Errorf("log output = %q, want metric_group field", output)
			}
		})
	}
}

func TestEMFLogger_MarshalErrorsAreLogged(t *testing.T) {
	logger, out, logs := newEMFTestLoggerWithLogs(t)
	group := emfMetricGroup{
		name:       "test",
		metrics:    emfMetrics{{Name: "Value", Unit: emfUnitCount}},
		dimensions: []emfDimensionSet{{emfEnvironmentDimension}},
	}

	logger.emit(group, map[string]any{"Value": math.NaN()})
	closeEMFLogger(t, logger)

	if out.Len() != 0 {
		t.Errorf("wrote %q for a marshal failure", out.String())
	}
	output := logs.String()
	if strings.Count(output, "emitting EMF metric") != 1 {
		t.Errorf("logged %d emission errors, want 1: %q", strings.Count(output, "emitting EMF metric"), output)
	}
	if !strings.Contains(output, "marshal") {
		t.Errorf("log output = %q, want marshal error", output)
	}
}

func TestEMFLogger_ConcurrentWrites(t *testing.T) {
	logger, out := newEMFTestLogger(t)

	const writes = 20
	var wg sync.WaitGroup
	for range writes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.LogActionRequest("get", 202, 125*time.Millisecond)
		}()
	}
	wg.Wait()
	closeEMFLogger(t, logger)

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != writes {
		t.Fatalf("wrote %d lines, want %d", len(lines), writes)
	}
	for _, line := range lines {
		var document map[string]any
		if err := json.Unmarshal([]byte(line), &document); err != nil {
			t.Errorf("line is not valid JSON: %v: %q", err, line)
		}
	}
}

func TestEMFLogger_DropsWhenWriterBlocks(t *testing.T) {
	writer := &blockingEMFWriter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	logs := &bytes.Buffer{}
	errorLogger := logrus.New()
	errorLogger.SetOutput(logs)
	errorLogger.SetLevel(logrus.WarnLevel)

	logger := newEMFLogger(writer, func() time.Time { return testEMFTime }, errorLogger, testEMFNamespace, testEMFEnvironment)
	defer writer.unblock()
	cleanupEMFLogger(t, logger)

	logger.LogActionRequest("get", 202, time.Second)
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}

	for range emfQueueSize {
		logger.LogActionRequest("get", 202, time.Second)
	}
	logger.LogActionRequest("get", 202, time.Second)

	if got := logger.Dropped(); got != 1 {
		t.Errorf("Dropped() = %d, want 1", got)
	}

	writer.unblock()
	closeEMFLogger(t, logger)

	output := logs.String()
	if !strings.Contains(output, "dropping EMF metrics") {
		t.Errorf("log output = %q, want drop warning", output)
	}
	if !strings.Contains(output, "dropped_total=1") {
		t.Errorf("log output = %q, want dropped_total=1", output)
	}
}

func TestEMFLogger_ReportDropsRateLimited(t *testing.T) {
	logger, _, logs := newEMFTestLoggerWithLogs(t)

	logger.dropped.Store(5)
	logger.reportDrops(false)
	if got := strings.Count(logs.String(), "dropping EMF metrics"); got != 1 {
		t.Fatalf("logged %d drop warnings, want 1: %q", got, logs.String())
	}

	logger.dropped.Store(9)
	logger.reportDrops(false)
	if got := strings.Count(logs.String(), "dropping EMF metrics"); got != 1 {
		t.Fatalf("logged %d drop warnings within interval, want 1: %q", got, logs.String())
	}

	logger.lastDropLog = time.Now().Add(-2 * emfDropLogInterval)
	logger.reportDrops(false)
	if got := strings.Count(logs.String(), "dropping EMF metrics"); got != 2 {
		t.Fatalf("logged %d drop warnings after interval, want 2: %q", got, logs.String())
	}
}

// Drops held back by the rate limit must still be reported when the logger
// shuts down; otherwise they are never logged.
func TestEMFLogger_CloseReportsUnreportedDrops(t *testing.T) {
	logger, _, logs := newEMFTestLoggerWithLogs(t)

	// No events are queued, so the writer goroutine does not touch the drop
	// state until Close; closing the stop channel orders these writes first.
	logger.dropped.Store(3)
	logger.lastDropLog = time.Now()

	closeEMFLogger(t, logger)

	output := logs.String()
	if got := strings.Count(output, "dropping EMF metrics"); got != 1 {
		t.Fatalf("logged %d drop warnings on Close, want 1: %q", got, output)
	}
	if !strings.Contains(output, "dropped_total=3") {
		t.Errorf("log output = %q, want dropped_total=3", output)
	}
}

func TestEMFLogger_EmitAfterCloseIsDropped(t *testing.T) {
	logger, out := newEMFTestLogger(t)
	closeEMFLogger(t, logger)

	before := logger.Dropped()
	logger.LogActionRequest("get", 202, time.Second)

	if got := logger.Dropped(); got != before+1 {
		t.Errorf("Dropped() = %d, want %d", got, before+1)
	}
	if out.Len() != 0 {
		t.Errorf("wrote %q after Close", out.String())
	}
}

func TestEMFLogger_CloseTimesOutWhenWriterBlocks(t *testing.T) {
	writer := &blockingEMFWriter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	logger := newEMFLogger(writer, func() time.Time { return testEMFTime }, logrus.New(), testEMFNamespace, testEMFEnvironment)
	defer writer.unblock()
	cleanupEMFLogger(t, logger)

	logger.LogActionRequest("get", 202, time.Second)
	logger.LogActionRequest("get", 202, time.Second)
	logger.LogActionRequest("get", 202, time.Second)
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := logger.Close(ctx)

	var closeErr *emfCloseError
	if !errors.As(err, &closeErr) {
		t.Fatalf("Close() error = %v, want *emfCloseError", err)
	}
	if closeErr.pending != 3 {
		t.Errorf("Close() pending = %d, want 3", closeErr.pending)
	}
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Errorf("Close() error = %v, want deadline exceeded", closeErr)
	}

	writer.unblock()
	closeCtx, cancelClose := context.WithTimeout(context.Background(), time.Second)
	defer cancelClose()
	if err := logger.Close(closeCtx); err != nil {
		t.Errorf("Close() after unblock error = %v", err)
	}
}

func decodeEMFDocument(t *testing.T, output string) map[string]any {
	t.Helper()

	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("output does not end with newline: %q", output)
	}
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("output has %d lines, want 1: %q", len(lines), output)
	}
	if !strings.HasPrefix(lines[0], "{") {
		t.Fatalf("output does not start with JSON object: %q", lines[0])
	}

	var document map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &document); err != nil {
		t.Fatalf("output is not valid JSON: %v: %q", err, lines[0])
	}
	return document
}

func singleDirective(t *testing.T, document map[string]any) map[string]any {
	t.Helper()

	aws := objectField(t, document, "_aws")
	if got := aws["Timestamp"]; got != float64(testEMFTime.UnixMilli()) {
		t.Errorf("Timestamp = %v, want %d", got, testEMFTime.UnixMilli())
	}

	directives := arrayField(t, aws, "CloudWatchMetrics")
	if len(directives) != 1 {
		t.Fatalf("CloudWatchMetrics length = %d, want 1", len(directives))
	}
	directive, ok := directives[0].(map[string]any)
	if !ok {
		t.Fatalf("CloudWatchMetrics[0] is %T, want object", directives[0])
	}
	return directive
}

func assertDimensionSets(t *testing.T, directive map[string]any, want [][]string) {
	t.Helper()

	dimensions := arrayField(t, directive, "Dimensions")
	if len(dimensions) != len(want) {
		t.Fatalf("Dimensions length = %d, want %d", len(dimensions), len(want))
	}

	for i, wantSet := range want {
		gotSet, ok := dimensions[i].([]any)
		if !ok {
			t.Fatalf("Dimensions[%d] is %T, want array", i, dimensions[i])
		}
		if len(gotSet) != len(wantSet) {
			t.Fatalf("Dimensions[%d] length = %d, want %d", i, len(gotSet), len(wantSet))
		}
		for j, wantName := range wantSet {
			if gotSet[j] != wantName {
				t.Errorf("Dimensions[%d][%d] = %v, want %q", i, j, gotSet[j], wantName)
			}
		}
	}
}

func assertRootValue(t *testing.T, document map[string]any, key string, want any) {
	t.Helper()

	got, ok := document[key]
	if !ok {
		t.Fatalf("%q is missing", key)
	}
	if got != want {
		t.Errorf("%q = %v, want %v", key, got, want)
	}
}

// assertMetric checks a metric's unit and that StorageResolution is absent, so
// the metric stays at CloudWatch's standard resolution (see
// emfMetricDefinition).
func assertMetric(t *testing.T, metrics []any, name string, unit emfUnit) {
	t.Helper()

	for _, item := range metrics {
		metric, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("metric is %T, want object", item)
		}
		if metric["Name"] != name {
			continue
		}
		if got := metric["Unit"]; got != string(unit) {
			t.Errorf("%s Unit = %v, want %q", name, got, unit)
		}
		if got, ok := metric["StorageResolution"]; ok {
			t.Errorf("%s StorageResolution = %v, want absent (standard resolution)", name, got)
		}
		return
	}
	t.Fatalf("metric %q not found", name)
}

func objectField(t *testing.T, parent map[string]any, name string) map[string]any {
	t.Helper()

	value, ok := parent[name]
	if !ok {
		t.Fatalf("%q is missing", name)
	}
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%q is %T, want object", name, value)
	}
	return object
}

func arrayField(t *testing.T, parent map[string]any, name string) []any {
	t.Helper()

	value, ok := parent[name]
	if !ok {
		t.Fatalf("%q is missing", name)
	}
	array, ok := value.([]any)
	if !ok {
		t.Fatalf("%q is %T, want array", name, value)
	}
	return array
}

type failingEMFWriter struct{}

func (failingEMFWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

type shortEMFWriter struct{}

func (shortEMFWriter) Write(p []byte) (int, error) {
	return len(p) - 1, nil
}

type blockingEMFWriter struct {
	started     chan struct{}
	release     chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
}

func (w *blockingEMFWriter) Write(p []byte) (int, error) {
	w.startOnce.Do(func() {
		close(w.started)
	})
	<-w.release
	return len(p), nil
}

func (w *blockingEMFWriter) unblock() {
	w.releaseOnce.Do(func() {
		close(w.release)
	})
}
