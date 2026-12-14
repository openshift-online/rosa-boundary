package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

// emfUnit is a CloudWatch Embedded Metric Format metric unit.
// Add more as needed. Allowed values can be found here:
// https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricDatum.html
type emfUnit string

const (
	emfUnitCount   emfUnit = "Count"
	emfUnitSeconds emfUnit = "Seconds"
)

const (
	// emfEnvironmentDimension is the dimension the logger adds to every event.
	emfEnvironmentDimension = "Environment"
)

// emfQueueSize bounds the number of events waiting for the writer goroutine.
const emfQueueSize = 256

// emfDropLogInterval rate-limits warnings about dropped events.
const emfDropLogInterval = time.Minute

const (
	emfNamespaceMaxLength      = 255
	emfDimensionValueMaxLength = 1024
)

// emfMetricDefinition describes one metric entry in an EMF Metrics array.
//
// StorageResolution will be the default 60-second resolution.
type emfMetricDefinition struct {
	Name string  `json:"Name"`
	Unit emfUnit `json:"Unit,omitempty"`
}

// emfMetrics is one EMF Metrics array. The logger emits the whole array for
// one event.
type emfMetrics []emfMetricDefinition

// emfDimensionSet is one set of dimension names. Each name must also exist as
// a property on the EMF document root.
type emfDimensionSet []string

// emfMetricDirective is one entry in _aws.CloudWatchMetrics. Dimensions holds
// dimension names (references), not their values; the values are root
// properties on emfDocument.
type emfMetricDirective struct {
	Namespace  string            `json:"Namespace"`
	Dimensions []emfDimensionSet `json:"Dimensions"`
	Metrics    emfMetrics        `json:"Metrics"`
}

// emfMetadata is the _aws member of an EMF document.
type emfMetadata struct {
	Timestamp         int64                `json:"Timestamp"`
	CloudWatchMetrics []emfMetricDirective `json:"CloudWatchMetrics"`
}

// EMFLogger emits EMF events to stdout. It is safe for concurrent use.
// Emission is asynchronous: callers hand events to a bounded queue and never
// wait for stdout. When the queue is full, events are dropped and counted.
type EMFLogger struct {
	events    chan emfEvent
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	sendMu    sync.RWMutex // guards closed and serializes Close against in-flight emits
	closed    bool
	dropped   atomic.Uint64
	pending   atomic.Int64

	// Writer-goroutine state.
	reportedDrops uint64
	lastDropLog   time.Time

	out         io.Writer
	now         func() time.Time
	logger      *logrus.Logger
	namespace   string
	environment string
}

type emfEvent struct {
	group      emfMetricGroup
	properties map[string]any
	timestamp  int64
}

// NewEMFLogger creates a logger that writes to stdout and stamps each event
// with its emission time. Every event includes Environment as a dimension.
// It returns an error if namespace or environment is empty, too long, not
// printable ASCII, or only whitespace. Emission errors are logged from the
// background writer and are not returned to callers. Call Close on shutdown
// to drain queued events.
func NewEMFLogger(logger *logrus.Logger, namespace, environment string) (*EMFLogger, error) {
	if err := validateEMFConfig(namespace, environment); err != nil {
		return nil, err
	}
	if logger == nil {
		return nil, errors.New("emf: logger must not be nil")
	}
	return newEMFLogger(os.Stdout, time.Now, logger, namespace, environment), nil
}

// newEMFLogger starts the writer goroutine. out, now, and logger must be
// non-nil; callers are responsible for providing concrete values.
func newEMFLogger(out io.Writer, now func() time.Time, logger *logrus.Logger, namespace, environment string) *EMFLogger {
	l := &EMFLogger{
		events:      make(chan emfEvent, emfQueueSize),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		out:         out,
		now:         now,
		logger:      logger,
		namespace:   namespace,
		environment: environment,
	}
	go l.run()
	return l
}

func validateEMFConfig(namespace, environment string) error {
	if err := validateEMFText("namespace", namespace, emfNamespaceMaxLength); err != nil {
		return err
	}
	return validateEMFText("environment", environment, emfDimensionValueMaxLength)
}

func validateEMFText(name, value string, maxLength int) error {
	if value == "" {
		return fmt.Errorf("emf: %s must not be empty", name)
	}
	if len(value) > maxLength {
		return fmt.Errorf("emf: %s must be at most %d characters", name, maxLength)
	}

	hasNonSpace := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c > 0x7E {
			return fmt.Errorf("emf: %s must contain only printable ASCII characters", name)
		}
		if c != ' ' {
			hasNonSpace = true
		}
	}
	if !hasNonSpace {
		return fmt.Errorf("emf: %s must not contain only whitespace", name)
	}
	return nil
}

// emfCloseError reports that logger shutdown did not finish before the
// context expired. pending is the number of events that were enqueued but not
// yet written, including the event currently blocked in Write.
type emfCloseError struct {
	pending int64
	err     error
}

func (e *emfCloseError) Error() string {
	return fmt.Sprintf("emf: logger close interrupted with %d events pending: %v", e.pending, e.err)
}

// Unwrap returns the context error.
func (e *emfCloseError) Unwrap() error {
	return e.err
}

// Close stops the writer goroutine after draining queued events. It waits for
// the writer only until ctx expires. On timeout it returns an error containing
// the number of events still pending. Close is safe to call more than once.
// Call it after HTTP handlers and the count refresher have stopped; emits that
// race with Close are either drained or counted as dropped.
func (l *EMFLogger) Close(ctx context.Context) error {
	l.closeOnce.Do(func() {
		l.sendMu.Lock()
		l.closed = true
		close(l.stop)
		l.sendMu.Unlock()
	})

	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return &emfCloseError{pending: l.pending.Load(), err: ctx.Err()}
	}
}

// Dropped returns the number of events dropped because the queue was full or
// the logger was already closing.
func (l *EMFLogger) Dropped() uint64 {
	return l.dropped.Load()
}

// emfMetricGroup is one EMF Metrics array plus the dimensions shared by its
// metrics. Every dimension set must include emfEnvironmentDimension; group
// definitions are checked in tests rather than on every emission.
type emfMetricGroup struct {
	name       string
	metrics    emfMetrics
	dimensions []emfDimensionSet
}

// emit queues one EMF document for group. It takes ownership of values;
// callers must pass a freshly built map and must not retain or mutate it. It
// never waits for stdout; if the queue is full, the event is dropped. Errors
// are logged by the writer goroutine so metric emission never affects the
// caller.
func (l *EMFLogger) emit(group emfMetricGroup, values map[string]any) {
	values[emfEnvironmentDimension] = l.environment

	event := emfEvent{
		group:      group,
		properties: values,
		timestamp:  l.now().UnixMilli(),
	}

	l.sendMu.RLock()
	defer l.sendMu.RUnlock()

	if l.closed {
		l.dropped.Add(1)
		return
	}

	l.pending.Add(1)
	select {
	case l.events <- event:
	default:
		l.pending.Add(-1)
		l.dropped.Add(1)
	}
}

func (l *EMFLogger) run() {
	defer close(l.done)

	for {
		select {
		case event := <-l.events:
			l.process(event)
		case <-l.stop:
			l.drain()
			// Drops inside the rate-limit window, or counted after the last
			// processed event, would otherwise never be reported.
			l.reportDrops(true)
			return
		}
	}
}

func (l *EMFLogger) drain() {
	for {
		select {
		case event := <-l.events:
			l.process(event)
		default:
			return
		}
	}
}

func (l *EMFLogger) process(event emfEvent) {
	defer l.pending.Add(-1)

	if err := l.write(event); err != nil {
		l.logger.WithError(err).WithField("metric_group", event.group.name).Error("emitting EMF metric")
	}
	l.reportDrops(false)
}

// reportDrops logs dropped-event warnings from the writer goroutine. It is
// rate-limited unless force is set and only runs when the writer is making
// progress or shutting down, so it never blocks a request.
func (l *EMFLogger) reportDrops(force bool) {
	dropped := l.dropped.Load()
	if dropped == l.reportedDrops {
		return
	}

	now := time.Now()
	if !force && !l.lastDropLog.IsZero() && now.Sub(l.lastDropLog) < emfDropLogInterval {
		return
	}

	l.logger.WithFields(logrus.Fields{
		"dropped_since_last_report": dropped - l.reportedDrops,
		"dropped_total":             dropped,
	}).Warn("dropping EMF metrics")

	l.reportedDrops = dropped
	l.lastDropLog = now
}

func (l *EMFLogger) write(event emfEvent) error {
	event.properties["_aws"] = emfMetadata{
		Timestamp: event.timestamp,
		CloudWatchMetrics: []emfMetricDirective{{
			Namespace:  l.namespace,
			Dimensions: event.group.dimensions,
			Metrics:    event.group.metrics,
		}},
	}

	payload, err := json.Marshal(event.properties)
	if err != nil {
		return fmt.Errorf("emf: marshal %s: %w", groupLabel(event.group), err)
	}
	payload = append(payload, '\n')

	n, err := l.out.Write(payload)
	if err != nil {
		return fmt.Errorf("emf: write %s: %w", groupLabel(event.group), err)
	}
	if n != len(payload) {
		return fmt.Errorf("emf: write %s: %w", groupLabel(event.group), io.ErrShortWrite)
	}
	return nil
}

func groupLabel(group emfMetricGroup) string {
	if group.name == "" {
		return "metric group"
	}
	return group.name
}
