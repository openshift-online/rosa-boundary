package metrics

import (
	"strconv"
	"time"
)

var (
	_ ActionRequestLogger  = (*EMFLogger)(nil)
	_ ExecutionCountLogger = (*EMFLogger)(nil)
)

var (
	actionRequestMetricGroup = emfMetricGroup{
		name: "action_request",
		metrics: emfMetrics{
			{Name: "ActionRequests", Unit: emfUnitCount},
			{Name: "ActionRequestDuration", Unit: emfUnitSeconds},
		},
		dimensions: []emfDimensionSet{{"Action", "Status", emfEnvironmentDimension}},
	}

	// executionMetricGroup contains database-wide gauges. Every RTA task
	// reports the same database counts, so overlapping tasks (for example
	// during a rolling deploy) emit duplicate samples into the same series.
	// Consumers must query the Maximum statistic, not Sum or SampleCount.
	executionMetricGroup = emfMetricGroup{
		name: "execution_counts",
		metrics: emfMetrics{
			{Name: "ExecutionQueueDepth", Unit: emfUnitCount},
			{Name: "ExecutionsRunning", Unit: emfUnitCount},
		},
		dimensions: []emfDimensionSet{{emfEnvironmentDimension}},
	}

	executionRefreshFailureMetricGroup = emfMetricGroup{
		name: "execution_refresh_failure",
		metrics: emfMetrics{
			{Name: "ExecutionCountRefreshFailures", Unit: emfUnitCount},
		},
		dimensions: []emfDimensionSet{{emfEnvironmentDimension}},
	}
)

// LogActionRequest emits the action-request count and latency metrics.
//
// action must be a bounded catalog label. The action middleware maps unknown
// path segments to UnknownActionLabel; callers must never pass raw request
// input. Empty or over-1024-character values are invalid EMF dimension values,
// and every new action value creates a separate custom metric.
//
// Any emission error is logged by the logger and does not reach the caller.
func (l *EMFLogger) LogActionRequest(action string, status int, duration time.Duration) {
	l.emit(actionRequestMetricGroup, map[string]any{
		"Action":                action,
		"Status":                strconv.Itoa(status),
		"ActionRequests":        1,
		"ActionRequestDuration": duration.Seconds(),
	})
}

// LogExecutionCounts emits database-wide execution gauges. Call it only after
// a successful refresh; call LogExecutionRefreshFailure when the refresh fails.
// Missing count datapoints are the staleness signal. Multiple tasks can emit
// the same value, so consumers must use the Maximum statistic. Any emission
// error is logged by the logger and does not reach the caller.
func (l *EMFLogger) LogExecutionCounts(pending, running int) {
	l.emit(executionMetricGroup, map[string]any{
		"ExecutionQueueDepth": pending,
		"ExecutionsRunning":   running,
	})
}

// LogExecutionRefreshFailure records one failed execution-count refresh. Call
// it instead of LogExecutionCounts when the refresh fails; the event timestamp
// is the failure time. Any emission error is logged by the logger and does not
// reach the caller.
func (l *EMFLogger) LogExecutionRefreshFailure() {
	l.emit(executionRefreshFailureMetricGroup, map[string]any{
		"ExecutionCountRefreshFailures": 1,
	})
}
