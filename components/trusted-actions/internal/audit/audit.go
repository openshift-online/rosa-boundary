package audit

import (
	"time"

	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/actions"
)

type Decision string

const (
	DecisionAllowed Decision = "allowed"
	DecisionDenied  Decision = "denied"
)

type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeSkipped Outcome = "skipped"
)

type Record struct {
	Timestamp time.Time `json:"timestamp"`
	CallerID  string    `json:"caller_id"`
	Action    string    `json:"action"`
	// Target holds the scope-specific target the action ran against; its
	// concrete type determines the shape of the serialized payload.
	Target    actions.Target `json:"target"`
	ClusterID string         `json:"cluster_id"`
	// ClusterRegion is the target cluster's own AWS region, as resolved from
	// OCM to judge the cluster-region allowlist. Empty when resolution never
	// ran — no allowlist is configured, or no execution scope matched the
	// action.
	ClusterRegion string   `json:"cluster_region,omitempty"`
	Decision      Decision `json:"decision"`
	DenyReason    string   `json:"deny_reason,omitempty"`
	Outcome       Outcome  `json:"outcome"`
	Error         string   `json:"error,omitempty"`
}

type Logger interface {
	Log(record Record)
}

// logRecord emits the structured "audit record" log line shared by every Logger
// implementation, so the record reaches the container log stream and, from
// there, the CloudWatch -> Firehose -> S3 audit pipeline.
func logRecord(logger *logrus.Logger, record Record) {
	logger.WithFields(logrus.Fields{
		"caller":         record.CallerID,
		"action":         record.Action,
		"target":         record.Target,
		"cluster_id":     record.ClusterID,
		"cluster_region": record.ClusterRegion,
		"decision":       string(record.Decision),
		"deny_reason":    record.DenyReason,
		"outcome":        string(record.Outcome),
		"error":          record.Error,
	}).Info("audit record")
}
