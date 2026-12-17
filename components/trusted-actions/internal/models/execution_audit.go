package models

import (
	"time"

	"github.com/google/uuid"
)

// ExecutionAudit is the persisted form of an executor audit record: one row per
// attempted action execution, carrying the authorization decision and the
// outcome. It is the durable counterpart of internal/audit.Record, which was
// previously only written to the log stream (MockLogger) and never persisted.
type ExecutionAudit struct {
	ID        uuid.UUID
	Timestamp time.Time
	CallerID  string
	Action    string
	// Target is the scope-specific target serialized as JSON, or nil when the
	// execution never resolved one (e.g. denied before a target was derived).
	Target        *string
	ClusterID     string
	ClusterRegion string
	Decision      string
	DenyReason    string
	Outcome       string
	Error         string
}
