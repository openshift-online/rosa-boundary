package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/models"
)

// RecordStore persists execution audit records. store.Store satisfies it, so
// the production server can hand its database to NewStoreLogger without this
// package importing the store package.
type RecordStore interface {
	CreateExecutionAudit(ctx context.Context, rec *models.ExecutionAudit) error
}

// writeTimeout bounds the detached audit write. Log runs in a defer, after the
// request or worker context may already be cancelled, so the write uses its own
// context rather than inheriting the cancelled one.
const writeTimeout = 5 * time.Second

var _ Logger = (*StoreLogger)(nil)

// StoreLogger is the production audit.Logger. It durably persists each execution
// audit record to the store AND emits the structured "audit record" log line,
// so the record both survives in the database (queryable, backup-covered) and
// still reaches the CloudWatch -> Firehose -> S3 audit trail. It replaces
// MockLogger, whose records lived only in memory plus that log line.
type StoreLogger struct {
	store  RecordStore
	logger *logrus.Logger
}

// NewStoreLogger returns a Logger that persists records to store and logs them
// through logger.
func NewStoreLogger(store RecordStore, logger *logrus.Logger) *StoreLogger {
	return &StoreLogger{store: store, logger: logger}
}

// Log persists the record and emits the log line. A persistence failure is
// logged but does not block the caller; making execution fail-closed on an
// audit-write failure is tracked separately (ROSAENG-78370 / T6).
func (s *StoreLogger) Log(record Record) {
	logRecord(s.logger, record)

	entry, err := toExecutionAudit(record)
	if err != nil {
		s.logger.WithError(err).Error("Failed to build execution audit record for persistence")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	if err := s.store.CreateExecutionAudit(ctx, entry); err != nil {
		s.logger.WithError(err).Error("Failed to persist execution audit record")
	}
}

// toExecutionAudit converts an in-memory Record into its persisted model,
// serializing the scope target to JSON.
func toExecutionAudit(record Record) (*models.ExecutionAudit, error) {
	var target *string
	if record.Target != nil {
		b, err := json.Marshal(record.Target)
		if err != nil {
			return nil, err
		}
		t := string(b)
		target = &t
	}
	return &models.ExecutionAudit{
		ID:            uuid.New(),
		Timestamp:     record.Timestamp.UTC(),
		CallerID:      record.CallerID,
		Action:        record.Action,
		Target:        target,
		ClusterID:     record.ClusterID,
		ClusterRegion: record.ClusterRegion,
		Decision:      string(record.Decision),
		DenyReason:    record.DenyReason,
		Outcome:       string(record.Outcome),
		Error:         record.Error,
	}, nil
}
