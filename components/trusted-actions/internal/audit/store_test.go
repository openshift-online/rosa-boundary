package audit

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/actions"
	"github.com/openshift-online/rosa-trusted-actions/internal/models"
)

type fakeRecordStore struct {
	entries []*models.ExecutionAudit
	err     error
}

func (f *fakeRecordStore) CreateExecutionAudit(_ context.Context, rec *models.ExecutionAudit) error {
	if f.err != nil {
		return f.err
	}
	f.entries = append(f.entries, rec)
	return nil
}

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return l
}

func sampleRecord() Record {
	return Record{
		Timestamp:     time.Now(),
		CallerID:      "alice",
		Action:        "get",
		Target:        actions.ResourceTarget{Resource: "pods", Namespace: "openshift-monitoring"},
		ClusterID:     "cluster-123",
		ClusterRegion: "us-east-1",
		Decision:      DecisionAllowed,
		Outcome:       OutcomeSuccess,
	}
}

func TestStoreLogger_LogPersists(t *testing.T) {
	store := &fakeRecordStore{}
	sl := NewStoreLogger(store, quietLogger())

	sl.Log(sampleRecord())

	if len(store.entries) != 1 {
		t.Fatalf("expected 1 persisted execution audit, got %d", len(store.entries))
	}
	got := store.entries[0]
	if got.CallerID != "alice" || got.Action != "get" || got.ClusterID != "cluster-123" {
		t.Errorf("unexpected persisted fields: %+v", got)
	}
	if got.Decision != "allowed" || got.Outcome != "success" {
		t.Errorf("unexpected decision/outcome: %q/%q", got.Decision, got.Outcome)
	}
	if got.Target == nil {
		t.Error("expected the scope target to be serialized, got nil")
	}
}

func TestStoreLogger_LogContinuesOnStoreError(t *testing.T) {
	store := &fakeRecordStore{err: errors.New("db unavailable")}
	sl := NewStoreLogger(store, quietLogger())

	// A persistence failure must be swallowed (logged, not panicked), so the
	// action path is not broken by an audit-write error. Fail-closed behaviour
	// is a separate change (ROSAENG-78370 / T6).
	sl.Log(sampleRecord())

	if len(store.entries) != 0 {
		t.Fatalf("expected no persisted entries when the store errors, got %d", len(store.entries))
	}
}
