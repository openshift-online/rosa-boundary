package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"
	_ "modernc.org/sqlite"

	"github.com/openshift-online/rosa-trusted-actions/internal/models"
)

// timeLayout is a fixed-width RFC3339 layout so SQLite TEXT comparisons sort
// correctly without a native timestamp type.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// SQLiteStore implements Store using a SQLite database. Intended for local
// development and testing; use PostgresStore for production deployments.
type SQLiteStore struct {
	*sqlStore[sqliteExecutionRow, sqliteExecutionOutputRow, sqliteAuditRow]
}

// sqliteDialect encodes values for SQLite: TEXT timestamps in the fixed-width
// timeLayout and native "?" placeholders.
type sqliteDialect struct{}

func (sqliteDialect) rebind(query string) string { return query }

func (sqliteDialect) encodeTime(t time.Time) any {
	return t.UTC().Format(timeLayout)
}

func (sqliteDialect) encodeTimePtr(t *time.Time) any {
	return formatTimePtr(t)
}

func (sqliteDialect) migrationsDir() string { return "sqlite" }

// claimLockClause returns no lock clause. SQLiteStore limits its pool to one
// open connection (SetMaxOpenConns(1)), so claims are serialized on that
// connection and the row selected inside the claim transaction cannot be read
// or written by another claimant until the transaction ends.
func (sqliteDialect) claimLockClause() string { return "" }

var _ Store = (*SQLiteStore)(nil)

func NewSQLiteStore(ctx context.Context, dsn string, logger *logrus.Logger) (*SQLiteStore, error) {
	if dsn == "" {
		dsn = "trusted_actions.db"
		logger.Warn("DATABASE_URL not set, using local file 'trusted_actions.db' — data will be lost in ephemeral environments")
	}

	db, err := sqlx.Open("sqlite", withSQLitePragmas(dsn, map[string]string{
		"_journal_mode": "WAL",
		"_foreign_keys": "on",
		"_busy_timeout": "5000",
	}))
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// SQLite: single connection avoids "database is locked" on file-backed DBs
	// and prevents :memory: from splitting across pool connections.
	db.SetMaxOpenConns(1)

	if err := openSQLStore(ctx, db, sqliteDialect{}.migrationsDir(), logger); err != nil {
		return nil, err
	}

	logger.Info("SQLite database initialized")

	return &SQLiteStore{sqlStore: &sqlStore[sqliteExecutionRow, sqliteExecutionOutputRow, sqliteAuditRow]{
		db:      db,
		logger:  logger,
		dialect: sqliteDialect{},
	}}, nil
}

// ---------------------------------------------------------------------------
// SQLite-specific row types (timestamps stored as TEXT)
// ---------------------------------------------------------------------------

type sqliteExecutionRow struct {
	ID                 string  `db:"id"`
	Action             string  `db:"action"`
	Status             string  `db:"status"`
	Reason             string  `db:"reason"`
	ApprovalState      *string `db:"approval_state"`
	Username           *string `db:"username"`
	TargetCluster      string  `db:"target_cluster"`
	AuditReferenceLink *string `db:"jira"`
	DryRun             *bool   `db:"dry_run"`
	Force              *bool   `db:"force"`
	Params             *string `db:"params"`
	Scope              *string `db:"scope"`
	Type               *string `db:"type"`
	Revision           *string `db:"revision"`
	ManifestWorkName   *string `db:"manifest_work_name"`
	RunnerSeconds      *int    `db:"runner_seconds"`
	UploadSeconds      *int    `db:"upload_seconds"`
	DurationSeconds    *int    `db:"duration_seconds"`
	CreatedAt          string  `db:"created_at"`
	UpdatedAt          string  `db:"updated_at"`
	CompletedAt        *string `db:"completed_at"`
}

func (r sqliteExecutionRow) toModel() (*models.Execution, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return nil, fmt.Errorf("parsing execution id: %w", err)
	}

	createdAt, err := time.Parse(timeLayout, r.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing created_at: %w", err)
	}

	updatedAt, err := time.Parse(timeLayout, r.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing updated_at: %w", err)
	}

	exec := &models.Execution{
		ID:                 id,
		Action:             r.Action,
		Status:             r.Status,
		Reason:             r.Reason,
		ApprovalState:      r.ApprovalState,
		Username:           r.Username,
		TargetCluster:      r.TargetCluster,
		AuditReferenceLink: r.AuditReferenceLink,
		DryRun:             r.DryRun,
		Force:              r.Force,
		Scope:              r.Scope,
		Type:               r.Type,
		Revision:           r.Revision,
		ManifestWorkName:   r.ManifestWorkName,
		RunnerSeconds:      r.RunnerSeconds,
		UploadSeconds:      r.UploadSeconds,
		DurationSeconds:    r.DurationSeconds,
		CreatedAt:          createdAt,
		UpdatedAt:          updatedAt,
	}

	if r.Params != nil {
		raw := json.RawMessage(*r.Params)
		exec.Params = &raw
	}

	if r.CompletedAt != nil {
		t, err := time.Parse(timeLayout, *r.CompletedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing completed_at: %w", err)
		}
		exec.CompletedAt = &t
	}

	return exec, nil
}

type sqliteExecutionOutputRow struct {
	ID        string `db:"id"`
	ExecId    string `db:"exec_id"`
	Message   string `db:"message"`
	Resources string `db:"resources"`
}

func (r sqliteExecutionOutputRow) toModel() (*models.ExecutionOutput, error) {
	var resources []map[string]interface{}
	if err := json.Unmarshal([]byte(r.Resources), &resources); err != nil {
		return nil, fmt.Errorf("parsing execution output resources: %w", err)
	}
	return &models.ExecutionOutput{Message: r.Message, Resources: resources}, nil
}

type sqliteAuditRow struct {
	ID                 string  `db:"id"`
	Timestamp          string  `db:"timestamp"`
	Method             string  `db:"method"`
	Path               string  `db:"path"`
	Username           string  `db:"username"`
	StatusCode         int     `db:"status_code"`
	Action             *string `db:"action"`
	ExecutionID        *string `db:"execution_id"`
	AuditReferenceLink *string `db:"jira"`
	ApprovalState      *string `db:"approval_state"`
	TargetCluster      *string `db:"target_cluster"`
	SourceIP           string  `db:"source_ip"`
}

func (r sqliteAuditRow) toModel() (*models.AuditEntry, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return nil, fmt.Errorf("parsing audit entry id: %w", err)
	}

	ts, err := time.Parse(timeLayout, r.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("parsing timestamp: %w", err)
	}

	return &models.AuditEntry{
		ID:                 id,
		Timestamp:          ts,
		Method:             r.Method,
		Path:               r.Path,
		Username:           r.Username,
		StatusCode:         r.StatusCode,
		Action:             r.Action,
		ExecutionID:        r.ExecutionID,
		AuditReferenceLink: r.AuditReferenceLink,
		ApprovalState:      r.ApprovalState,
		TargetCluster:      r.TargetCluster,
		SourceIP:           r.SourceIP,
	}, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func withSQLitePragmas(dsn string, pragmas map[string]string) string {
	sep := "?"
	if strings.ContainsRune(dsn, '?') {
		sep = "&"
	}
	for k, v := range pragmas {
		if !strings.Contains(dsn, k+"=") {
			dsn += sep + k + "=" + v
			sep = "&"
		}
	}
	return dsn
}

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(timeLayout)
	return &s
}
