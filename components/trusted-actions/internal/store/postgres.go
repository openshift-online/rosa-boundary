package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/models"
)

// PostgresStore implements Store using a PostgreSQL database. Suitable for
// local testing against a real Postgres instance and for production deployments
// on AWS RDS or Aurora PostgreSQL.
type PostgresStore struct {
	*sqlStore[pgExecutionRow, pgExecutionOutputRow, pgAuditRow]
}

// postgresDialect encodes values for PostgreSQL: native TIMESTAMPTZ values and
// $N placeholders.
type postgresDialect struct{}

func (postgresDialect) rebind(query string) string {
	return sqlx.Rebind(sqlx.DOLLAR, query)
}

func (postgresDialect) encodeTime(t time.Time) any { return t.UTC() }

func (postgresDialect) encodeTimePtr(t *time.Time) any {
	if t == nil {
		return (*time.Time)(nil)
	}
	utc := t.UTC()
	return &utc
}

func (postgresDialect) migrationsDir() string { return "postgres" }

// claimLockClause locks the selected pending row and skips rows already locked
// by other claim transactions, so concurrent workers never claim the same
// execution.
func (postgresDialect) claimLockClause() string { return " FOR UPDATE SKIP LOCKED" }

var _ Store = (*PostgresStore)(nil)

// PostgresConfig holds pool-tuning settings for the PostgresStore.
type PostgresConfig struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

func NewPostgresStore(ctx context.Context, dsn string, cfg PostgresConfig, logger *logrus.Logger) (*PostgresStore, error) {
	db, err := sqlx.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening postgres database: %w", err)
	}

	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}

	if err := openSQLStore(ctx, db, postgresDialect{}.migrationsDir(), logger); err != nil {
		return nil, err
	}

	logger.Info("PostgreSQL database initialized")

	return newPostgresStore(db, logger), nil
}

// newPostgresStore wraps an opened, migrated pool in the shared store using
// Postgres row types and dialect. Both constructors use it.
func newPostgresStore(db *sqlx.DB, logger *logrus.Logger) *PostgresStore {
	return &PostgresStore{sqlStore: &sqlStore[pgExecutionRow, pgExecutionOutputRow, pgAuditRow]{
		db:      db,
		logger:  logger,
		dialect: postgresDialect{},
	}}
}

// ---------------------------------------------------------------------------
// Postgres-specific row types (TIMESTAMPTZ scanned as time.Time, BOOLEAN as bool)
// ---------------------------------------------------------------------------

type pgExecutionRow struct {
	ID                 string     `db:"id"`
	Action             string     `db:"action"`
	Status             string     `db:"status"`
	Reason             string     `db:"reason"`
	ApprovalState      *string    `db:"approval_state"`
	Username           *string    `db:"username"`
	TargetCluster      string     `db:"target_cluster"`
	AuditReferenceLink *string    `db:"jira"`
	DryRun             *bool      `db:"dry_run"`
	Force              *bool      `db:"force"`
	Params             *string    `db:"params"`
	Scope              *string    `db:"scope"`
	Type               *string    `db:"type"`
	Revision           *string    `db:"revision"`
	ManifestWorkName   *string    `db:"manifest_work_name"`
	RunnerSeconds      *int       `db:"runner_seconds"`
	UploadSeconds      *int       `db:"upload_seconds"`
	DurationSeconds    *int       `db:"duration_seconds"`
	CreatedAt          time.Time  `db:"created_at"`
	UpdatedAt          time.Time  `db:"updated_at"`
	CompletedAt        *time.Time `db:"completed_at"`
}

func (r pgExecutionRow) toModel() (*models.Execution, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return nil, fmt.Errorf("parsing execution id: %w", err)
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
		CreatedAt:          r.CreatedAt.UTC(),
		UpdatedAt:          r.UpdatedAt.UTC(),
		CompletedAt:        r.CompletedAt,
	}

	if r.Params != nil {
		raw := json.RawMessage(*r.Params)
		exec.Params = &raw
	}

	if exec.CompletedAt != nil {
		t := exec.CompletedAt.UTC()
		exec.CompletedAt = &t
	}

	return exec, nil
}

type pgExecutionOutputRow struct {
	ID        string `db:"id"`
	ExecId    string `db:"exec_id"`
	Message   string `db:"message"`
	Resources string `db:"resources"`
}

func (r pgExecutionOutputRow) toModel() (*models.ExecutionOutput, error) {
	var resources []map[string]interface{}
	if err := json.Unmarshal([]byte(r.Resources), &resources); err != nil {
		return nil, fmt.Errorf("parsing execution output resources: %w", err)
	}
	return &models.ExecutionOutput{Message: r.Message, Resources: resources}, nil
}

type pgAuditRow struct {
	ID                 string    `db:"id"`
	Timestamp          time.Time `db:"timestamp"`
	Method             string    `db:"method"`
	Path               string    `db:"path"`
	Username           string    `db:"username"`
	StatusCode         int       `db:"status_code"`
	Action             *string   `db:"action"`
	ExecutionID        *string   `db:"execution_id"`
	AuditReferenceLink *string   `db:"jira"`
	ApprovalState      *string   `db:"approval_state"`
	TargetCluster      *string   `db:"target_cluster"`
	SourceIP           string    `db:"source_ip"`
}

func (r pgAuditRow) toModel() (*models.AuditEntry, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return nil, fmt.Errorf("parsing audit entry id: %w", err)
	}

	return &models.AuditEntry{
		ID:                 id,
		Timestamp:          r.Timestamp.UTC(),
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
