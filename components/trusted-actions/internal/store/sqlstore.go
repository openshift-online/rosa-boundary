package store

// The database keeps its original jira columns for existing audit history and
// storage compatibility; the API exposes their values as audit_reference_link.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/models"
)

// sqlDialect owns the backend-specific value and SQL encoding: placeholder
// rebinding, timestamp encoding, the on-disk migration directory name, and the
// row-lock clause used when claiming work.
// It deliberately holds no database handle so the shared store can drive
// either backend.
type sqlDialect interface {
	rebind(query string) string
	encodeTime(t time.Time) any
	encodeTimePtr(t *time.Time) any
	migrationsDir() string
	// claimLockClause returns the backend's row-lock clause for the pending
	// execution select, or "" when the backend serializes claims another way.
	claimLockClause() string
}

// executionRow is implemented by each backend's execution row type, whose
// toModel method translates one scanned row into the API model.
type executionRow interface {
	toModel() (*models.Execution, error)
}

// outputRow is implemented by each backend's execution output row type.
type outputRow interface {
	toModel() (*models.ExecutionOutput, error)
}

// auditRow is implemented by each backend's audit row type.
type auditRow interface {
	toModel() (*models.AuditEntry, error)
}

// sqlStore holds the backend-agnostic SQL implementation shared by the SQLite
// and Postgres stores. E, O, and A are each backend's row types; the read,
// audit, lifecycle, execution write, and claim methods are written once here,
// while each backend keeps only its dialect and constructors.
type sqlStore[E executionRow, O outputRow, A auditRow] struct {
	db      *sqlx.DB
	logger  *logrus.Logger
	dialect sqlDialect
}

// openSQLStore completes the backend-agnostic half of store construction:
// verify the connection, then apply the dialect's migrations. If either step
// fails the pool is closed before the error is returned, so a failed
// constructor never leaks connections. Backend-specific DSN handling, pool
// tuning, and connectors stay with each constructor.
func openSQLStore(ctx context.Context, db *sqlx.DB, migrationsDir string, logger *logrus.Logger) error {
	if err := db.PingContext(ctx); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			logger.WithError(closeErr).Warn("Failed to close database after ping failure")
		}
		return fmt.Errorf("pinging %s database: %w", migrationsDir, err)
	}

	if err := runMigrations(ctx, db, migrationsDir); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			logger.WithError(closeErr).Warn("Failed to close database after migration failure")
		}
		return fmt.Errorf("running %s migrations: %w", migrationsDir, err)
	}

	return nil
}

// execExpectRows executes a statement inside tx and reports ErrNotFound when
// it affects no rows. Both backends use it for the status update and output
// insert so a missing parent row is detected identically.
func execExpectRows(ctx context.Context, tx *sqlx.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Column lists used by both SQLiteStore and PostgresStore. The order must
// match the corresponding *Row struct field order for sqlx StructScan.
const executionColumns = `id, action, status, reason, approval_state, username, target_cluster,
	jira, dry_run, force, params, scope, type, revision,
	manifest_work_name,
	runner_seconds, upload_seconds, duration_seconds,
	created_at, updated_at, completed_at`

const outputColumns = `id, exec_id, message, resources`

const auditColumns = `id, timestamp, method, path, username, status_code,
	action, execution_id, jira, approval_state, target_cluster`

// buildExecutionWhere constructs WHERE clauses for execution queries. Placeholders
// are written as "?" and must be rebound for Postgres via the dialect before use.
//
// The Since filter is intentionally excluded: timestamp formatting differs
// between SQLite (fixed-width TEXT) and Postgres (native TIMESTAMPTZ). The
// shared list query appends the Since clause using the dialect's encoding.
func buildExecutionWhere(filter ExecutionFilter) ([]string, []interface{}) {
	var clauses []string
	var args []interface{}

	if filter.Status != nil {
		clauses = append(clauses, "status = ?")
		args = append(args, *filter.Status)
	}
	if filter.Action != nil {
		clauses = append(clauses, "action = ?")
		args = append(args, *filter.Action)
	}
	if filter.Target != nil {
		clauses = append(clauses, "target_cluster = ?")
		args = append(args, *filter.Target)
	}
	if filter.Operator != nil {
		clauses = append(clauses, "username = ?")
		args = append(args, *filter.Operator)
	}
	if filter.Scope != nil {
		clauses = append(clauses, "scope = ?")
		args = append(args, *filter.Scope)
	}
	if filter.Type != nil {
		clauses = append(clauses, "type = ?")
		args = append(args, *filter.Type)
	}
	if filter.ApprovalState != nil {
		clauses = append(clauses, "approval_state = ?")
		args = append(args, *filter.ApprovalState)
	}
	if filter.DryRun != nil {
		clauses = append(clauses, "dry_run = ?")
		args = append(args, *filter.DryRun)
	}
	if filter.Force != nil {
		clauses = append(clauses, "force = ?")
		args = append(args, *filter.Force)
	}

	return clauses, args
}

// buildAuditWhere constructs WHERE clauses for audit queries. Same placeholder
// convention as buildExecutionWhere; Since is excluded for the same reason and
// is appended by the shared ListAuditEntries using the dialect's encoding.
func buildAuditWhere(filter AuditFilter) ([]string, []interface{}) {
	var clauses []string
	var args []interface{}

	if filter.Action != nil {
		clauses = append(clauses, "action = ?")
		args = append(args, *filter.Action)
	}
	if filter.Target != nil {
		clauses = append(clauses, "target_cluster = ?")
		args = append(args, *filter.Target)
	}
	if filter.Operator != nil {
		clauses = append(clauses, "username = ?")
		args = append(args, *filter.Operator)
	}
	if filter.Method != nil {
		clauses = append(clauses, "method = ?")
		args = append(args, *filter.Method)
	}
	if filter.ApprovalState != nil {
		clauses = append(clauses, "approval_state = ?")
		args = append(args, *filter.ApprovalState)
	}

	return clauses, args
}

// CreateExecution inserts one execution row. Params are stored as raw JSON
// text when set, and every timestamp goes through the dialect so SQLite keeps
// fixed-width TEXT while Postgres keeps native TIMESTAMPTZ.
func (s *sqlStore[E, O, A]) CreateExecution(ctx context.Context, exec *models.Execution) error {
	var paramsStr *string
	if exec.Params != nil {
		p := string(*exec.Params)
		paramsStr = &p
	}

	q := s.dialect.rebind(`
		INSERT INTO executions (
			id, action, status, reason, approval_state, username, target_cluster,
			jira, dry_run, force, params, scope, type, revision,
			manifest_work_name,
			runner_seconds, upload_seconds, duration_seconds,
			created_at, updated_at, completed_at
		) VALUES (
			?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?,
			?,
			?, ?, ?,
			?, ?, ?
		)`)

	_, err := s.db.ExecContext(ctx, q,
		exec.ID.String(), exec.Action, exec.Status, exec.Reason, exec.ApprovalState, exec.Username, exec.TargetCluster,
		exec.AuditReferenceLink, exec.DryRun, exec.Force, paramsStr, exec.Scope, exec.Type, exec.Revision,
		exec.ManifestWorkName,
		exec.RunnerSeconds, exec.UploadSeconds, exec.DurationSeconds,
		s.dialect.encodeTime(exec.CreatedAt), s.dialect.encodeTime(exec.UpdatedAt),
		s.dialect.encodeTimePtr(exec.CompletedAt),
	)
	if err != nil {
		return fmt.Errorf("inserting execution: %w", err)
	}
	return nil
}

// UpdateExecutionWithResult applies the terminal state and replaces the
// execution's output row in one transaction: status update (which reports
// ErrNotFound for a missing execution), output delete, optional output insert,
// commit. BeginTxx runs on the single SQLite connection there, and on an
// ordinary pooled connection for Postgres.
func (s *sqlStore[E, O, A]) UpdateExecutionWithResult(ctx context.Context, id uuid.UUID, status, reason string, completedAt *time.Time, output *models.ExecutionOutput) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("initiating transaction: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			s.logger.WithError(err).Warn("Failed to rollback transaction")
		}
	}()

	err = execExpectRows(ctx, tx, s.dialect.rebind(
		`UPDATE executions SET status = ?, reason = ?, updated_at = ?, completed_at = ? WHERE id = ?`),
		status, reason, s.dialect.encodeTime(time.Now().UTC()), s.dialect.encodeTimePtr(completedAt), id.String())
	if err != nil {
		return fmt.Errorf("updating execution status: %w", err)
	}

	if _, err := tx.ExecContext(ctx, s.dialect.rebind(
		`DELETE FROM executions_output WHERE exec_id = ?`), id.String()); err != nil {
		return fmt.Errorf("deleting execution output: %w", err)
	}

	if output != nil {
		resourcesData, err := json.Marshal(output.Resources)
		if err != nil {
			return fmt.Errorf("serialising execution output resources: %w", err)
		}

		err = execExpectRows(ctx, tx, s.dialect.rebind(
			`INSERT INTO executions_output (`+outputColumns+`) VALUES (?, ?, ?, ?)`),
			uuid.New().String(), id.String(), output.Message, string(resourcesData))
		if err != nil {
			return fmt.Errorf("creating execution output: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}

func (s *sqlStore[E, O, A]) Close() error {
	return s.db.Close()
}

func (s *sqlStore[E, O, A]) GetExecution(ctx context.Context, id uuid.UUID) (*models.Execution, error) {
	q := s.dialect.rebind("SELECT " + executionColumns + " FROM executions WHERE id = ?")
	row := s.db.QueryRowxContext(ctx, q, id.String())

	var raw E
	if err := row.StructScan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying execution: %w", err)
	}

	return raw.toModel()
}

func (s *sqlStore[E, O, A]) GetExecutionOutput(ctx context.Context, execId uuid.UUID) (*models.ExecutionOutput, error) {
	q := s.dialect.rebind("SELECT " + outputColumns + " FROM executions_output WHERE exec_id = ?")
	row := s.db.QueryRowxContext(ctx, q, execId.String())

	var raw O
	if err := row.StructScan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying execution output: %w", err)
	}

	return raw.toModel()
}

func (s *sqlStore[E, O, A]) ListExecutions(ctx context.Context, filter ExecutionFilter) (*ExecutionListResult, error) {
	where, args := buildExecutionWhere(filter)
	if filter.Since != nil {
		where = append(where, "created_at >= ?")
		args = append(args, s.dialect.encodeTime(*filter.Since))
	}

	whereClause := ""
	if len(where) > 0 {
		whereClause = "WHERE " + strings.Join(where, " AND ")
	}

	var total int
	countQuery := s.dialect.rebind(fmt.Sprintf("SELECT COUNT(*) FROM executions %s", whereClause))
	if err := s.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, fmt.Errorf("counting executions: %w", err)
	}

	limit := clampLimit(filter.Limit, 20, 100)
	offset := clampOffset(filter.Offset)

	query := s.dialect.rebind(fmt.Sprintf(
		"SELECT %s FROM executions %s ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?",
		executionColumns, whereClause))
	args = append(args, limit, offset)

	var rows []E
	if err := s.db.SelectContext(ctx, &rows, query, args...); err != nil {
		return nil, fmt.Errorf("listing executions: %w", err)
	}

	items := make([]models.Execution, 0, len(rows))
	for _, row := range rows {
		exec, err := row.toModel()
		if err != nil {
			return nil, err
		}
		items = append(items, *exec)
	}

	return &ExecutionListResult{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

// CountExecutions returns counts grouped by status for the statuses in
// filter.Status. An empty filter returns an empty result without querying.
func (s *sqlStore[E, O, A]) CountExecutions(ctx context.Context, filter ExecutionCountFilter) (*ExecutionCountResult, error) {
	if len(filter.Status) == 0 {
		return &ExecutionCountResult{Items: []ExecutionCountStatusTotal{}}, nil
	}

	placeholders := make([]string, len(filter.Status))
	args := make([]interface{}, len(filter.Status))
	for i, status := range filter.Status {
		placeholders[i] = "?"
		args[i] = status
	}
	query := s.dialect.rebind("SELECT status, COUNT(*) AS total FROM executions WHERE status IN (" +
		strings.Join(placeholders, ", ") + ") GROUP BY status ORDER BY status")

	var rows []struct {
		Status string `db:"status"`
		Total  int    `db:"total"`
	}
	if err := s.db.SelectContext(ctx, &rows, query, args...); err != nil {
		return nil, fmt.Errorf("counting executions: %w", err)
	}

	items := make([]ExecutionCountStatusTotal, 0, len(rows))
	for _, row := range rows {
		items = append(items, ExecutionCountStatusTotal{Status: row.Status, Total: row.Total})
	}
	return &ExecutionCountResult{Items: items}, nil
}

func (s *sqlStore[E, O, A]) CreateAuditEntry(ctx context.Context, entry *models.AuditEntry) error {
	q := s.dialect.rebind(`
		INSERT INTO audit_entries (
			id, timestamp, method, path, username, status_code,
			action, execution_id, jira, approval_state, target_cluster
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)

	_, err := s.db.ExecContext(ctx, q,
		entry.ID.String(), s.dialect.encodeTime(entry.Timestamp),
		entry.Method, entry.Path, entry.Username, entry.StatusCode,
		entry.Action, entry.ExecutionID, entry.AuditReferenceLink, entry.ApprovalState, entry.TargetCluster,
	)
	if err != nil {
		return fmt.Errorf("inserting audit entry: %w", err)
	}
	return nil
}

func (s *sqlStore[E, O, A]) CreateExecutionAudit(ctx context.Context, rec *models.ExecutionAudit) error {
	q := s.dialect.rebind(`
		INSERT INTO execution_audit (
			id, timestamp, caller_id, action, target,
			cluster_id, cluster_region, decision, deny_reason, outcome, error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)

	_, err := s.db.ExecContext(ctx, q,
		rec.ID.String(), s.dialect.encodeTime(rec.Timestamp), rec.CallerID, rec.Action, rec.Target,
		rec.ClusterID, rec.ClusterRegion, rec.Decision, rec.DenyReason, rec.Outcome, rec.Error,
	)
	if err != nil {
		return fmt.Errorf("inserting execution audit: %w", err)
	}
	return nil
}

func (s *sqlStore[E, O, A]) ListAuditEntries(ctx context.Context, filter AuditFilter) (*AuditListResult, error) {
	where, args := buildAuditWhere(filter)
	if filter.Since != nil {
		where = append(where, "timestamp >= ?")
		args = append(args, s.dialect.encodeTime(*filter.Since))
	}

	whereClause := ""
	if len(where) > 0 {
		whereClause = "WHERE " + strings.Join(where, " AND ")
	}

	var total int
	countQuery := s.dialect.rebind(fmt.Sprintf("SELECT COUNT(*) FROM audit_entries %s", whereClause))
	if err := s.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, fmt.Errorf("counting audit entries: %w", err)
	}

	limit := clampLimit(filter.Limit, 50, 200)
	offset := clampOffset(filter.Offset)

	query := s.dialect.rebind(fmt.Sprintf(
		"SELECT %s FROM audit_entries %s ORDER BY timestamp DESC, id ASC LIMIT ? OFFSET ?",
		auditColumns, whereClause))
	args = append(args, limit, offset)

	var rows []A
	if err := s.db.SelectContext(ctx, &rows, query, args...); err != nil {
		return nil, fmt.Errorf("listing audit entries: %w", err)
	}

	items := make([]models.AuditEntry, 0, len(rows))
	for _, row := range rows {
		entry, err := row.toModel()
		if err != nil {
			return nil, err
		}
		items = append(items, *entry)
	}

	return &AuditListResult{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

// ClaimNextExecution atomically claims the oldest pending execution by moving
// it to running inside a transaction. The backend supplies only the row-lock
// clause: Postgres skips rows already locked by another worker, while SQLite
// relies on its single-connection pool to serialize claims.
func (s *sqlStore[E, O, A]) ClaimNextExecution(ctx context.Context) (*models.Execution, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("beginning claim transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var id string
	err = tx.GetContext(ctx, &id,
		"SELECT id FROM executions WHERE status = 'pending' ORDER BY created_at ASC, id ASC LIMIT 1"+
			s.dialect.claimLockClause())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("selecting next pending execution: %w", err)
	}

	// #nosec G701 -- the query is a constant literal rebound to the backend's
	// placeholder syntax; no caller input reaches the statement.
	if _, err := tx.ExecContext(ctx,
		s.dialect.rebind("UPDATE executions SET status = 'running', updated_at = ? WHERE id = ?"),
		s.dialect.encodeTime(time.Now()), id,
	); err != nil {
		return nil, fmt.Errorf("claiming execution: %w", err)
	}

	row := tx.QueryRowxContext(ctx,
		s.dialect.rebind("SELECT "+executionColumns+" FROM executions WHERE id = ?"), id)
	var raw E
	if err := row.StructScan(&raw); err != nil {
		return nil, fmt.Errorf("querying claimed execution: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing claim transaction: %w", err)
	}

	return raw.toModel()
}

func clampLimit(v, defaultVal, max int) int {
	if v <= 0 {
		return defaultVal
	}
	if v > max {
		return max
	}
	return v
}

func clampOffset(v int) int {
	if v < 0 {
		return 0
	}
	return v
}
