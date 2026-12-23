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

// timeLayout is a fixed-width RFC3339 layout so SQLite TEXT comparisons sort
// correctly without a native timestamp type.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// sqlDialect owns the backend-specific SQL encoding. SQLite uses "?"
// placeholders and fixed-width TEXT timestamps; Postgres uses $N placeholders
// and native TIMESTAMPTZ values.
type sqlDialect struct{ postgres bool }

func (d sqlDialect) rebind(query string) string {
	if d.postgres {
		return sqlx.Rebind(sqlx.DOLLAR, query)
	}
	return query
}

func (d sqlDialect) encodeTime(t time.Time) any {
	if d.postgres {
		return t.UTC()
	}
	return t.UTC().Format(timeLayout)
}

func (d sqlDialect) encodeTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return d.encodeTime(*t)
}

// claimLockClause returns the row-lock clause for the pending execution
// select. Postgres locks the selected row and skips rows locked by other claim
// transactions, so concurrent workers never claim the same execution. SQLite
// needs none: SQLiteStore limits its pool to one connection, so claims are
// serialized on it until the transaction ends.
func (d sqlDialect) claimLockClause() string {
	if d.postgres {
		return " FOR UPDATE SKIP LOCKED"
	}
	return ""
}

// dbTime scans a SQLite TEXT timestamp or a native Postgres timestamp as UTC.
type dbTime struct{ time.Time }

func (t *dbTime) Scan(v any) error {
	switch v := v.(type) {
	case time.Time:
		t.Time = v.UTC()
		return nil
	case string:
		return t.parse(v)
	case []byte:
		return t.parse(string(v))
	}
	return fmt.Errorf("unsupported timestamp type %T", v)
}

func (t *dbTime) parse(s string) error {
	parsed, err := time.Parse(timeLayout, s)
	t.Time = parsed.UTC()
	return err
}

// sqlStore holds the SQL implementation shared by the SQLite and Postgres
// stores; each backend keeps only its dialect and constructors.
type sqlStore struct {
	db      *sqlx.DB
	logger  *logrus.Logger
	dialect sqlDialect
}

// openSQLStore verifies the connection and applies the dialect's migrations,
// closing the pool on failure so a failed constructor never leaks connections.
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
// it affects no rows, so a missing parent row is detected identically.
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

// Column lists. The order must match the corresponding *Row struct field
// order for sqlx StructScan.
const executionColumns = `id, action, status, reason, approval_state, username, target_cluster,
	jira, dry_run, force, params, scope, type, revision,
	manifest_work_name,
	runner_seconds, upload_seconds, duration_seconds,
	created_at, updated_at, completed_at`

const outputColumns = `id, exec_id, message, resources`

const auditColumns = `id, timestamp, method, path, username, status_code,
	action, execution_id, jira, approval_state, target_cluster, generic`

type executionRow struct {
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
	CreatedAt          dbTime  `db:"created_at"`
	UpdatedAt          dbTime  `db:"updated_at"`
	CompletedAt        *dbTime `db:"completed_at"`
}

func (r executionRow) toModel() (*models.Execution, error) {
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
		CreatedAt:          r.CreatedAt.Time,
		UpdatedAt:          r.UpdatedAt.Time,
	}
	if r.Params != nil {
		raw := json.RawMessage(*r.Params)
		exec.Params = &raw
	}
	if r.CompletedAt != nil {
		exec.CompletedAt = &r.CompletedAt.Time
	}
	return exec, nil
}

type outputRow struct {
	ID        string `db:"id"`
	ExecId    string `db:"exec_id"`
	Message   string `db:"message"`
	Resources string `db:"resources"`
}

func (r outputRow) toModel() (*models.ExecutionOutput, error) {
	var resources []map[string]interface{}
	if err := json.Unmarshal([]byte(r.Resources), &resources); err != nil {
		return nil, fmt.Errorf("parsing execution output resources: %w", err)
	}
	return &models.ExecutionOutput{Message: r.Message, Resources: resources}, nil
}

type auditRow struct {
	ID                 string  `db:"id"`
	Timestamp          dbTime  `db:"timestamp"`
	Method             string  `db:"method"`
	Path               string  `db:"path"`
	Username           string  `db:"username"`
	StatusCode         int     `db:"status_code"`
	Action             *string `db:"action"`
	ExecutionID        *string `db:"execution_id"`
	AuditReferenceLink *string `db:"jira"`
	ApprovalState      *string `db:"approval_state"`
	TargetCluster      *string `db:"target_cluster"`
	Generic            bool    `db:"generic"`
}

func (r auditRow) toModel() (*models.AuditEntry, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return nil, fmt.Errorf("parsing audit entry id: %w", err)
	}
	return &models.AuditEntry{
		ID:                 id,
		Timestamp:          r.Timestamp.Time,
		Method:             r.Method,
		Path:               r.Path,
		Username:           r.Username,
		StatusCode:         r.StatusCode,
		Generic:            r.Generic,
		Action:             r.Action,
		ExecutionID:        r.ExecutionID,
		AuditReferenceLink: r.AuditReferenceLink,
		ApprovalState:      r.ApprovalState,
		TargetCluster:      r.TargetCluster,
	}, nil
}

// whereClauses collects "column = ?" filters. Placeholders must be rebound for
// Postgres via the dialect before use.
type whereClauses struct {
	clauses []string
	args    []any
}

func addEq[T any](w *whereClauses, column string, value *T) {
	if value != nil {
		w.clauses = append(w.clauses, column+" = ?")
		w.args = append(w.args, *value)
	}
}

func addAllowedActions(w *whereClauses, actions []string, includeGeneric bool) {
	if actions == nil {
		return
	}
	if len(actions) == 0 {
		w.clauses = append(w.clauses, "1 = 0")
		return
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(actions)), ",")
	clause := "action IN (" + placeholders + ")"
	if includeGeneric {
		// Only handlers for action-independent endpoints mark rows generic.
		// Migration defaults legacy rows to false, so unclassified reads fail closed.
		clause = "(" + clause + " OR (action IS NULL AND execution_id IS NULL AND generic = ?))"
	}
	w.clauses = append(w.clauses, clause)
	for _, action := range actions {
		w.args = append(w.args, action)
	}
	if includeGeneric {
		w.args = append(w.args, true)
	}
}

// CreateExecution inserts one execution row. Params are stored as raw JSON
// text when set, and every timestamp goes through the dialect.
func (s *sqlStore) CreateExecution(ctx context.Context, exec *models.Execution) error {
	var paramsStr *string
	if exec.Params != nil {
		p := string(*exec.Params)
		paramsStr = &p
	}
	q := s.dialect.rebind(`INSERT INTO executions (` + executionColumns + `) VALUES (
			?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
// commit.
func (s *sqlStore) UpdateExecutionWithResult(ctx context.Context, id uuid.UUID, status, reason string, completedAt *time.Time, output *models.ExecutionOutput) error {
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

func (s *sqlStore) Close() error {
	return s.db.Close()
}

// getOne scans the single row selected by query into a T and converts it.
func getOne[T interface{ toModel() (M, error) }, M any](ctx context.Context, q sqlx.QueryerContext, query, what string, args ...any) (M, error) {
	var raw T
	if err := q.QueryRowxContext(ctx, query, args...).StructScan(&raw); err != nil {
		var zero M
		if errors.Is(err, sql.ErrNoRows) {
			return zero, ErrNotFound
		}
		return zero, fmt.Errorf("querying %s: %w", what, err)
	}
	return raw.toModel()
}

func (s *sqlStore) GetExecution(ctx context.Context, id uuid.UUID) (*models.Execution, error) {
	return getOne[executionRow](ctx, s.db,
		s.dialect.rebind("SELECT "+executionColumns+" FROM executions WHERE id = ?"), "execution", id.String())
}

func (s *sqlStore) GetExecutionOutput(ctx context.Context, execId uuid.UUID) (*models.ExecutionOutput, error) {
	return getOne[outputRow](ctx, s.db,
		s.dialect.rebind("SELECT "+outputColumns+" FROM executions_output WHERE exec_id = ?"), "execution output", execId.String())
}

// listPage counts and selects one page of table rows matching w, newest first.
func listPage[T interface{ toModel() (*M, error) }, M any](ctx context.Context, s *sqlStore, table, columns, timeColumn, what string,
	w whereClauses, since *time.Time, limit, offset int) ([]M, int, error) {
	if since != nil {
		w.clauses = append(w.clauses, timeColumn+" >= ?")
		w.args = append(w.args, s.dialect.encodeTime(*since))
	}
	whereClause := ""
	if len(w.clauses) > 0 {
		whereClause = "WHERE " + strings.Join(w.clauses, " AND ")
	}

	var total int
	countQuery := s.dialect.rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s %s", table, whereClause))
	if err := s.db.GetContext(ctx, &total, countQuery, w.args...); err != nil {
		return nil, 0, fmt.Errorf("counting %s: %w", what, err)
	}
	query := s.dialect.rebind(fmt.Sprintf(
		"SELECT %s FROM %s %s ORDER BY %s DESC, id ASC LIMIT ? OFFSET ?", columns, table, whereClause, timeColumn))
	var rows []T
	if err := s.db.SelectContext(ctx, &rows, query, append(w.args, limit, offset)...); err != nil {
		return nil, 0, fmt.Errorf("listing %s: %w", what, err)
	}
	items := make([]M, 0, len(rows))
	for _, row := range rows {
		item, err := row.toModel()
		if err != nil {
			return nil, 0, err
		}
		items = append(items, *item)
	}
	return items, total, nil
}

// ListExecutions applies the filter; Since is encoded by the dialect because
// SQLite stores fixed-width TEXT while Postgres stores TIMESTAMPTZ.
func (s *sqlStore) ListExecutions(ctx context.Context, filter ExecutionFilter) (*ExecutionListResult, error) {
	var w whereClauses
	addEq(&w, "status", filter.Status)
	addEq(&w, "action", filter.Action)
	addAllowedActions(&w, filter.AllowedActions, false)
	addEq(&w, "target_cluster", filter.Target)
	addEq(&w, "username", filter.Operator)
	addEq(&w, "scope", filter.Scope)
	addEq(&w, "type", filter.Type)
	addEq(&w, "approval_state", filter.ApprovalState)
	addEq(&w, "dry_run", filter.DryRun)
	addEq(&w, "force", filter.Force)
	limit, offset := clampLimit(filter.Limit, 20, 100), clampOffset(filter.Offset)
	items, total, err := listPage[executionRow](ctx, s, "executions", executionColumns, "created_at", "executions",
		w, filter.Since, limit, offset)
	if err != nil {
		return nil, err
	}
	return &ExecutionListResult{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

// CountExecutions returns counts grouped by status for the statuses in
// filter.Status. An empty filter returns an empty result without querying.
func (s *sqlStore) CountExecutions(ctx context.Context, filter ExecutionCountFilter) (*ExecutionCountResult, error) {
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
	var rows []ExecutionCountStatusTotal
	if err := s.db.SelectContext(ctx, &rows, query, args...); err != nil {
		return nil, fmt.Errorf("counting executions: %w", err)
	}
	if rows == nil {
		rows = []ExecutionCountStatusTotal{}
	}
	return &ExecutionCountResult{Items: rows}, nil
}

func (s *sqlStore) CreateAuditEntry(ctx context.Context, entry *models.AuditEntry) error {
	q := s.dialect.rebind(`INSERT INTO audit_entries (` + auditColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.db.ExecContext(ctx, q,
		entry.ID.String(), s.dialect.encodeTime(entry.Timestamp),
		entry.Method, entry.Path, entry.Username, entry.StatusCode,
		entry.Action, entry.ExecutionID, entry.AuditReferenceLink, entry.ApprovalState, entry.TargetCluster, entry.Generic,
	)
	if err != nil {
		return fmt.Errorf("inserting audit entry: %w", err)
	}
	return nil
}

func (s *sqlStore) ListAuditEntries(ctx context.Context, filter AuditFilter) (*AuditListResult, error) {
	var w whereClauses
	addEq(&w, "action", filter.Action)
	addAllowedActions(&w, filter.AllowedActions, true)
	addEq(&w, "target_cluster", filter.Target)
	addEq(&w, "username", filter.Operator)
	addEq(&w, "method", filter.Method)
	addEq(&w, "approval_state", filter.ApprovalState)
	limit, offset := clampLimit(filter.Limit, 50, 200), clampOffset(filter.Offset)
	items, total, err := listPage[auditRow](ctx, s, "audit_entries", auditColumns, "timestamp", "audit entries",
		w, filter.Since, limit, offset)
	if err != nil {
		return nil, err
	}
	return &AuditListResult{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

// ClaimNextExecution atomically claims the oldest pending execution by moving
// it to running inside a transaction; see claimLockClause for serialization.
func (s *sqlStore) ClaimNextExecution(ctx context.Context) (*models.Execution, error) {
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

	var raw executionRow
	if err := tx.QueryRowxContext(ctx,
		s.dialect.rebind("SELECT "+executionColumns+" FROM executions WHERE id = ?"), id).StructScan(&raw); err != nil {
		return nil, fmt.Errorf("querying claimed execution: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing claim transaction: %w", err)
	}
	return raw.toModel()
}

func clampLimit(v, defaultVal, maxVal int) int {
	if v <= 0 {
		return defaultVal
	}
	return min(v, maxVal)
}

func clampOffset(v int) int {
	return max(v, 0)
}
