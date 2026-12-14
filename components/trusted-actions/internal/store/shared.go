package store

// The database keeps its original jira columns for existing audit history and
// storage compatibility; the API exposes their values as audit_reference_link.

import (
	"context"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"
)

// openSQLStore completes the backend-agnostic half of store construction:
// verify the connection, then apply the dialect's migrations. If either step
// fails the pool is closed before the error is returned, so a failed
// constructor never leaks connections. Backend-specific DSN handling, pool
// tuning, and connectors stay with each constructor.
func openSQLStore(ctx context.Context, db *sqlx.DB, dialect string, logger *logrus.Logger) (*sqlx.DB, error) {
	if err := db.PingContext(ctx); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			logger.WithError(closeErr).Warn("Failed to close database after ping failure")
		}
		return nil, fmt.Errorf("pinging %s database: %w", dialect, err)
	}

	if err := runMigrations(ctx, db, dialect); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			logger.WithError(closeErr).Warn("Failed to close database after migration failure")
		}
		return nil, fmt.Errorf("running %s migrations: %w", dialect, err)
	}

	return db, nil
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
// are written as "?" and must be rebound for Postgres via db.Rebind before use.
//
// The Since filter is intentionally excluded: timestamp formatting differs
// between SQLite (fixed-width TEXT) and Postgres (native TIMESTAMPTZ). Each
// store appends the Since clause itself after calling this function.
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

// countExecutions returns counts grouped by status for the statuses in
// filter.Status. An empty filter returns an empty result without querying.
func countExecutions(ctx context.Context, db *sqlx.DB, filter ExecutionCountFilter) (*ExecutionCountResult, error) {
	if len(filter.Status) == 0 {
		return &ExecutionCountResult{Items: []ExecutionCountStatusTotal{}}, nil
	}

	placeholders := make([]string, len(filter.Status))
	args := make([]interface{}, len(filter.Status))
	for i, status := range filter.Status {
		placeholders[i] = "?"
		args[i] = status
	}
	query := db.Rebind("SELECT status, COUNT(*) AS total FROM executions WHERE status IN (" +
		strings.Join(placeholders, ", ") + ") GROUP BY status ORDER BY status")

	var rows []struct {
		Status string `db:"status"`
		Total  int    `db:"total"`
	}
	if err := db.SelectContext(ctx, &rows, query, args...); err != nil {
		return nil, fmt.Errorf("counting executions: %w", err)
	}

	items := make([]ExecutionCountStatusTotal, 0, len(rows))
	for _, row := range rows {
		items = append(items, ExecutionCountStatusTotal{Status: row.Status, Total: row.Total})
	}
	return &ExecutionCountResult{Items: items}, nil
}

// buildAuditWhere constructs WHERE clauses for audit queries. Same placeholder
// convention as buildExecutionWhere; Since is excluded for the same reason.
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
