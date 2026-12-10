package store

// The database keeps its original jira columns for existing audit history and
// storage compatibility; the API exposes their values as audit_reference_link.

import (
	"context"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"
)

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
