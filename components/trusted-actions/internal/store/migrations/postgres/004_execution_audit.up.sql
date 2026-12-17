CREATE TABLE IF NOT EXISTS execution_audit (
    id              TEXT        PRIMARY KEY,
    timestamp       TIMESTAMPTZ NOT NULL,
    caller_id       TEXT        NOT NULL,
    action          TEXT        NOT NULL,
    target          TEXT,
    cluster_id      TEXT        NOT NULL,
    cluster_region  TEXT        NOT NULL DEFAULT '',
    decision        TEXT        NOT NULL DEFAULT '',
    deny_reason     TEXT        NOT NULL DEFAULT '',
    outcome         TEXT        NOT NULL DEFAULT '',
    error           TEXT        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_execution_audit_timestamp  ON execution_audit(timestamp);
CREATE INDEX IF NOT EXISTS idx_execution_audit_caller_id  ON execution_audit(caller_id);
CREATE INDEX IF NOT EXISTS idx_execution_audit_cluster_id ON execution_audit(cluster_id);
