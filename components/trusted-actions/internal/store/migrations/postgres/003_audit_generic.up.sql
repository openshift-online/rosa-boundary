-- Existing actionless rows remain unclassified and are not visible through
-- role-filtered audit lists. Only new requests explicitly marked generic
-- by an action-independent handler may be shared across roles.
ALTER TABLE audit_entries ADD COLUMN generic BOOLEAN NOT NULL DEFAULT FALSE;
