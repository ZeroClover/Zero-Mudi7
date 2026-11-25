package db

import (
	"database/sql"
	"fmt"
)

const schemaV1 = `
CREATE TABLE IF NOT EXISTS app_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	type TEXT NOT NULL CHECK (type IN ('ssh', 'webhook')),
	config_json TEXT NOT NULL,
	secret_ciphertext BLOB NOT NULL,
	secret_meta_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS router_endpoints (
	id TEXT PRIMARY KEY,
	credential_id TEXT NOT NULL UNIQUE REFERENCES credentials(id),
	priority INTEGER NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sms_messages (
	id TEXT PRIMARY KEY,
	direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
	slot INTEGER NOT NULL CHECK (slot IN (1, 2)),
	sim_name TEXT NOT NULL DEFAULT '',
	sender TEXT NOT NULL DEFAULT '',
	sender_toa TEXT NOT NULL DEFAULT '',
	recipient TEXT NOT NULL DEFAULT '',
	recipient_toa TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL,
	spool_dir TEXT NOT NULL DEFAULT '',
	spool_basename TEXT NOT NULL,
	content_hash TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	is_read INTEGER NOT NULL DEFAULT 0,
	router_timestamp TEXT NOT NULL DEFAULT '',
	received_at TEXT NOT NULL,
	deleted_at TEXT,
	automation_evaluated INTEGER NOT NULL DEFAULT 0,
	automation_skip_reason TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sms_inbound_dedup
	ON sms_messages(spool_basename, content_hash)
	WHERE direction = 'inbound' AND spool_basename != '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_sms_outbound_basename
	ON sms_messages(spool_basename)
	WHERE direction = 'outbound' AND spool_basename != '';

CREATE INDEX IF NOT EXISTS idx_sms_received_at
	ON sms_messages(received_at DESC);

CREATE TABLE IF NOT EXISTS automation_rules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	priority INTEGER NOT NULL,
	expression TEXT NOT NULL,
	stop_on_match INTEGER NOT NULL DEFAULT 0,
	rate_limit_count INTEGER NOT NULL DEFAULT 5,
	rate_limit_window_seconds INTEGER NOT NULL DEFAULT 300,
	actions_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS automation_audit_logs (
	id TEXT PRIMARY KEY,
	sms_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	rule_name TEXT NOT NULL,
	action_index INTEGER NOT NULL,
	action_type TEXT NOT NULL,
	status TEXT NOT NULL,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	exit_code INTEGER,
	http_status INTEGER,
	stdout_bytes INTEGER NOT NULL DEFAULT 0,
	stderr_bytes INTEGER NOT NULL DEFAULT 0,
	error_code TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created_at
	ON automation_audit_logs(created_at DESC);
`

func migrate(sqlDB *sql.DB) error {
	if _, err := sqlDB.Exec(schemaV1); err != nil {
		return fmt.Errorf("apply v1 schema: %w", err)
	}
	return nil
}
