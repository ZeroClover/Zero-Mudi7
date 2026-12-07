package db

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"

	"zero-mudi7/dashboard/internal/common"
)

const appMetaSchema = `
CREATE TABLE IF NOT EXISTS app_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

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

const schemaV2Tables = `
CREATE TABLE IF NOT EXISTS outbound_webhooks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	rule_id TEXT NOT NULL UNIQUE,
	config_json TEXT NOT NULL,
	secret_ciphertext BLOB NOT NULL,
	secret_meta_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS inbound_webhooks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	rule_id TEXT NOT NULL UNIQUE,
	enabled INTEGER NOT NULL DEFAULT 1,
	secret_ciphertext BLOB NOT NULL,
	last_triggered_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
`

const schemaV3Tables = `
CREATE TABLE IF NOT EXISTS network_monitors (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	rule_id TEXT NOT NULL UNIQUE,
	enabled INTEGER NOT NULL DEFAULT 1,
	config_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
`

var (
	reNonAlnumRun = regexp.MustCompile(`[^a-z0-9]+`)
	reValidRuleID = common.ReRuleID
)

func ensureAppMeta(sqlDB *sql.DB) error {
	_, err := sqlDB.Exec(appMetaSchema)
	return err
}

func migrate(sqlDB *sql.DB) error {
	var userVersion int
	if err := sqlDB.QueryRow(`PRAGMA user_version;`).Scan(&userVersion); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}
	if userVersion >= 3 {
		return nil
	}

	if userVersion < 2 {
		tx, err := sqlDB.Begin()
		if err != nil {
			return fmt.Errorf("begin v2 migration tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := tx.Exec(schemaV1); err != nil {
			return fmt.Errorf("apply v1 schema: %w", err)
		}
		if _, err := tx.Exec(schemaV2Tables); err != nil {
			return fmt.Errorf("apply v2 tables: %w", err)
		}

		if err := migrateLegacyWebhooksTx(tx); err != nil {
			return fmt.Errorf("migrate legacy webhooks: %w", err)
		}

		if err := addColumnIfMissing(tx, "automation_rules", "kind", `TEXT NOT NULL DEFAULT 'trigger'`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_rules", "trigger_source", `TEXT NOT NULL DEFAULT 'inbound_sms'`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_rules", "inbound_webhook_id", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_rules", "schedule_preset", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_rules", "cron_expression", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}

		if err := addColumnIfMissing(tx, "automation_audit_logs", "execution_id", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_audit_logs", "trigger_type", `TEXT NOT NULL DEFAULT 'inbound_sms'`); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "automation_audit_logs", "trigger_ref", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}

		if _, err := tx.Exec(`
			UPDATE automation_audit_logs
			SET execution_id = CASE
					WHEN sms_id != '' AND rule_id != '' AND action_index >= 0 THEN 'legacy:' || rule_id || ':' || sms_id
					ELSE id
				END,
				trigger_type = CASE
					WHEN rule_name = 'manual_control' AND rule_id = '' AND sms_id = '' THEN 'manual_control'
					ELSE 'inbound_sms'
				END,
				trigger_ref = sms_id
			WHERE execution_id = '';
		`); err != nil {
			return fmt.Errorf("backfill automation_audit_logs: %w", err)
		}

		if _, err := tx.Exec(`
			CREATE INDEX IF NOT EXISTS idx_audit_trigger_type_created
				ON automation_audit_logs(trigger_type, created_at DESC);
		`); err != nil {
			return fmt.Errorf("create audit trigger_type index: %w", err)
		}

		if _, err := tx.Exec(`PRAGMA user_version = 2;`); err != nil {
			return fmt.Errorf("set user_version=2: %w", err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit v2 migration: %w", err)
		}
	}

	if userVersion < 3 {
		tx, err := sqlDB.Begin()
		if err != nil {
			return fmt.Errorf("begin v3 migration tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := tx.Exec(schemaV3Tables); err != nil {
			return fmt.Errorf("apply v3 tables: %w", err)
		}
		if err := addColumnIfMissing(tx, "automation_rules", "network_monitor_id", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		if _, err := tx.Exec(`PRAGMA user_version = 3;`); err != nil {
			return fmt.Errorf("set user_version=3: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit v3 migration: %w", err)
		}
	}
	return nil
}

type legacyWebhookRow struct {
	id         string
	name       string
	configJSON string
	ciphertext []byte
	metaJSON   string
	createdAt  string
	updatedAt  string
}

func migrateLegacyWebhooksTx(tx *sql.Tx) error {
	usedRuleIDs := make(map[string]struct{})
	existingRows, err := tx.Query(`SELECT rule_id FROM outbound_webhooks`)
	if err != nil {
		return fmt.Errorf("query existing outbound_webhooks: %w", err)
	}
	for existingRows.Next() {
		var rid string
		if err := existingRows.Scan(&rid); err != nil {
			_ = existingRows.Close()
			return err
		}
		usedRuleIDs[rid] = struct{}{}
	}
	if err := existingRows.Err(); err != nil {
		_ = existingRows.Close()
		return err
	}
	_ = existingRows.Close()

	rows, err := tx.Query(`
		SELECT id, name, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at
		FROM credentials
		WHERE type = 'webhook'
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return fmt.Errorf("query legacy webhook credentials: %w", err)
	}
	var legacy []legacyWebhookRow
	for rows.Next() {
		var r legacyWebhookRow
		if err := rows.Scan(&r.id, &r.name, &r.configJSON, &r.ciphertext, &r.metaJSON, &r.createdAt, &r.updatedAt); err != nil {
			_ = rows.Close()
			return err
		}
		legacy = append(legacy, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, r := range legacy {
		ruleID := allocateUniqueRuleID(r.name, r.id, usedRuleIDs)
		usedRuleIDs[ruleID] = struct{}{}
		if _, err := tx.Exec(`
			INSERT INTO outbound_webhooks (id, name, rule_id, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, r.id, r.name, ruleID, r.configJSON, r.ciphertext, r.metaJSON, r.createdAt, r.updatedAt); err != nil {
			return fmt.Errorf("insert migrated outbound_webhook %q: %w", r.id, err)
		}
	}

	if len(legacy) > 0 {
		if _, err := tx.Exec(`DELETE FROM credentials WHERE type = 'webhook'`); err != nil {
			return fmt.Errorf("delete migrated webhook credentials: %w", err)
		}
	}
	return nil
}

func allocateUniqueRuleID(name, id string, used map[string]struct{}) string {
	shortID := extractAlnumLower(id)
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	if shortID == "" {
		shortID = "0"
	}

	base := strings.ToLower(name)
	base = reNonAlnumRun.ReplaceAllString(base, "_")
	base = strings.Trim(base, "_")
	if base == "" {
		base = "webhook_" + shortID
	}
	if len(base) > 64 {
		base = base[:64]
	}
	base = strings.Trim(base, "_")
	if base == "" || !reValidRuleID.MatchString(base) {
		base = "webhook_" + shortID
	}

	if _, exists := used[base]; !exists {
		return base
	}

	for n := 2; ; n++ {
		suffix := fmt.Sprintf("_%d", n)
		maxPrefix := 64 - len(suffix)
		prefix := base
		if len(prefix) > maxPrefix {
			prefix = prefix[:maxPrefix]
		}
		prefix = strings.Trim(prefix, "_")
		if prefix == "" {
			prefix = "w"
		}
		candidate := prefix + suffix
		if _, exists := used[candidate]; !exists && reValidRuleID.MatchString(candidate) {
			return candidate
		}
	}
}

func extractAlnumLower(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func addColumnIfMissing(tx *sql.Tx, table, col, definition string) error {
	rows, err := tx.Query(fmt.Sprintf(`PRAGMA table_info(%s);`, table))
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", table, err)
	}
	found := false
	for rows.Next() {
		var (
			cid        int
			name       string
			ctype      string
			notnull    int
			dfltValue  sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == col {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	if found {
		return nil
	}
	if _, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s;`, table, col, definition)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, col, err)
	}
	return nil
}
