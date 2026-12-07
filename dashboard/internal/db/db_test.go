package db

import (
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"zero-mudi7/dashboard/internal/crypto"
)

func TestOpenWALAndCanaryVerification(t *testing.T) {
	dir := t.TempDir()

	v1, err := crypto.InitVault(dir, "correct-master-key")
	if err != nil {
		t.Fatalf("InitVault 1: %v", err)
	}
	sqlDB, err := Open(dir, v1)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}

	var journalMode string
	if err := sqlDB.QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected WAL mode, got %q", journalMode)
	}

	var userVersion int
	if err := sqlDB.QueryRow(`PRAGMA user_version;`).Scan(&userVersion); err != nil {
		t.Fatalf("pragma user_version: %v", err)
	}
	if userVersion != 3 {
		t.Fatalf("expected fresh DB user_version=3, got %d", userVersion)
	}

	// Verify v2 and v3 tables and index exist on fresh creation
	for _, tbl := range []string{"outbound_webhooks", "inbound_webhooks", "network_monitors"} {
		var name string
		if err := sqlDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name); err != nil {
			t.Fatalf("expected table %s on fresh v3 DB: %v", tbl, err)
		}
	}
	var idxName string
	if err := sqlDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_audit_trigger_type_created'`).Scan(&idxName); err != nil {
		t.Fatalf("expected composite audit index: %v", err)
	}

	if _, err := sqlDB.Exec(`INSERT INTO app_meta (key, value) VALUES ('test_persist', 'ok')`); err != nil {
		t.Fatalf("insert test_persist: %v", err)
	}
	_ = sqlDB.Close()

	// Re-open with matching key succeeds and keeps state
	v1Again, err := crypto.InitVault(dir, "correct-master-key")
	if err != nil {
		t.Fatalf("InitVault 1 again: %v", err)
	}
	sqlDB2, err := Open(dir, v1Again)
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	var val string
	if err := sqlDB2.QueryRow(`SELECT value FROM app_meta WHERE key = 'test_persist'`).Scan(&val); err != nil || val != "ok" {
		t.Fatalf("persisted row = %q, %v", val, err)
	}
	_ = sqlDB2.Close()

	// Re-open with mismatched APP_SECRET_KEY fails cleanly
	vWrong, err := crypto.InitVault(dir, "wrong-master-key")
	if err != nil {
		t.Fatalf("InitVault wrong: %v", err)
	}
	if _, err := Open(dir, vWrong); err == nil {
		t.Fatal("expected Open with mismatched APP_SECRET_KEY to fail")
	}
}

func seedLegacyV1Database(t *testing.T, dir string, vault *crypto.Vault) {
	t.Helper()
	dbPath := filepath.Join(dir, "mudi7.db")
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open raw v1 sqlite: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	if _, err := rawDB.Exec(schemaV1); err != nil {
		t.Fatalf("apply v1 schema: %v", err)
	}
	ct, err := vault.Encrypt([]byte(canaryValue))
	if err != nil {
		t.Fatalf("encrypt canary: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO app_meta (key, value) VALUES (?, ?)`, canaryKey, base64.StdEncoding.EncodeToString(ct)); err != nil {
		t.Fatalf("insert canary: %v", err)
	}

	// Insert SSH credential + legacy webhook credentials (long >64-char, colliding, punctuation-only)
	longPrefix := strings.Repeat("a", 63) + "_" + "overflow_part"
	longCollide := strings.Repeat("a", 63) + "-" + "other_part"
	creds := []struct {
		id, name, ctype, cfg, meta, created string
		blob                                []byte
	}{
		{"ssh-1", "Mudi 7 LAN", "ssh", `{"host":"192.168.8.1"}`, `{"has_password":true}`, "2026-01-01T00:00:00Z", []byte("ssh-ct")},
		{"wh-1", "Ops Alert!", "webhook", `{"method":"POST"}`, `{"has_url":true}`, "2026-01-01T00:00:01Z", []byte("wh-ct-1")},
		{"wh-2", "ops_alert", "webhook", `{"method":"GET"}`, `{"has_url":true}`, "2026-01-01T00:00:02Z", []byte("wh-ct-2")},
		{"wh-3", longPrefix, "webhook", `{"method":"POST"}`, `{"has_url":true}`, "2026-01-01T00:00:03Z", []byte("wh-ct-3")},
		{"wh-4", longCollide, "webhook", `{"method":"POST"}`, `{"has_url":true}`, "2026-01-01T00:00:04Z", []byte("wh-ct-4")},
		{"wh-5", "!!!---中文---!!!", "webhook", `{"method":"POST"}`, `{"has_url":true}`, "2026-01-01T00:00:05Z", []byte("wh-ct-5")},
	}
	for _, c := range creds {
		if _, err := rawDB.Exec(
			`INSERT INTO credentials (id, name, type, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			c.id, c.name, c.ctype, c.cfg, c.blob, c.meta, c.created, c.created,
		); err != nil {
			t.Fatalf("insert v1 cred %s: %v", c.id, err)
		}
	}

	// Insert legacy automation rule
	if _, err := rawDB.Exec(
		`INSERT INTO automation_rules (id, name, enabled, priority, expression, stop_on_match, rate_limit_count, rate_limit_window_seconds, actions_json, created_at, updated_at)
		 VALUES ('rule-1', 'manual_control', 1, 10, 'sms.slot eq 1', 0, 5, 300, '[]', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
	); err != nil {
		t.Fatalf("insert v1 rule: %v", err)
	}

	// Insert legacy audit logs:
	// - 2 action rows for same (rule_id, sms_id) -> must group under legacy:rule-1:sms-100
	// - user-created SMS rule named "manual_control" with non-empty rule_id/sms_id -> trigger_type = inbound_sms
	// - real manual control switch (rule_id='', sms_id='') -> trigger_type = manual_control, execution_id = id
	// - standalone rate_limited row (action_index = -1) -> execution_id = id, trigger_type = inbound_sms
	audits := []struct {
		id, smsID, ruleID, ruleName string
		actionIdx                   int
		actionType, status          string
	}{
		{"aud-1", "sms-100", "rule-1", "manual_control", 0, "webhook", "success"},
		{"aud-2", "sms-100", "rule-1", "manual_control", 1, "switch_sim", "failed"},
		{"aud-manual", "", "", "manual_control", 0, "switch_sim", "success"},
		{"aud-rl", "sms-101", "rule-1", "manual_control", -1, "rate_limit", "rate_limited"},
	}
	for _, a := range audits {
		if _, err := rawDB.Exec(
			`INSERT INTO automation_audit_logs (id, sms_id, rule_id, rule_name, action_index, action_type, status, duration_ms, stdout_bytes, stderr_bytes, error_code, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, 10, 0, 0, '', '2026-01-01T00:00:00Z')`,
			a.id, a.smsID, a.ruleID, a.ruleName, a.actionIdx, a.actionType, a.status,
		); err != nil {
			t.Fatalf("insert v1 audit %s: %v", a.id, err)
		}
	}
}

func TestWrongKeyRefusesV1UpgradeWithoutMutatingDB(t *testing.T) {
	dir := t.TempDir()
	correctVault, err := crypto.InitVault(dir, "real-key")
	if err != nil {
		t.Fatal(err)
	}
	seedLegacyV1Database(t, dir, correctVault)

	// Opening with wrong key must fail BEFORE v2 migration runs
	wrongVault, err := crypto.InitVault(dir, "wrong-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, wrongVault); err == nil {
		t.Fatal("expected Open with wrong key to fail on v1 DB")
	}

	// Inspect raw DB to confirm user_version is still 0, outbound_webhooks does not exist, and credentials still has webhook rows
	rawDB, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "mudi7.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()

	var uv int
	if err := rawDB.QueryRow(`PRAGMA user_version;`).Scan(&uv); err != nil {
		t.Fatal(err)
	}
	if uv != 0 {
		t.Fatalf("v1 DB was mutated on wrong key! user_version=%d", uv)
	}
	var count int
	if err := rawDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='outbound_webhooks'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("outbound_webhooks should not exist after failed canary check")
	}
	if err := rawDB.QueryRow(`SELECT COUNT(*) FROM credentials WHERE type='webhook'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("expected 5 legacy webhook rows untouched, got %d", count)
	}
}

func TestLegacyV1ToV2Migration(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "real-key")
	if err != nil {
		t.Fatal(err)
	}
	seedLegacyV1Database(t, dir, vault)

	sqlDB, err := Open(dir, vault)
	if err != nil {
		t.Fatalf("Open v1->v2 upgrade: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()

	var uv int
	if err := sqlDB.QueryRow(`PRAGMA user_version;`).Scan(&uv); err != nil {
		t.Fatal(err)
	}
	if uv != 3 {
		t.Fatalf("expected user_version=3, got %d", uv)
	}

	// credentials must contain only ssh-1 now
	var credCount int
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM credentials WHERE type='webhook'`).Scan(&credCount); err != nil {
		t.Fatal(err)
	}
	if credCount != 0 {
		t.Fatalf("expected 0 webhook rows left in credentials, got %d", credCount)
	}
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM credentials WHERE type='ssh' AND id='ssh-1'`).Scan(&credCount); err != nil {
		t.Fatal(err)
	}
	if credCount != 1 {
		t.Fatalf("expected ssh-1 preserved in credentials, got %d", credCount)
	}

	// Verify all 5 migrated outbound webhooks preserve IDs and have valid unique rule_ids (1..64 chars)
	rows, err := sqlDB.Query(`SELECT id, rule_id, secret_ciphertext FROM outbound_webhooks ORDER BY created_at ASC`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	migrated := map[string]string{}
	seenRuleIDs := map[string]struct{}{}
	for rows.Next() {
		var id, rid string
		var ct []byte
		if err := rows.Scan(&id, &rid, &ct); err != nil {
			t.Fatal(err)
		}
		if len(rid) < 1 || len(rid) > 64 || !reValidRuleID.MatchString(rid) {
			t.Fatalf("invalid migrated rule_id for %s: %q (len=%d)", id, rid, len(rid))
		}
		if _, dup := seenRuleIDs[rid]; dup {
			t.Fatalf("duplicate migrated rule_id: %q", rid)
		}
		seenRuleIDs[rid] = struct{}{}
		migrated[id] = rid
		if len(ct) == 0 {
			t.Fatalf("expected preserved ciphertext for %s", id)
		}
	}
	if len(migrated) != 5 {
		t.Fatalf("expected 5 migrated outbound webhooks, got %d", len(migrated))
	}
	if migrated["wh-1"] != "ops_alert" || migrated["wh-2"] != "ops_alert_2" {
		t.Fatalf("unexpected colliding webhook rule_ids: wh-1=%q wh-2=%q", migrated["wh-1"], migrated["wh-2"])
	}
	if migrated["wh-3"] != strings.Repeat("a", 63) {
		t.Fatalf("expected trailing underscore trimmed after 64-char truncation for wh-3, got %q", migrated["wh-3"])
	}
	if len(migrated["wh-4"]) > 64 || !strings.HasSuffix(migrated["wh-4"], "_2") {
		t.Fatalf("expected wh-4 collision suffix within 64 chars, got %q (len=%d)", migrated["wh-4"], len(migrated["wh-4"]))
	}
	if migrated["wh-5"] != "webhook_wh5" {
		t.Fatalf("expected fallback rule_id webhook_wh5 for punctuation-only name, got %q", migrated["wh-5"])
	}

	// Verify automation_rules defaults
	var kind, trigSrc, inWH, preset, cronExpr string
	if err := sqlDB.QueryRow(`SELECT kind, trigger_source, inbound_webhook_id, schedule_preset, cron_expression FROM automation_rules WHERE id='rule-1'`).
		Scan(&kind, &trigSrc, &inWH, &preset, &cronExpr); err != nil {
		t.Fatal(err)
	}
	if kind != "trigger" || trigSrc != "inbound_sms" || inWH != "" || preset != "" || cronExpr != "" {
		t.Fatalf("unexpected migrated rule defaults: kind=%q src=%q inWH=%q preset=%q cron=%q", kind, trigSrc, inWH, preset, cronExpr)
	}

	// Verify automation_audit_logs backfill:
	// aud-1 and aud-2 share legacy:rule-1:sms-100 and trigger_type=inbound_sms (even though rule_name='manual_control')
	checkAudit := func(id, wantExecID, wantTriggerType, wantTriggerRef string) {
		t.Helper()
		var execID, trigType, trigRef string
		if err := sqlDB.QueryRow(`SELECT execution_id, trigger_type, trigger_ref FROM automation_audit_logs WHERE id=?`, id).
			Scan(&execID, &trigType, &trigRef); err != nil {
			t.Fatalf("query audit %s: %v", id, err)
		}
		if execID != wantExecID || trigType != wantTriggerType || trigRef != wantTriggerRef {
			t.Fatalf("audit %s = (%q, %q, %q), want (%q, %q, %q)", id, execID, trigType, trigRef, wantExecID, wantTriggerType, wantTriggerRef)
		}
	}
	checkAudit("aud-1", "legacy:rule-1:sms-100", "inbound_sms", "sms-100")
	checkAudit("aud-2", "legacy:rule-1:sms-100", "inbound_sms", "sms-100")
	checkAudit("aud-manual", "aud-manual", "manual_control", "")
	checkAudit("aud-rl", "aud-rl", "inbound_sms", "sms-101")
}

func TestV2ToV3Migration(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "v2-v3-test-key")
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dir, "mudi7.db")
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open raw v2 sqlite: %v", err)
	}

	if _, err := rawDB.Exec(schemaV1); err != nil {
		t.Fatalf("apply v1 schema: %v", err)
	}
	if _, err := rawDB.Exec(schemaV2Tables); err != nil {
		t.Fatalf("apply v2 tables: %v", err)
	}
	for _, col := range []struct{ name, def string }{
		{"kind", `TEXT NOT NULL DEFAULT 'trigger'`},
		{"trigger_source", `TEXT NOT NULL DEFAULT 'inbound_sms'`},
		{"inbound_webhook_id", `TEXT NOT NULL DEFAULT ''`},
		{"schedule_preset", `TEXT NOT NULL DEFAULT ''`},
		{"cron_expression", `TEXT NOT NULL DEFAULT ''`},
	} {
		if _, err := rawDB.Exec(`ALTER TABLE automation_rules ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
			t.Fatalf("add v2 column %s: %v", col.name, err)
		}
	}
	ct, err := vault.Encrypt([]byte(canaryValue))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO app_meta (key, value) VALUES (?, ?)`, canaryKey, base64.StdEncoding.EncodeToString(ct)); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`
		INSERT INTO automation_rules (id, name, enabled, priority, kind, trigger_source, inbound_webhook_id, schedule_preset, cron_expression, expression, stop_on_match, rate_limit_count, rate_limit_window_seconds, actions_json, created_at, updated_at)
		VALUES ('r-v2', 'Existing SMS Rule', 1, 1, 'trigger', 'inbound_sms', '', '', '', 'sms.slot eq 1', 1, 5, 300, '[]', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 2;`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	sqlDB, err := Open(dir, vault)
	if err != nil {
		t.Fatalf("Open v2->v3 upgrade: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()

	var uv int
	if err := sqlDB.QueryRow(`PRAGMA user_version;`).Scan(&uv); err != nil {
		t.Fatal(err)
	}
	if uv != 3 {
		t.Fatalf("expected user_version=3, got %d", uv)
	}

	var tbl string
	if err := sqlDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='network_monitors'`).Scan(&tbl); err != nil {
		t.Fatalf("expected network_monitors table after v2->v3 upgrade: %v", err)
	}

	var name, netMonID string
	if err := sqlDB.QueryRow(`SELECT name, network_monitor_id FROM automation_rules WHERE id = 'r-v2'`).Scan(&name, &netMonID); err != nil {
		t.Fatalf("query migrated rule: %v", err)
	}
	if name != "Existing SMS Rule" || netMonID != "" {
		t.Fatalf("unexpected migrated rule values: name=%q network_monitor_id=%q", name, netMonID)
	}
}
