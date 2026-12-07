package db

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"zero-mudi7/dashboard/internal/crypto"

	_ "modernc.org/sqlite"
)

const (
	canaryKey   = "master_key_canary"
	canaryValue = "mudi7-canary-v1"
)

// Open initializes the SQLite WAL database under dataDir/mudi7.db, verifies or initializes
// the master-key canary before migrating, and runs schema migrations.
func Open(dataDir string, vault *crypto.Vault) (*sql.DB, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	dbPath := filepath.Join(dataDir, "mudi7.db")
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)

	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	if _, err := sqlDB.Exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("configure pragmas: %w", err)
	}

	if err := ensureAppMeta(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ensure app_meta: %w", err)
	}

	if vault != nil {
		if err := verifyOrInitCanary(sqlDB, vault); err != nil {
			_ = sqlDB.Close()
			return nil, err
		}
	}

	if err := migrate(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	if err := ensureRuntimeIndexes(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ensure runtime indexes: %w", err)
	}

	return sqlDB, nil
}

func ensureRuntimeIndexes(sqlDB *sql.DB) error {
	_, err := sqlDB.Exec(`
		CREATE INDEX IF NOT EXISTS idx_sms_active_order
			ON sms_messages(received_at DESC, created_at DESC, id DESC)
			WHERE deleted_at IS NULL;
		CREATE INDEX IF NOT EXISTS idx_audit_rule_created
			ON automation_audit_logs(rule_id, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_audit_status_created
			ON automation_audit_logs(status, created_at DESC);
	`)
	return err
}

func verifyOrInitCanary(sqlDB *sql.DB, vault *crypto.Vault) error {
	var encoded string
	err := sqlDB.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, canaryKey).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		ct, err := vault.Encrypt([]byte(canaryValue))
		if err != nil {
			return fmt.Errorf("encrypt canary: %w", err)
		}
		if _, err := sqlDB.Exec(
			`INSERT INTO app_meta (key, value) VALUES (?, ?)`,
			canaryKey,
			base64.StdEncoding.EncodeToString(ct),
		); err != nil {
			return fmt.Errorf("store canary: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("query canary: %w", err)
	}

	ct, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("master key verification failed: corrupt canary encoding: %w", err)
	}
	pt, err := vault.Decrypt(ct)
	if err != nil || string(pt) != canaryValue {
		return errors.New("master key verification failed: APP_SECRET_KEY or .master.key does not match the existing database")
	}
	return nil
}
