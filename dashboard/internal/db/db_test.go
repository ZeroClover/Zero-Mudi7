package db

import (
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
