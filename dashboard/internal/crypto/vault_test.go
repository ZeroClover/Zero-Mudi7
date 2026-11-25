package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultHKDFAndAutoKey(t *testing.T) {
	dir := t.TempDir()
	v1, err := InitVault(dir, "")
	if err != nil {
		t.Fatalf("InitVault auto: %v", err)
	}

	keyPath := filepath.Join(dir, ".master.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat .master.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	pt := []byte("super-secret-payload")
	ct, err := v1.Encrypt(pt)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Re-open with same directory key
	v2, err := InitVault(dir, "")
	if err != nil {
		t.Fatalf("reopen InitVault: %v", err)
	}
	got, err := v2.Decrypt(ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("Decrypt after reopen = %q, %v", got, err)
	}

	// Tampered ciphertext must fail
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := v2.Decrypt(tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// HKDF derivation differs when APP_SECRET_KEY differs
	vh1, err := InitVault(dir, "secret-one")
	if err != nil {
		t.Fatalf("InitVault hkdf 1: %v", err)
	}
	vh2, err := InitVault(dir, "secret-two")
	if err != nil {
		t.Fatalf("InitVault hkdf 2: %v", err)
	}
	cth, err := vh1.Encrypt(pt)
	if err != nil {
		t.Fatalf("Encrypt hkdf: %v", err)
	}
	if _, err := vh2.Decrypt(cth); err == nil {
		t.Fatal("expected mismatched APP_SECRET_KEY to fail decryption")
	}
}
