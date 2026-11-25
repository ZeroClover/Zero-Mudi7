package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	hkdfSalt = "mudi7-dashboard-master-v1"
	hkdfInfo = "aes-256-gcm"
	keyBytes = 32
)

// Vault provides authenticated AES-256-GCM encryption and decryption using the master key.
type Vault struct {
	aead cipher.AEAD
}

// InitVault initializes the AES-256-GCM Vault using HKDF from appSecretKey or an auto-generated 0600 key file.
func InitVault(dataDir, appSecretKey string) (*Vault, error) {
	var masterKey []byte
	if appSecretKey != "" {
		r := hkdf.New(sha256.New, []byte(appSecretKey), []byte(hkdfSalt), []byte(hkdfInfo))
		masterKey = make([]byte, keyBytes)
		if _, err := io.ReadFull(r, masterKey); err != nil {
			return nil, fmt.Errorf("derive master key: %w", err)
		}
	} else {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("create data dir: %w", err)
		}
		keyPath := filepath.Join(dataDir, ".master.key")
		raw, err := os.ReadFile(keyPath)
		if err == nil {
			masterKey, err = decodeKeyFile(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid master key file %s: %w", keyPath, err)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			masterKey = make([]byte, keyBytes)
			if _, err := rand.Read(masterKey); err != nil {
				return nil, fmt.Errorf("generate master key: %w", err)
			}
			encoded := []byte(hex.EncodeToString(masterKey) + "\n")
			tmpPath := keyPath + ".tmp"
			if err := os.WriteFile(tmpPath, encoded, 0o600); err != nil {
				return nil, fmt.Errorf("write temp master key: %w", err)
			}
			if err := os.Chmod(tmpPath, 0o600); err != nil {
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("chmod master key: %w", err)
			}
			if err := os.Rename(tmpPath, keyPath); err != nil {
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("install master key: %w", err)
			}
		} else {
			return nil, fmt.Errorf("read master key file %s: %w", keyPath, err)
		}
	}

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	return &Vault{aead: aead}, nil
}

func decodeKeyFile(raw []byte) ([]byte, error) {
	if len(raw) == keyBytes {
		out := make([]byte, keyBytes)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != keyBytes {
		return nil, errors.New("expected 32 raw bytes or 64 hex characters")
	}
	return decoded, nil
}

// Encrypt encrypts plaintext with a fresh random 12-byte nonce prepended to the ciphertext.
func (v *Vault) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return v.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt authenticates and decrypts ciphertext produced by Encrypt.
func (v *Vault) Decrypt(ciphertext []byte) ([]byte, error) {
	ns := v.aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	plaintext, err := v.aead.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}
	return plaintext, nil
}
