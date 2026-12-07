package router

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/redact"
)

const (
	inboundWebhookMetaKey     = "inbound_webhook_secret_enc"
	inboundWebhookURLsMetaKey = "inbound_webhook_urls_json"
)

// InboundWebhook manages the rotatable Bearer token for POST /api/webhooks/router/sms
// and triggers debounced SMS spool synchronization on valid webhook notifications.
type InboundWebhook struct {
	db       *sql.DB
	vault    *crypto.Vault
	redactor *redact.Redactor

	mu          sync.RWMutex
	secret      string
	savedURLs   []string
	onWakeup    func()
	lastWakeup  time.Time
	debounceDur time.Duration
}

// NewInboundWebhook loads or provisions the encrypted inbound_webhook_secret.
func NewInboundWebhook(db *sql.DB, vault *crypto.Vault, redactor *redact.Redactor) (*InboundWebhook, error) {
	iw := &InboundWebhook{
		db:          db,
		vault:       vault,
		redactor:    redactor,
		debounceDur: 300 * time.Millisecond,
	}
	if err := iw.loadOrCreateSecret(); err != nil {
		return nil, err
	}
	if err := iw.loadSavedURLs(); err != nil {
		return nil, err
	}
	return iw, nil
}

// SetOnWakeup registers the SMS sync wakeup callback.
func (iw *InboundWebhook) SetOnWakeup(fn func()) {
	iw.mu.Lock()
	defer iw.mu.Unlock()
	iw.onWakeup = fn
}

func (iw *InboundWebhook) loadOrCreateSecret() error {
	var encoded string
	err := iw.db.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, inboundWebhookMetaKey).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return iw.rotateLocked()
	}
	if err != nil {
		return fmt.Errorf("load inbound webhook secret: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode inbound webhook secret: %w", err)
	}
	pt, err := iw.vault.Decrypt(ct)
	if err != nil {
		return fmt.Errorf("decrypt inbound webhook secret: %w", err)
	}
	iw.mu.Lock()
	iw.secret = string(pt)
	iw.mu.Unlock()
	if iw.redactor != nil {
		iw.redactor.AddSecrets(string(pt))
	}
	return nil
}

// Rotate generates a fresh 32-byte random hex Bearer token and stores it encrypted in app_meta.
func (iw *InboundWebhook) Rotate() (string, error) {
	iw.mu.Lock()
	defer iw.mu.Unlock()
	if err := iw.rotateLocked(); err != nil {
		return "", err
	}
	return iw.secret, nil
}

func (iw *InboundWebhook) rotateLocked() error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	sec := hex.EncodeToString(raw)
	ct, err := iw.vault.Encrypt([]byte(sec))
	if err != nil {
		return err
	}
	_, err = iw.db.Exec(
		`INSERT INTO app_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		inboundWebhookMetaKey,
		base64.StdEncoding.EncodeToString(ct),
	)
	if err != nil {
		return err
	}
	iw.secret = sec
	if iw.redactor != nil {
		iw.redactor.AddSecrets(sec)
	}
	return nil
}

// Secret returns the current inbound webhook Bearer token for the authenticated settings UI.
func (iw *InboundWebhook) Secret() string {
	iw.mu.RLock()
	defer iw.mu.RUnlock()
	return iw.secret
}

// SavedURLs returns a copy of the last persisted callback URLs.
func (iw *InboundWebhook) SavedURLs() []string {
	iw.mu.RLock()
	defer iw.mu.RUnlock()
	if len(iw.savedURLs) == 0 {
		return nil
	}
	out := make([]string, len(iw.savedURLs))
	copy(out, iw.savedURLs)
	return out
}

// SetSavedURLs persists the ordered callback URLs in app_meta.
func (iw *InboundWebhook) SetSavedURLs(urls []string) error {
	raw, err := json.Marshal(urls)
	if err != nil {
		return err
	}
	if _, err := iw.db.Exec(
		`INSERT INTO app_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		inboundWebhookURLsMetaKey,
		string(raw),
	); err != nil {
		return err
	}
	cp := make([]string, len(urls))
	copy(cp, urls)
	iw.mu.Lock()
	iw.savedURLs = cp
	iw.mu.Unlock()
	return nil
}

func (iw *InboundWebhook) loadSavedURLs() error {
	var raw string
	err := iw.db.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, inboundWebhookURLsMetaKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load inbound webhook urls: %w", err)
	}
	var urls []string
	if err := json.Unmarshal([]byte(raw), &urls); err != nil {
		return nil
	}
	iw.mu.Lock()
	iw.savedURLs = urls
	iw.mu.Unlock()
	return nil
}

// HandleWebhook authenticates Bearer <token> (enforced even when AUTH_DISABLED=true)
// and wakes the SMS syncer immediately.
func (iw *InboundWebhook) HandleWebhook(w http.ResponseWriter, r *http.Request) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authHdr, "Bearer ") && !strings.HasPrefix(authHdr, "bearer ") {
		common.WriteJSONError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	provided := strings.TrimSpace(authHdr[7:])
	expected := iw.Secret()
	if expected == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		common.WriteJSONError(w, http.StatusUnauthorized, "invalid bearer token")
		return
	}

	iw.mu.Lock()
	cb := iw.onWakeup
	now := time.Now()
	shouldTrigger := cb != nil && now.Sub(iw.lastWakeup) >= iw.debounceDur
	if shouldTrigger {
		iw.lastWakeup = now
	}
	iw.mu.Unlock()

	if shouldTrigger {
		go cb()
	}

	common.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
