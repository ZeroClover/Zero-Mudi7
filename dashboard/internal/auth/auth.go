package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
)

const (
	sessionCookieName   = "mudi_session"
	sessionTTL          = 7 * 24 * time.Hour
	signingMetaKey      = "session_signing_key_enc"
	passwordHashMetaKey = "admin_password_hash"
	sessionEpochMetaKey = "session_epoch"

	argonTime    uint32 = 1
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	minPasswordRunes = 8
	maxPasswordBytes = 1024
)

// Manager enforces dashboard administrator login and signed HttpOnly SameSite=Lax cookies
// backed by a persisted Argon2id password hash and rotatable session epoch.
type Manager struct {
	db             *sql.DB
	authDisabled   bool
	resetEnvActive bool
	baseSigningKey []byte
	broker         *events.Broker
	redactor       *redact.Redactor
	logger         *slog.Logger

	hashSem  chan struct{}
	changeMu sync.Mutex

	mu           sync.RWMutex
	passwordHash string
	sessionEpoch string
	signingKey   []byte
}

// NewManager initializes the session manager, persisting an encrypted signing key,
// Argon2id password hash, and session epoch in app_meta.
func NewManager(
	sqlDB *sql.DB,
	vault *crypto.Vault,
	password string,
	authDisabled bool,
	resetPassword bool,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
) (*Manager, error) {
	if logger == nil {
		logger = slog.Default()
	}

	if resetPassword && password == "" {
		return nil, errors.New("RESET_DASHBOARD_PASSWORD=true requires non-empty DASHBOARD_PASSWORD")
	}

	baseSigningKey, err := loadOrCreateBaseSigningKey(sqlDB, vault)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		db:             sqlDB,
		authDisabled:   authDisabled,
		baseSigningKey: baseSigningKey,
		broker:         broker,
		redactor:       redactor,
		logger:         logger,
		hashSem:        make(chan struct{}, 2),
	}
	if broker != nil {
		broker.SetAuthCheck(m.IsAuthenticated)
	}

	if resetPassword {
		if len([]byte(password)) > maxPasswordBytes {
			return nil, fmt.Errorf("DASHBOARD_PASSWORD exceeds maximum length of %d bytes", maxPasswordBytes)
		}
		if redactor != nil {
			redactor.AddSecrets(password)
		}
		hash, err := hashPasswordArgon2id(password)
		if err != nil {
			return nil, fmt.Errorf("hash reset password: %w", err)
		}
		epoch, err := generateSessionEpoch()
		if err != nil {
			return nil, fmt.Errorf("generate session epoch: %w", err)
		}
		if err := persistPasswordAndEpoch(sqlDB, hash, epoch); err != nil {
			return nil, fmt.Errorf("persist reset password: %w", err)
		}
		m.passwordHash = hash
		m.sessionEpoch = epoch
		m.signingKey = deriveSigningKey(baseSigningKey, epoch)
		m.resetEnvActive = true
		logger.Warn("RESET_DASHBOARD_PASSWORD=true reset the persisted administrator password and invalidated prior sessions; unset RESET_DASHBOARD_PASSWORD after restart to preserve UI password changes")
		return m, nil
	}

	if authDisabled {
		epoch, err := loadMetaValue(sqlDB, sessionEpochMetaKey)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load session epoch: %w", err)
		}
		if epoch == "" {
			epoch, err = generateSessionEpoch()
			if err != nil {
				return nil, fmt.Errorf("generate session epoch: %w", err)
			}
		}
		m.sessionEpoch = epoch
		m.signingKey = deriveSigningKey(baseSigningKey, epoch)
		return m, nil
	}

	// Auth enabled, non-reset startup: persisted DB hash takes precedence over DASHBOARD_PASSWORD.
	storedHash, err := loadMetaValue(sqlDB, passwordHashMetaKey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load admin password hash: %w", err)
	}
	if storedHash != "" {
		epoch, err := loadMetaValue(sqlDB, sessionEpochMetaKey)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load session epoch: %w", err)
		}
		if epoch == "" {
			epoch, err = generateSessionEpoch()
			if err != nil {
				return nil, fmt.Errorf("generate session epoch: %w", err)
			}
			if err := upsertMetaValue(sqlDB, sessionEpochMetaKey, epoch); err != nil {
				return nil, fmt.Errorf("store session epoch: %w", err)
			}
		}
		m.passwordHash = storedHash
		m.sessionEpoch = epoch
		m.signingKey = deriveSigningKey(baseSigningKey, epoch)
		return m, nil
	}

	// Initial bootstrap: fail closed if DASHBOARD_PASSWORD is empty.
	if password == "" {
		return nil, errors.New("authentication is fail-closed: set DASHBOARD_PASSWORD or explicitly set AUTH_DISABLED=true")
	}
	if len([]byte(password)) > maxPasswordBytes {
		return nil, fmt.Errorf("DASHBOARD_PASSWORD exceeds maximum length of %d bytes", maxPasswordBytes)
	}
	if redactor != nil {
		redactor.AddSecrets(password)
	}
	hash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, fmt.Errorf("hash bootstrap password: %w", err)
	}
	epoch, err := generateSessionEpoch()
	if err != nil {
		return nil, fmt.Errorf("generate session epoch: %w", err)
	}
	if err := persistPasswordAndEpoch(sqlDB, hash, epoch); err != nil {
		return nil, fmt.Errorf("persist bootstrap password: %w", err)
	}
	m.passwordHash = hash
	m.sessionEpoch = epoch
	m.signingKey = deriveSigningKey(baseSigningKey, epoch)
	return m, nil
}

// Middleware protects API routes unless AUTH_DISABLED=true, and rejects non-JSON mutating requests
// (closing cross-site text/plain form POST CSRF vectors — including bodyless POSTs — even in AUTH_DISABLED mode).
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
		}
		if m.authDisabled {
			next.ServeHTTP(w, r)
			return
		}
		if !m.IsAuthenticated(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// IsAuthenticated validates the signed session cookie.
func (m *Manager) IsAuthenticated(r *http.Request) bool {
	if m.authDisabled {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return m.verifyToken(c.Value, time.Now().UTC())
}

// HandleStatus returns current authentication mode and session state.
func (m *Manager) HandleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_disabled":    m.authDisabled,
		"authenticated":    m.IsAuthenticated(r),
		"reset_env_active": m.resetEnvActive,
	})
}

// HandleLogin validates the administrator password against the persisted Argon2id hash
// and sets an HttpOnly SameSite=Lax signed session cookie.
func (m *Manager) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if m.authDisabled {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "auth_disabled": true})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len([]byte(req.Password)) > maxPasswordBytes {
		writeJSONError(w, http.StatusUnauthorized, "invalid password")
		return
	}

	m.mu.RLock()
	currentHash := m.passwordHash
	currentEpoch := m.sessionEpoch
	m.mu.RUnlock()

	ok, err := m.verifyPasswordWithLimit(r.Context(), req.Password, currentHash)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "invalid password")
		return
	}

	m.mu.RLock()
	if m.passwordHash != currentHash || m.sessionEpoch != currentEpoch {
		m.mu.RUnlock()
		writeJSONError(w, http.StatusUnauthorized, "invalid password")
		return
	}
	verifiedKey := m.signingKey
	m.mu.RUnlock()

	token, exp, err := issueTokenWithKey(time.Now().UTC(), verifiedKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	setSessionCookie(w, r, token, exp)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

// HandleChangePassword updates the persisted Argon2id administrator password hash,
// rotates the session epoch to invalidate other sessions, disconnects open SSE streams,
// and re-issues a fresh session cookie for the caller.
func (m *Manager) HandleChangePassword(w http.ResponseWriter, r *http.Request) {
	if m.authDisabled {
		writeJSONError(w, http.StatusBadRequest, "password management is disabled when AUTH_DISABLED=true")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if utf8.RuneCountInString(req.NewPassword) < minPasswordRunes {
		writeJSONError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	if len([]byte(req.NewPassword)) > maxPasswordBytes {
		writeJSONError(w, http.StatusBadRequest, "new password must not exceed 1024 bytes")
		return
	}
	if len([]byte(req.CurrentPassword)) > maxPasswordBytes {
		writeJSONError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}

	m.changeMu.Lock()
	defer m.changeMu.Unlock()

	m.mu.RLock()
	currentHash := m.passwordHash
	m.mu.RUnlock()

	ok, err := m.verifyPasswordWithLimit(r.Context(), req.CurrentPassword, currentHash)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if m.redactor != nil {
		m.redactor.AddSecrets(req.CurrentPassword, req.NewPassword)
	}

	newHash, err := m.hashPasswordWithLimit(r.Context(), req.NewPassword)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	newEpoch, err := generateSessionEpoch()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to rotate session epoch")
		return
	}
	if err := persistPasswordAndEpoch(m.db, newHash, newEpoch); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to save new password")
		return
	}

	newSigningKey := deriveSigningKey(m.baseSigningKey, newEpoch)
	m.mu.Lock()
	m.passwordHash = newHash
	m.sessionEpoch = newEpoch
	m.signingKey = newSigningKey
	m.mu.Unlock()

	if m.broker != nil {
		m.broker.DisconnectAll()
	}

	token, exp, err := issueTokenWithKey(time.Now().UTC(), newSigningKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	setSessionCookie(w, r, token, exp)
	m.logger.Info("administrator password updated and prior sessions revoked")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleLogout clears the session cookie.
func (m *Manager) HandleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
}

func (m *Manager) issueToken(now time.Time) (string, time.Time, error) {
	m.mu.RLock()
	key := m.signingKey
	m.mu.RUnlock()
	return issueTokenWithKey(now, key)
}

func issueTokenWithKey(now time.Time, key []byte) (string, time.Time, error) {
	exp := now.Add(sessionTTL)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", time.Time{}, err
	}
	payload := fmt.Sprintf("%d.%s", exp.Unix(), base64.RawURLEncoding.EncodeToString(nonce))

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, exp, nil
}

func (m *Manager) verifyToken(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}

	m.mu.RLock()
	key := m.signingKey
	m.mu.RUnlock()

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	return now.Unix() <= expUnix
}

func (m *Manager) verifyPasswordWithLimit(ctx context.Context, password, encodedHash string) (bool, error) {
	select {
	case m.hashSem <- struct{}{}:
		defer func() { <-m.hashSem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return verifyPasswordArgon2id(password, encodedHash), nil
}

func (m *Manager) hashPasswordWithLimit(ctx context.Context, password string) (string, error) {
	select {
	case m.hashSem <- struct{}{}:
		defer func() { <-m.hashSem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return hashPasswordArgon2id(password)
}

func hashPasswordArgon2id(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func verifyPasswordArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false
	}
	if memory == 0 || iterations == 0 || threads == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1
}

func loadOrCreateBaseSigningKey(sqlDB *sql.DB, vault *crypto.Vault) ([]byte, error) {
	if sqlDB == nil || vault == nil {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return key, nil
	}

	var encoded string
	err := sqlDB.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, signingMetaKey).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate session key: %w", err)
		}
		ct, err := vault.Encrypt(key)
		if err != nil {
			return nil, fmt.Errorf("encrypt session key: %w", err)
		}
		if _, err := sqlDB.Exec(`INSERT INTO app_meta (key, value) VALUES (?, ?)`, signingMetaKey, base64.StdEncoding.EncodeToString(ct)); err != nil {
			return nil, fmt.Errorf("store session key: %w", err)
		}
		return key, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load session key: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode session key: %w", err)
	}
	key, err := vault.Decrypt(ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt session key: %w", err)
	}
	return key, nil
}

func deriveSigningKey(baseKey []byte, epoch string) []byte {
	h := sha256.New()
	h.Write(baseKey)
	h.Write([]byte{':'})
	h.Write([]byte(epoch))
	return h.Sum(nil)
}

func generateSessionEpoch() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func loadMetaValue(sqlDB *sql.DB, key string) (string, error) {
	if sqlDB == nil {
		return "", sql.ErrNoRows
	}
	var val string
	err := sqlDB.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, key).Scan(&val)
	return val, err
}

func upsertMetaValue(sqlDB *sql.DB, key, val string) error {
	if sqlDB == nil {
		return nil
	}
	_, err := sqlDB.Exec(`
		INSERT INTO app_meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, val)
	return err
}

func persistPasswordAndEpoch(sqlDB *sql.DB, hash, epoch string) error {
	if sqlDB == nil {
		return nil
	}
	tx, err := sqlDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
		INSERT INTO app_meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, passwordHashMetaKey, hash); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO app_meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, sessionEpochMetaKey, epoch); err != nil {
		return err
	}
	return tx.Commit()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
