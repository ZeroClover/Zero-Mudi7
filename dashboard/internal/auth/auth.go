package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zero-mudi7/dashboard/internal/crypto"
)

const (
	sessionCookieName = "mudi_session"
	sessionTTL        = 7 * 24 * time.Hour
	signingMetaKey    = "session_signing_key_enc"
)

// Manager enforces dashboard administrator login and signed HttpOnly SameSite=Lax cookies.
type Manager struct {
	password     string
	authDisabled bool
	signingKey   []byte
}

// NewManager initializes the session manager, persisting an encrypted signing key in app_meta.
func NewManager(sqlDB *sql.DB, vault *crypto.Vault, password string, authDisabled bool) (*Manager, error) {
	if !authDisabled && password == "" {
		return nil, errors.New("DASHBOARD_PASSWORD must be set unless AUTH_DISABLED=true")
	}

	var signingKey []byte
	if sqlDB != nil && vault != nil {
		var encoded string
		err := sqlDB.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, signingMetaKey).Scan(&encoded)
		if errors.Is(err, sql.ErrNoRows) {
			signingKey = make([]byte, 32)
			if _, err := rand.Read(signingKey); err != nil {
				return nil, fmt.Errorf("generate session key: %w", err)
			}
			ct, err := vault.Encrypt(signingKey)
			if err != nil {
				return nil, fmt.Errorf("encrypt session key: %w", err)
			}
			if _, err := sqlDB.Exec(`INSERT INTO app_meta (key, value) VALUES (?, ?)`, signingMetaKey, base64.StdEncoding.EncodeToString(ct)); err != nil {
				return nil, fmt.Errorf("store session key: %w", err)
			}
		} else if err != nil {
			return nil, fmt.Errorf("load session key: %w", err)
		} else {
			ct, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("decode session key: %w", err)
			}
			signingKey, err = vault.Decrypt(ct)
			if err != nil {
				return nil, fmt.Errorf("decrypt session key: %w", err)
			}
		}
	} else {
		signingKey = make([]byte, 32)
		if _, err := rand.Read(signingKey); err != nil {
			return nil, err
		}
	}

	// Bind signing key to the active administrator password so changing DASHBOARD_PASSWORD invalidates old cookies.
	bindMac := sha256.New()
	bindMac.Write(signingKey)
	bindMac.Write([]byte{':'})
	bindMac.Write([]byte(password))
	boundKey := bindMac.Sum(nil)

	return &Manager{
		password:     password,
		authDisabled: authDisabled,
		signingKey:   boundKey,
	}, nil
}

// Middleware protects API routes unless AUTH_DISABLED=true, and rejects non-JSON mutating requests
// (closing cross-site text/plain form POST CSRF vectors — including bodyless POSTs — even in AUTH_DISABLED mode).
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "application/json") {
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
		"auth_disabled": m.authDisabled,
		"authenticated": m.IsAuthenticated(r),
	})
}

// HandleLogin validates DASHBOARD_PASSWORD and sets an HttpOnly SameSite=Lax signed session cookie.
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
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(m.password)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "invalid password")
		return
	}
	token, exp, err := m.issueToken(time.Now().UTC())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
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
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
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

func (m *Manager) issueToken(now time.Time) (string, time.Time, error) {
	exp := now.Add(sessionTTL)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", time.Time{}, err
	}
	payload := fmt.Sprintf("%d.%s", exp.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	mac := hmac.New(sha256.New, m.signingKey)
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
	mac := hmac.New(sha256.New, m.signingKey)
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
