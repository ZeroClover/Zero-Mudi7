package auth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
)

func TestAuthCookieFlowAndBypass(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "auth-test-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	mgr, err := NewManager(sqlDB, vault, "secret-pass", false)
	if err != nil {
		t.Fatal(err)
	}

	protected := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/credentials", nil)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Wrong password -> 401
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"wrong"}`))
	loginRec := httptest.NewRecorder()
	mgr.HandleLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", loginRec.Code)
	}

	// Valid password -> cookie with HttpOnly + SameSite=Lax
	loginReq = httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"secret-pass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec = httptest.NewRecorder()
	mgr.HandleLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookie attributes: HttpOnly=%v SameSite=%v", c.HttpOnly, c.SameSite)
	}

	// Authenticated -> 200
	req2 := httptest.NewRequest(http.MethodGet, "/api/credentials", nil)
	req2.AddCookie(c)
	rec2 := httptest.NewRecorder()
	protected.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", rec2.Code)
	}

	// Changing DASHBOARD_PASSWORD invalidates prior session cookies
	mgrNewPass, err := NewManager(sqlDB, vault, "rotated-pass", false)
	if err != nil {
		t.Fatal(err)
	}
	reqOldCookie := httptest.NewRequest(http.MethodGet, "/api/credentials", nil)
	reqOldCookie.AddCookie(c)
	recOldCookie := httptest.NewRecorder()
	mgrNewPass.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recOldCookie, reqOldCookie)
	if recOldCookie.Code != http.StatusUnauthorized {
		t.Fatalf("expected old cookie to be rejected after password rotation, got %d", recOldCookie.Code)
	}

	// AUTH_DISABLED=true bypasses dashboard middleware for GET & JSON POST, but blocks text/plain form POST CSRF
	mgrDisabled, err := NewManager(sqlDB, vault, "", true)
	if err != nil {
		t.Fatal(err)
	}
	bypassed := mgrDisabled.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec3 := httptest.NewRecorder()
	bypassed.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/credentials", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 with AUTH_DISABLED=true, got %d", rec3.Code)
	}

	csrfReq := httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewBufferString(`{"name":"x"}`))
	csrfReq.Header.Set("Content-Type", "text/plain")
	csrfRec := httptest.NewRecorder()
	bypassed.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain POST in AUTH_DISABLED mode, got %d", csrfRec.Code)
	}

	// Bodyless mutating requests without Content-Type: application/json must ALSO return 415 in AUTH_DISABLED mode
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/router/webhook/rotate"},
		{http.MethodDelete, "/api/sms/msg-1"},
	} {
		reqNoCT := httptest.NewRequest(tc.method, tc.path, nil)
		recNoCT := httptest.NewRecorder()
		bypassed.ServeHTTP(recNoCT, reqNoCT)
		if recNoCT.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 for bodyless %s %s without JSON Content-Type, got %d", tc.method, tc.path, recNoCT.Code)
		}

		reqWithCT := httptest.NewRequest(tc.method, tc.path, nil)
		reqWithCT.Header.Set("Content-Type", "application/json")
		recWithCT := httptest.NewRecorder()
		bypassed.ServeHTTP(recWithCT, reqWithCT)
		if recWithCT.Code != http.StatusOK {
			t.Fatalf("expected 200 for bodyless %s %s with JSON Content-Type, got %d", tc.method, tc.path, recWithCT.Code)
		}
	}
}
