package auth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
)

func setupAuthTestDB(t *testing.T) (*crypto.Vault, func(), *bytes.Buffer, *redact.Redactor, *events.Broker, string) {
	t.Helper()
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "auth-test-key")
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	redactor := redact.NewRedactor()
	broker := events.NewBroker()
	return vault, func() {}, &logBuf, redactor, broker, dir
}

func TestAuthFailClosedBootstrapLongPasswordAndPersistence(t *testing.T) {
	vault, _, logBuf, redactor, broker, dir := setupAuthTestDB(t)
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()
	logger := redact.NewLogger(logBuf, "debug", redactor)

	// Empty DB + empty password + AUTH_DISABLED=false -> fail closed
	if _, err := NewManager(sqlDB, vault, "", false, false, broker, redactor, logger); err == nil {
		t.Fatal("expected fail-closed error when DB has no hash and DASHBOARD_PASSWORD is empty")
	}

	// Bootstrap with >72-byte password (Argon2id must not truncate at 72 bytes)
	longPassA := strings.Repeat("A", 80) + "-suffix-1"
	longPassB := strings.Repeat("A", 80) + "-suffix-2"
	mgr, err := NewManager(sqlDB, vault, longPassA, false, false, broker, redactor, logger)
	if err != nil {
		t.Fatalf("bootstrap NewManager with >72-byte password: %v", err)
	}

	// Login with slightly different >72-byte suffix must FAIL (proving no 72-byte truncation)
	recWrong := httptest.NewRecorder()
	reqWrong := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"`+longPassB+`"}`))
	mgr.HandleLogin(recWrong, reqWrong)
	if recWrong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for differing >72-byte suffix, got %d", recWrong.Code)
	}

	// Login with exact >72-byte password succeeds
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"`+longPassA+`"}`))
	mgr.HandleLogin(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for exact >72-byte password, got %d", recOK.Code)
	}
	cookies := recOK.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected login cookie: %+v", cookies)
	}

	// Restart with empty DASHBOARD_PASSWORD or different env password: persisted hash takes precedence!
	mgrRestart, err := NewManager(sqlDB, vault, "ignored-env-password", false, false, broker, redactor, logger)
	if err != nil {
		t.Fatalf("restart NewManager: %v", err)
	}
	recIgnored := httptest.NewRecorder()
	mgrRestart.HandleLogin(recIgnored, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"ignored-env-password"}`)))
	if recIgnored.Code != http.StatusUnauthorized {
		t.Fatalf("expected persisted hash to override env password, got %d", recIgnored.Code)
	}
	recPersisted := httptest.NewRecorder()
	mgrRestart.HandleLogin(recPersisted, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"`+longPassA+`"}`)))
	if recPersisted.Code != http.StatusOK {
		t.Fatalf("expected persisted password to work after restart, got %d", recPersisted.Code)
	}
}

func TestPasswordChangeRevokesOtherSessionsAndSSEAndPersists(t *testing.T) {
	vault, _, logBuf, redactor, broker, dir := setupAuthTestDB(t)
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()
	logger := redact.NewLogger(logBuf, "debug", redactor)

	mgr, err := NewManager(sqlDB, vault, "initial-secret-1", false, false, broker, redactor, logger)
	if err != nil {
		t.Fatal(err)
	}

	// Mount like server.New: protected /api/auth/password & /api/events
	protectedMux := http.NewServeMux()
	protectedMux.HandleFunc("PUT /api/auth/password", mgr.HandleChangePassword)
	protectedMux.Handle("GET /api/events", broker)
	protectedMux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	root := http.NewServeMux()
	root.HandleFunc("GET /api/auth/status", mgr.HandleStatus)
	root.HandleFunc("POST /api/auth/login", mgr.HandleLogin)
	root.Handle("/api/", mgr.Middleware(protectedMux))

	ts := httptest.NewServer(root)
	defer ts.Close()

	login := func(pw string) *http.Cookie {
		t.Helper()
		resp, err := http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"`+pw+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login failed with %d", resp.StatusCode)
		}
		return resp.Cookies()[0]
	}

	cookieCaller := login("initial-secret-1")
	cookieOther := login("initial-secret-1")

	// Open an SSE stream with cookieOther
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	sseReq.AddCookie(cookieOther)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	scanner := bufio.NewScanner(sseResp.Body)
	for scanner.Scan() {
		if scanner.Text() == "" {
			break
		}
	}
	if broker.SubscriberCount() != 1 {
		t.Fatalf("expected 1 SSE subscriber, got %d", broker.SubscriberCount())
	}

	sseClosed := make(chan struct{})
	go func() {
		for scanner.Scan() {
		}
		close(sseClosed)
	}()

	// Wrong current_password -> 400 without revoking sessions
	doChange := func(cookie *http.Cookie, cur, next string) *http.Response {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"current_password": cur,
			"new_password":     next,
		})
		req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/auth/password", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	respWrong := doChange(cookieCaller, "wrong-current", "brand-new-pass-123")
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong current_password, got %d", respWrong.StatusCode)
	}

	// Too short (<8 runes) -> 400
	respShort := doChange(cookieCaller, "initial-secret-1", "1234567")
	_ = respShort.Body.Close()
	if respShort.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for <8 char password, got %d", respShort.StatusCode)
	}

	// >1024 bytes -> 400
	respHuge := doChange(cookieCaller, "initial-secret-1", strings.Repeat("x", 1025))
	_ = respHuge.Body.Close()
	if respHuge.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >1024 byte password, got %d", respHuge.StatusCode)
	}

	// Valid change (8 Unicode runes, also verify >72-byte works next)
	newPass := "密码安全测试八字-rotated-" + strings.Repeat("Z", 80)
	respOK := doChange(cookieCaller, "initial-secret-1", newPass)
	defer func() { _ = respOK.Body.Close() }()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid password change, got %d", respOK.StatusCode)
	}
	refreshedCookies := respOK.Cookies()
	if len(refreshedCookies) != 1 {
		t.Fatalf("expected refreshed session cookie, got %d", len(refreshedCookies))
	}
	newCallerCookie := refreshedCookies[0]

	// SSE stream from other session must disconnect immediately
	select {
	case <-sseClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected SSE stream to disconnect immediately on password change")
	}

	// Old cookieOther must now return 401
	pingOld, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/ping", nil)
	pingOld.AddCookie(cookieOther)
	respOld, err := http.DefaultClient.Do(pingOld)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOld.Body.Close()
	if respOld.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie to be revoked (401), got %d", respOld.StatusCode)
	}

	// Caller's refreshed cookie stays authenticated (200)
	pingNew, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/ping", nil)
	pingNew.AddCookie(newCallerCookie)
	respNew, err := http.DefaultClient.Do(pingNew)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNew.Body.Close()
	if respNew.StatusCode != http.StatusOK {
		t.Fatalf("expected refreshed caller cookie to succeed (200), got %d", respNew.StatusCode)
	}

	// Ensure neither old nor new password leaked into debug logs
	if strings.Contains(logBuf.String(), "initial-secret-1") || strings.Contains(logBuf.String(), newPass) {
		t.Fatalf("password leaked into logs: %s", logBuf.String())
	}

	// Restart with original bootstrap DASHBOARD_PASSWORD still set -> UI-changed password persists!
	mgrRestart, err := NewManager(sqlDB, vault, "initial-secret-1", false, false, broker, redactor, logger)
	if err != nil {
		t.Fatal(err)
	}
	recNewLogin := httptest.NewRecorder()
	bodyNew, _ := json.Marshal(map[string]string{"password": newPass})
	mgrRestart.HandleLogin(recNewLogin, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(bodyNew)))
	if recNewLogin.Code != http.StatusOK {
		t.Fatalf("expected UI-changed password to persist across restart, got %d", recNewLogin.Code)
	}

	// RESET_DASHBOARD_PASSWORD=true ahead of AUTH_DISABLED=true overrides persisted hash and exposes reset_env_active
	mgrResetWhileDisabled, err := NewManager(sqlDB, vault, "env-reset-pass-99", true, true, broker, redactor, logger)
	if err != nil {
		t.Fatalf("reset with AUTH_DISABLED=true: %v", err)
	}
	// Check /api/auth/status exposes reset_env_active=true
	recStatus := httptest.NewRecorder()
	mgrResetWhileDisabled.HandleStatus(recStatus, httptest.NewRequest(http.MethodGet, "/api/auth/status", nil))
	var statusPayload struct {
		AuthDisabled   bool `json:"auth_disabled"`
		ResetEnvActive bool `json:"reset_env_active"`
	}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusPayload); err != nil {
		t.Fatal(err)
	}
	if !statusPayload.AuthDisabled || !statusPayload.ResetEnvActive {
		t.Fatalf("expected auth_disabled=true & reset_env_active=true, got %+v", statusPayload)
	}
	// PUT /api/auth/password under AUTH_DISABLED=true must return 400
	recDisabledChange := httptest.NewRecorder()
	reqDisabledChange := httptest.NewRequest(http.MethodPut, "/api/auth/password", bytes.NewBufferString(`{"current_password":"a","new_password":"12345678"}`))
	mgrResetWhileDisabled.HandleChangePassword(recDisabledChange, reqDisabledChange)
	if recDisabledChange.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for password change under AUTH_DISABLED=true, got %d", recDisabledChange.Code)
	}

	// Re-enabling auth later (RESET_DASHBOARD_PASSWORD=false, AUTH_DISABLED=false) uses the reset password and rejects old cookies!
	mgrReenabled, err := NewManager(sqlDB, vault, "", false, false, broker, redactor, logger)
	if err != nil {
		t.Fatalf("re-enable auth after reset: %v", err)
	}
	reqReenabledOldCookie := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	reqReenabledOldCookie.AddCookie(newCallerCookie)
	if mgrReenabled.IsAuthenticated(reqReenabledOldCookie) {
		t.Fatal("expected old session cookie to be invalidated by RESET_DASHBOARD_PASSWORD=true")
	}
	recResetLogin := httptest.NewRecorder()
	mgrReenabled.HandleLogin(recResetLogin, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"env-reset-pass-99"}`)))
	if recResetLogin.Code != http.StatusOK {
		t.Fatalf("expected reset password to work after re-enabling auth, got %d", recResetLogin.Code)
	}
}

func TestAuthMiddlewareCSRFAndBypass(t *testing.T) {
	vault, _, logBuf, redactor, broker, dir := setupAuthTestDB(t)
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()
	logger := redact.NewLogger(logBuf, "info", redactor)

	mgrDisabled, err := NewManager(sqlDB, vault, "", true, false, broker, redactor, logger)
	if err != nil {
		t.Fatal(err)
	}
	bypassed := mgrDisabled.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	bypassed.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/credentials", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with AUTH_DISABLED=true, got %d", rec.Code)
	}

	for _, tc := range []struct {
		method string
		path   string
		ct     string
		want   int
	}{
		{http.MethodPost, "/api/rules", "text/plain", http.StatusUnsupportedMediaType},
		{http.MethodPost, "/api/rules", "application/jsonp", http.StatusUnsupportedMediaType},
		{http.MethodPost, "/api/router/webhook/rotate", "", http.StatusUnsupportedMediaType},
		{http.MethodDelete, "/api/sms/msg-1", "", http.StatusUnsupportedMediaType},
		{http.MethodPut, "/api/auth/password", "", http.StatusUnsupportedMediaType},
		{http.MethodPost, "/api/router/webhook/rotate", "application/json", http.StatusOK},
		{http.MethodPost, "/api/router/webhook/rotate", "application/json; charset=utf-8", http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.ct != "" {
			req.Header.Set("Content-Type", tc.ct)
		}
		r := httptest.NewRecorder()
		bypassed.ServeHTTP(r, req)
		if r.Code != tc.want {
			t.Fatalf("%s %s (CT=%q) = %d, want %d", tc.method, tc.path, tc.ct, r.Code, tc.want)
		}
	}
}

func TestLoginMidRotationSSERevocationBarrierAndRedactorSafety(t *testing.T) {
	vault, _, logBuf, redactor, broker, dir := setupAuthTestDB(t)
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()
	logger := redact.NewLogger(logBuf, "debug", redactor)

	mgr, err := NewManager(sqlDB, vault, "old-password-1", false, false, broker, redactor, logger)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Failed/rejected password-change attempt must NOT pollute global redactor (deepseek-N2 / I-13)
	recBadChange := httptest.NewRecorder()
	reqBadChange := httptest.NewRequest(http.MethodPut, "/api/auth/password", bytes.NewBufferString(`{"current_password":"info","new_password":"test"}`))
	reqBadChange.Header.Set("Content-Type", "application/json")
	mgr.HandleChangePassword(recBadChange, reqBadChange)
	if recBadChange.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short new password, got %d", recBadChange.Code)
	}
	if scrubbed := redactor.ScrubString("info test"); scrubbed != "info test" {
		t.Fatalf("rejected password-change input polluted redactor: got %q", scrubbed)
	}

	// Also verify wrong current_password with >=8 char new_password does NOT pollute redactor
	recWrongCur := httptest.NewRecorder()
	reqWrongCur := httptest.NewRequest(http.MethodPut, "/api/auth/password", bytes.NewBufferString(`{"current_password":"status","new_password":"unvalidated-candidate"}`))
	reqWrongCur.Header.Set("Content-Type", "application/json")
	mgr.HandleChangePassword(recWrongCur, reqWrongCur)
	if recWrongCur.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong current password, got %d", recWrongCur.Code)
	}
	if scrubbed := redactor.ScrubString("status unvalidated-candidate"); scrubbed != "status unvalidated-candidate" {
		t.Fatalf("wrong-current password-change input polluted redactor: got %q", scrubbed)
	}

	// 2. Obtain an old-epoch cookie before rotation
	recLogin := httptest.NewRecorder()
	mgr.HandleLogin(recLogin, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"old-password-1"}`)))
	if recLogin.Code != http.StatusOK {
		t.Fatalf("initial login failed: %d", recLogin.Code)
	}
	oldCookie := recLogin.Result().Cookies()[0]

	// 3. Login verified against old password while password rotates mid-flight MUST be rejected with 401 (astra-B1 / I-1).
	// Saturate hashSem so the old-password login captures old (hash, epoch) and pauses before verification,
	// then rotate hash/epoch before releasing the semaphore.
	mgr.hashSem <- struct{}{}
	mgr.hashSem <- struct{}{}

	loginDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"old-password-1"}`))
		mgr.HandleLogin(rec, req)
		loginDone <- rec
	}()
	// Wait briefly until goroutine enters verifyPasswordWithLimit wait on hashSem
	time.Sleep(40 * time.Millisecond)

	// Rotate password & epoch directly while the old-password login is queued on hashSem
	newHash, err := hashPasswordArgon2id("rotated-password-2")
	if err != nil {
		t.Fatal(err)
	}
	newEpoch, err := generateSessionEpoch()
	if err != nil {
		t.Fatal(err)
	}
	if err := persistPasswordAndEpoch(sqlDB, newHash, newEpoch); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.passwordHash = newHash
	mgr.sessionEpoch = newEpoch
	mgr.signingKey = deriveSigningKey(mgr.baseSigningKey, newEpoch)
	mgr.mu.Unlock()
	broker.DisconnectAll()

	// Release semaphore so the queued old-password login finishes verifying against the old hash
	<-mgr.hashSem
	<-mgr.hashSem

	recRaced := <-loginDone
	if recRaced.Code != http.StatusUnauthorized || len(recRaced.Result().Cookies()) != 0 {
		t.Fatalf("expected 401 with no cookie when password rotated mid-login, got code=%d cookies=%d", recRaced.Code, len(recRaced.Result().Cookies()))
	}

	// 4. SSE request admitted before rotation that reaches Broker.ServeHTTP after epoch rotation + DisconnectAll
	//    MUST be rejected with 401 and leave 0 active subscribers (astra-B2 / I-2).
	recSSE := httptest.NewRecorder()
	reqSSE := httptest.NewRequest(http.MethodGet, "/api/events", nil)
	reqSSE.AddCookie(oldCookie)
	broker.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from Broker post-Subscribe auth barrier for revoked cookie, got %d body=%q", recSSE.Code, recSSE.Body.String())
	}
	if strings.Contains(recSSE.Body.String(), "event: connected") {
		t.Fatalf("revoked SSE client must not receive connected event, got %q", recSSE.Body.String())
	}
	if broker.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after rejected SSE request, got %d", broker.SubscriberCount())
	}
}
