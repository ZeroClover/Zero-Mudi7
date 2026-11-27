package webhooks

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/auth"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/redact"
)

type stubRefLookup struct {
	mu          sync.Mutex
	actionRefs  map[string][]Reference
	exprRefs    map[string][]Reference
	inboundRefs map[string][]Reference
}

func (s *stubRefLookup) OutboundReferences() (map[string][]Reference, map[string][]Reference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actionRefs, s.exprRefs, nil
}

func (s *stubRefLookup) InboundReferences() (map[string][]Reference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inboundRefs, nil
}

func setupWebhookTestEnv(t *testing.T) (*Service, *Handler, *redact.Redactor, *stubRefLookup) {
	t.Helper()
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "wh-test-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	redactor := redact.NewRedactor()
	svc := NewService(sqlDB, vault, redactor)
	refs := &stubRefLookup{
		actionRefs:  map[string][]Reference{},
		exprRefs:    map[string][]Reference{},
		inboundRefs: map[string][]Reference{},
	}
	svc.SetRefLookup(refs)
	handler := NewHandler(svc, redactor)
	return svc, handler, redactor, refs
}

func TestOutboundWebhookCRUDDuplicateTestAndConflictRules(t *testing.T) {
	svc, handler, redactor, refs := setupWebhookTestEnv(t)

	mux := http.NewServeMux()
	handler.Register(mux)

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Reject invalid rule_ids
	for _, bad := range []string{"", "_health", "health_", "HealthCheck", "health-check", strings.Repeat("a", 65)} {
		rec := doJSON(http.MethodPost, "/api/automation/webhooks/outbound", `{
			"name":"Bad",
			"rule_id":"`+bad+`",
			"config":{"method":"GET"},
			"secrets":{"url":{"mode":"replace","value":"https://example.com/ok"}}
		}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid rule_id %q, got %d (%s)", bad, rec.Code, rec.Body.String())
		}
	}

	// Start a local test target to verify live Test
	var gotAuth, gotSecretHdr, gotMethod string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotSecretHdr = r.Header.Get("X-Secret-Key")
		gotMethod = r.Method
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	secretToken := "SUPER_SECRET_OUTBOUND_TOKEN_999"
	secretHdrVal := "TOP_SECRET_HEADER_888"
	secretURL := targetSrv.URL + "/hooks/" + secretToken + "/notify"

	// Create valid Outbound Webhook
	recCreate := doJSON(http.MethodPost, "/api/automation/webhooks/outbound", `{
		"name":"Health Probe",
		"rule_id":"wan_health_1",
		"config":{"method":"POST","headers":{"X-Public":"1"}},
		"secrets":{
			"url":{"mode":"replace","value":"`+secretURL+`"},
			"auth_type":"bearer",
			"token":{"mode":"replace","value":"`+secretToken+`"},
			"secret_headers":{"X-Secret-Key":{"mode":"replace","value":"`+secretHdrVal+`"}}
		}
	}`)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create outbound failed (%d): %s", recCreate.Code, recCreate.Body.String())
	}
	if strings.Contains(recCreate.Body.String(), secretToken) || strings.Contains(recCreate.Body.String(), secretHdrVal) {
		t.Fatalf("create response leaked secrets: %s", recCreate.Body.String())
	}
	var created OutboundWebhookView
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !created.SecretMeta.HasURL || !strings.HasSuffix(created.SecretMeta.URLPreview, "/•••") {
		t.Fatalf("unexpected url_preview: %+v", created.SecretMeta)
	}
	// Redactor must have registered all outbound secrets
	if scrubbed := redactor.ScrubString("leak " + secretToken + " " + secretHdrVal); strings.Contains(scrubbed, secretToken) || strings.Contains(scrubbed, secretHdrVal) {
		t.Fatalf("redactor failed to scrub outbound secrets: %s", scrubbed)
	}

	// Update while preserving encrypted URL via inherit
	recUpd := doJSON(http.MethodPut, "/api/automation/webhooks/outbound/"+created.ID, `{
		"name":"Health Probe Renamed",
		"rule_id":"wan_health_1",
		"config":{"method":"POST","headers":{"X-Public":"2"}},
		"secrets":{
			"url":{"mode":"inherit"},
			"auth_type":"bearer",
			"token":{"mode":"inherit"},
			"secret_headers":{"X-Secret-Key":{"mode":"inherit"}}
		}
	}`)
	if recUpd.Code != http.StatusOK {
		t.Fatalf("update outbound failed (%d): %s", recUpd.Code, recUpd.Body.String())
	}
	dec, err := svc.GetOutboundDecrypted(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Secret.URL != secretURL || dec.Secret.Token != secretToken || dec.Secret.SecretHeaders["X-Secret-Key"] != secretHdrVal {
		t.Fatalf("inherit update lost encrypted secrets: %+v", dec.Secret)
	}

	// Live Test succeeds and sends decrypted auth + secret header
	recTest := doJSON(http.MethodPost, "/api/automation/webhooks/outbound/"+created.ID+"/test", `{}`)
	if recTest.Code != http.StatusOK {
		t.Fatalf("test outbound failed (%d): %s", recTest.Code, recTest.Body.String())
	}
	var tr TestResult
	_ = json.Unmarshal(recTest.Body.Bytes(), &tr)
	if !tr.OK || tr.StatusCode != 200 || gotAuth != "Bearer "+secretToken || gotSecretHdr != secretHdrVal || gotMethod != "POST" {
		t.Fatalf("unexpected test result=%+v headers=(%q, %q, %q)", tr, gotAuth, gotSecretHdr, gotMethod)
	}

	// Failed Test against unreachable token-bearing URL must redact URL and token from diagnostic
	unreachableSecret := "SECRET_FAIL_TOKEN_XYZ777"
	unreachableRec := doJSON(http.MethodPost, "/api/automation/webhooks/outbound", `{
		"name":"Broken Hook",
		"rule_id":"broken_hook",
		"config":{"method":"GET"},
		"secrets":{"url":{"mode":"replace","value":"http://127.0.0.1:1/api/`+unreachableSecret+`/ping"}}
	}`)
	var broken OutboundWebhookView
	_ = json.Unmarshal(unreachableRec.Body.Bytes(), &broken)
	recFailTest := doJSON(http.MethodPost, "/api/automation/webhooks/outbound/"+broken.ID+"/test", `{}`)
	if recFailTest.Code != http.StatusOK {
		t.Fatalf("expected 200 with ok=false on failed test, got %d", recFailTest.Code)
	}
	if strings.Contains(recFailTest.Body.String(), unreachableSecret) {
		t.Fatalf("failed Test response leaked secret token: %s", recFailTest.Body.String())
	}

	// Server-side Duplicate requires distinct rule_id and inherits encrypted secrets
	recDupSame := doJSON(http.MethodPost, "/api/automation/webhooks/outbound", `{
		"name":"Health Probe Copy",
		"rule_id":"wan_health_1",
		"source_webhook_id":"`+created.ID+`"
	}`)
	if recDupSame.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicating with same rule_id, got %d", recDupSame.Code)
	}
	recDupOK := doJSON(http.MethodPost, "/api/automation/webhooks/outbound", `{
		"name":"Health Probe Copy",
		"rule_id":"wan_health_2",
		"source_webhook_id":"`+created.ID+`"
	}`)
	if recDupOK.Code != http.StatusCreated {
		t.Fatalf("duplicate outbound failed (%d): %s", recDupOK.Code, recDupOK.Body.String())
	}
	var dup OutboundWebhookView
	_ = json.Unmarshal(recDupOK.Body.Bytes(), &dup)
	decDup, err := svc.GetOutboundDecrypted(dup.ID)
	if err != nil {
		t.Fatal(err)
	}
	if decDup.Secret.URL != secretURL || decDup.Secret.Token != secretToken {
		t.Fatalf("duplicated webhook failed to inherit secrets")
	}

	// Reference protection:
	// Case A: action-only reference -> DELETE blocked (409), rule_id rename ALLOWED (200)
	refs.mu.Lock()
	refs.actionRefs[created.ID] = []Reference{{Kind: "automation_rule", Usage: "action", ID: "r1", Name: "Notify Rule"}}
	refs.mu.Unlock()

	recDelAct := doJSON(http.MethodDelete, "/api/automation/webhooks/outbound/"+created.ID, ``)
	if recDelAct.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting action-referenced webhook, got %d", recDelAct.Code)
	}
	recRenameAct := doJSON(http.MethodPut, "/api/automation/webhooks/outbound/"+created.ID, `{
		"name":"Health Probe Renamed",
		"rule_id":"wan_health_renamed",
		"config":{"method":"POST"},
		"secrets":{"url":{"mode":"inherit"}}
	}`)
	if recRenameAct.Code != http.StatusOK {
		t.Fatalf("expected 200 renaming rule_id when only action-referenced, got %d (%s)", recRenameAct.Code, recRenameAct.Body.String())
	}

	// Case B: expression reference -> BOTH DELETE (409) AND rule_id rename (409) blocked
	refs.mu.Lock()
	refs.actionRefs = map[string][]Reference{}
	refs.exprRefs["wan_health_renamed"] = []Reference{{Kind: "automation_rule", Usage: "expression", ID: "r2", Name: "Probe Rule"}}
	refs.mu.Unlock()

	recRenameExpr := doJSON(http.MethodPut, "/api/automation/webhooks/outbound/"+created.ID, `{
		"name":"Health Probe Renamed",
		"rule_id":"wan_health_blocked",
		"config":{"method":"POST"},
		"secrets":{"url":{"mode":"inherit"}}
	}`)
	if recRenameExpr.Code != http.StatusConflict {
		t.Fatalf("expected 409 renaming expression-referenced rule_id, got %d", recRenameExpr.Code)
	}
	recDelExpr := doJSON(http.MethodDelete, "/api/automation/webhooks/outbound/"+created.ID, ``)
	if recDelExpr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting expression-referenced webhook, got %d", recDelExpr.Code)
	}
}

func TestInboundWebhookCRUDReceiverAuthCapsAndAsyncDispatch(t *testing.T) {
	svc, handler, redactor, refs := setupWebhookTestEnv(t)

	// Mount like server.New with AUTH_DISABLED=true to prove inbound receiver STILL enforces Bearer auth!
	authMgr, err := auth.NewManager(nil, nil, "", true, false, nil, redactor, nil)
	if err != nil {
		t.Fatal(err)
	}
	protectedMux := http.NewServeMux()
	handler.Register(protectedMux)
	root := http.NewServeMux()
	root.HandleFunc("/api/webhooks/inbound/{rule_id}", handler.HandleInboundTrigger)
	root.Handle("/api/", authMgr.Middleware(protectedMux))

	evCh := make(chan InboundWebhookEvent, 4)
	svc.SetOnInboundTrigger(func(_ context.Context, ev InboundWebhookEvent) {
		evCh <- ev
	})

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, req)
		return rec
	}

	// Create inbound webhook
	recCreate := doJSON(http.MethodPost, "/api/automation/webhooks/inbound", `{"name":"Home Assistant","rule_id":"home_assistant"}`)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create inbound failed (%d): %s", recCreate.Code, recCreate.Body.String())
	}
	var created InboundCreateResponse
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if len(created.Token) != 64 || created.EndpointPath != "/api/webhooks/inbound/home_assistant" || !created.Enabled {
		t.Fatalf("unexpected created inbound webhook: %+v", created)
	}

	// List must omit plaintext token
	recList := doJSON(http.MethodGet, "/api/automation/webhooks/inbound", "")
	if strings.Contains(recList.Body.String(), created.Token) {
		t.Fatalf("inbound list response leaked plaintext token: %s", recList.Body.String())
	}

	// Explicit /token reveal returns exact token
	recReveal := doJSON(http.MethodGet, "/api/automation/webhooks/inbound/"+created.ID+"/token", "")
	if recReveal.Code != http.StatusOK || !strings.Contains(recReveal.Body.String(), created.Token) {
		t.Fatalf("reveal token failed (%d): %s", recReveal.Code, recReveal.Body.String())
	}

	// External receiver: missing token / wrong token / unknown rule_id all return uniform 401 even under AUTH_DISABLED=true
	for _, tc := range []struct {
		name string
		path string
		auth string
	}{
		{"missing auth", "/api/webhooks/inbound/home_assistant", ""},
		{"wrong token", "/api/webhooks/inbound/home_assistant", "Bearer wrong-token"},
		{"unknown rule_id", "/api/webhooks/inbound/does_not_exist", "Bearer " + created.Token},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{}`))
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", tc.name, rec.Code)
		}
	}

	// Unsupported HTTP method -> 405
	reqTrace := httptest.NewRequest(http.MethodTrace, "/api/webhooks/inbound/home_assistant", nil)
	reqTrace.Header.Set("Authorization", "Bearer "+created.Token)
	recTrace := httptest.NewRecorder()
	root.ServeHTTP(recTrace, reqTrace)
	if recTrace.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on TRACE, got %d", recTrace.Code)
	}

	// Oversized query (> 8 KiB) -> 414
	reqBigQuery := httptest.NewRequest(http.MethodGet, "/api/webhooks/inbound/home_assistant?x="+strings.Repeat("a", 8200), nil)
	reqBigQuery.Header.Set("Authorization", "Bearer "+created.Token)
	recBigQuery := httptest.NewRecorder()
	root.ServeHTTP(recBigQuery, reqBigQuery)
	if recBigQuery.Code != http.StatusRequestURITooLong {
		t.Fatalf("expected 414 on >8 KiB query, got %d", recBigQuery.Code)
	}

	// Oversized body (> 64 KiB) -> 413
	reqBigBody := httptest.NewRequest(http.MethodPost, "/api/webhooks/inbound/home_assistant", bytes.NewReader(bytes.Repeat([]byte("b"), 65537)))
	reqBigBody.Header.Set("Authorization", "Bearer "+created.Token)
	recBigBody := httptest.NewRecorder()
	root.ServeHTTP(recBigBody, reqBigBody)
	if recBigBody.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on >64 KiB body, got %d", recBigBody.Code)
	}

	// Valid authenticated POST -> 202 Accepted, sensitive headers stripped, oversized content_type truncated to 512B
	reqOK := httptest.NewRequest(http.MethodPost, "/api/webhooks/inbound/home_assistant?action=switch", strings.NewReader(`{"action":"switch_sim"}`))
	reqOK.Header.Set("Authorization", "Bearer "+created.Token)
	reqOK.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	reqOK.Header.Set("Cookie", "session=secret")
	reqOK.Header.Set("X-Home-Event", "trigger-1")
	reqOK.Header.Set("Content-Type", "application/"+strings.Repeat("z", 1000))
	recOK := httptest.NewRecorder()
	root.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on valid inbound webhook, got %d (%s)", recOK.Code, recOK.Body.String())
	}

	select {
	case ev := <-evCh:
		if ev.RuleID != "home_assistant" || ev.Method != "POST" || ev.Body != `{"action":"switch_sim"}` || ev.Query != "action=switch" {
			t.Fatalf("unexpected inbound event: %+v", ev)
		}
		if len(ev.ContentType) != MaxInboundContentTypeBytes {
			t.Fatalf("expected content_type truncated to %d bytes, got %d", MaxInboundContentTypeBytes, len(ev.ContentType))
		}
		if _, bad := ev.Headers["authorization"]; bad {
			t.Fatal("authorization header was not stripped")
		}
		if _, bad := ev.Headers["proxy-authorization"]; bad {
			t.Fatal("proxy-authorization header was not stripped")
		}
		if _, bad := ev.Headers["cookie"]; bad {
			t.Fatal("cookie header was not stripped")
		}
		if ev.Headers["x-home-event"] != "trigger-1" {
			t.Fatalf("expected x-home-event header preserved, got %q", ev.Headers["x-home-event"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async inbound webhook dispatch")
	}

	// Rotate token invalidates old token and registers new token with redactor
	recRotate := doJSON(http.MethodPost, "/api/automation/webhooks/inbound/"+created.ID+"/rotate", `{}`)
	if recRotate.Code != http.StatusOK {
		t.Fatalf("rotate failed (%d): %s", recRotate.Code, recRotate.Body.String())
	}
	var rotated struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(recRotate.Body.Bytes(), &rotated)
	if len(rotated.Token) != 64 || rotated.Token == created.Token {
		t.Fatalf("invalid rotated token: %q", rotated.Token)
	}
	if strings.Contains(redactor.ScrubString("tok "+rotated.Token), rotated.Token) {
		t.Fatal("rotated token not registered with redactor")
	}

	reqOldTok := httptest.NewRequest(http.MethodPost, "/api/webhooks/inbound/home_assistant", nil)
	reqOldTok.Header.Set("Authorization", "Bearer "+created.Token)
	recOldTok := httptest.NewRecorder()
	root.ServeHTTP(recOldTok, reqOldTok)
	if recOldTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with old token after rotation, got %d", recOldTok.Code)
	}

	// Disable webhook -> authenticated call returns 403 Forbidden
	recDisable := doJSON(http.MethodPut, "/api/automation/webhooks/inbound/"+created.ID, `{"name":"Home Assistant","rule_id":"home_assistant","enabled":false}`)
	if recDisable.Code != http.StatusOK {
		t.Fatalf("disable inbound failed (%d): %s", recDisable.Code, recDisable.Body.String())
	}
	reqDisabled := httptest.NewRequest(http.MethodPost, "/api/webhooks/inbound/home_assistant", nil)
	reqDisabled.Header.Set("Authorization", "Bearer "+rotated.Token)
	recDisabled := httptest.NewRecorder()
	root.ServeHTTP(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled inbound webhook, got %d", recDisabled.Code)
	}

	// Reference protection: 409 Conflict on delete when bound by inbound_webhook_id
	refs.mu.Lock()
	refs.inboundRefs[created.ID] = []Reference{{Kind: "automation_rule", Usage: "trigger", ID: "rule-ha", Name: "HA Rule"}}
	refs.mu.Unlock()
	recDel := doJSON(http.MethodDelete, "/api/automation/webhooks/inbound/"+created.ID, "")
	if recDel.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting bound inbound webhook, got %d", recDel.Code)
	}
}

func TestApplyOutboundHeadersVirtualHostOverride(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	ApplyOutboundHeaders(req,
		OutboundConfig{Method: http.MethodPost, Headers: map[string]string{"Host": "public.example"}},
		OutboundSecret{SecretHeaders: map[string]string{"host": "override.example"}},
	)
	if req.Host != "override.example" {
		t.Fatalf("expected req.Host=override.example, got %q", req.Host)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotHost != "override.example" {
		t.Fatalf("server received Host=%q, want override.example", gotHost)
	}
}
