package monitors

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestMonitorHandlerCRUDDuplicateTestAndConflicts(t *testing.T) {
	store, mgr, _, _, queue := newTestManager(t, &fakeCellularSource{})
	pushExec := func(ex BatchExecution) {
		*queue = append(*queue, ex)
	}
	refs := &stubRefLookup{
		bindings: make(map[string][]Reference),
		exprs:    make(map[string][]Reference),
	}
	store.SetRefLookup(refs)

	h := NewHandler(store, mgr)
	mux := http.NewServeMux()
	h.Register(mux)

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var rBody *bytes.Reader
		if body != "" {
			rBody = bytes.NewReader([]byte(body))
		} else {
			rBody = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rBody)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Draft Test without name/rule_id -> 200 healthy (non-mutating)
	pushExec(BatchExecution{
		Meta:   BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", TelemetryOK: true},
		Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 18, HTTPStatus: 204}},
	})
	recDraft := doReq(http.MethodPost, "/api/automation/monitors/test", `{
		"executor":"router_cellular",
		"policy":"any_pass",
		"probes":[{"type":"http","url":"https://cp.cloudflare.com/generate_204","expected_statuses":[204]}]
	}`)
	if recDraft.Code != http.StatusOK {
		t.Fatalf("expected 200 on draft test, got %d (%s)", recDraft.Code, recDraft.Body.String())
	}
	var draftRes TestResult
	if err := json.Unmarshal(recDraft.Body.Bytes(), &draftRes); err != nil {
		t.Fatal(err)
	}
	if draftRes.Outcome != "healthy" || draftRes.Interface != "rmnet_data0" || draftRes.PassedCount != 1 {
		t.Fatalf("unexpected draft test result: %+v", draftRes)
	}

	// Invalid draft test -> 400
	recBadDraft := doReq(http.MethodPost, "/api/automation/monitors/test", `{"executor":"router_default","probes":[{"type":"dns","query_name":"example.com","server":"carrier"}]}`)
	if recBadDraft.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid draft test, got %d", recBadDraft.Code)
	}

	// 2. POST /api/automation/monitors -> 201 MonitorView
	recCreate := doReq(http.MethodPost, "/api/automation/monitors", `{
		"name":"WAN Health",
		"rule_id":"wan_health",
		"enabled":false,
		"executor":"router_cellular",
		"policy":"any_pass",
		"interval_sec":10,
		"fail_threshold":3,
		"recover_threshold":2,
		"post_switch_grace_sec":15,
		"probes":[{"type":"http","url":"https://cp.cloudflare.com/generate_204","expected_statuses":[204]}]
	}`)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d (%s)", recCreate.Code, recCreate.Body.String())
	}
	var created MonitorView
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.RuleID != "wan_health" || created.Runtime.Status != StatusUnknown {
		t.Fatalf("unexpected created view: %+v", created)
	}

	// 3. POST .../test on saved monitor -> 200 (404 on unknown)
	pushExec(BatchExecution{
		Meta:   BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data1", IPv4: "10.0.0.3", TelemetryOK: true},
		Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "http_timeout", LatencyMS: 5000}},
	})
	recSavedTest := doReq(http.MethodPost, "/api/automation/monitors/"+created.ID+"/test", "")
	if recSavedTest.Code != http.StatusOK {
		t.Fatalf("expected 200 on saved test, got %d", recSavedTest.Code)
	}
	var savedTest TestResult
	_ = json.Unmarshal(recSavedTest.Body.Bytes(), &savedTest)
	if savedTest.Outcome != "failed" || savedTest.Reason != ReasonHTTPFailed {
		t.Fatalf("unexpected saved test outcome: %+v", savedTest)
	}
	if recMissingTest := doReq(http.MethodPost, "/api/automation/monitors/nonexistent/test", ""); recMissingTest.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown saved test, got %d", recMissingTest.Code)
	}

	// 4. POST .../duplicate -> 201 with distinct name and rule_id
	recDup := doReq(http.MethodPost, "/api/automation/monitors/"+created.ID+"/duplicate", `{"name":"WAN Health Copy","rule_id":"wan_health_copy"}`)
	if recDup.Code != http.StatusCreated {
		t.Fatalf("expected 201 on duplicate, got %d (%s)", recDup.Code, recDup.Body.String())
	}
	var dup MonitorView
	_ = json.Unmarshal(recDup.Body.Bytes(), &dup)
	if dup.ID == "" || dup.ID == created.ID || dup.RuleID != "wan_health_copy" {
		t.Fatalf("unexpected duplicate view: %+v", dup)
	}

	// 5. GET /api/automation/monitors -> 2 monitors
	recList := doReq(http.MethodGet, "/api/automation/monitors", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", recList.Code)
	}
	var listResp struct {
		Monitors []MonitorView `json:"monitors"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listResp)
	if len(listResp.Monitors) != 2 {
		t.Fatalf("expected 2 monitors, got %d", len(listResp.Monitors))
	}

	// 6. Add rule expression reference -> PUT rule_id rename returns 409 Conflict with used_by; DELETE returns 409 Conflict with used_by
	refs.exprs["wan_health"] = []Reference{{Kind: "automation_rule", Usage: "expression", ID: "rule-1", Name: "Failover Rule"}}
	recRenameConflict := doReq(http.MethodPut, "/api/automation/monitors/"+created.ID, `{
		"name":"WAN Health",
		"rule_id":"wan_health_v2",
		"enabled":false,
		"executor":"router_cellular",
		"policy":"any_pass",
		"probes":[{"type":"http","url":"https://cp.cloudflare.com/generate_204","expected_statuses":[204]}]
	}`)
	if recRenameConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on referenced rule_id rename, got %d (%s)", recRenameConflict.Code, recRenameConflict.Body.String())
	}
	var confBody struct {
		Error  string      `json:"error"`
		UsedBy []Reference `json:"used_by"`
	}
	_ = json.Unmarshal(recRenameConflict.Body.Bytes(), &confBody)
	if len(confBody.UsedBy) != 1 || confBody.UsedBy[0].ID != "rule-1" {
		t.Fatalf("expected used_by in 409 body, got %+v", confBody)
	}

	recDeleteConflict := doReq(http.MethodDelete, "/api/automation/monitors/"+created.ID, "")
	if recDeleteConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on referenced delete, got %d", recDeleteConflict.Code)
	}

	// Clear reference and DELETE both cleanly -> 200, then 404 on unknown delete
	delete(refs.exprs, "wan_health")
	if recDel1 := doReq(http.MethodDelete, "/api/automation/monitors/"+created.ID, ""); recDel1.Code != http.StatusOK {
		t.Fatalf("expected 200 on unreferenced delete, got %d", recDel1.Code)
	}
	if recDel2 := doReq(http.MethodDelete, "/api/automation/monitors/"+dup.ID, ""); recDel2.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting duplicate, got %d", recDel2.Code)
	}
	if recDelMissing := doReq(http.MethodDelete, "/api/automation/monitors/missing", ""); recDelMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing monitor, got %d", recDelMissing.Code)
	}
}

func TestMonitorHandlerConcurrentPutDeleteConsistency(t *testing.T) {
	store, mgr, _, _, _ := newTestManager(t, &fakeCellularSource{})
	h := NewHandler(store, mgr)
	mux := http.NewServeMux()
	h.Register(mux)

	created, err := store.Create(SaveRequest{
		Name:     "Race Target",
		RuleID:   "race_target",
		Executor: ExecutorRouterDefault,
		Probes:   []ProbeInput{{Type: "tcp", Host: "1.1.1.1", Port: intPtr(443)}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPut, "/api/automation/monitors/"+created.ID, bytes.NewReader([]byte(`{
			"name":"Race Target Updated",
			"rule_id":"race_target",
			"enabled":true,
			"executor":"router_default",
			"policy":"any_pass",
			"probes":[{"type":"tcp","host":"1.1.1.1","port":443}]
		}`)))
		req.Header.Set("Content-Type", "application/json")
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}()
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodDelete, "/api/automation/monitors/"+created.ID, nil)
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}()
	wg.Wait()

	// Final SQLite state and Manager runtime state must agree (neither phantom runtime nor missing runtime).
	views, err := mgr.ListViews()
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	_, runtimeExists := mgr.runtimes[created.ID]
	mgr.mu.Unlock()
	counts := mgr.OverviewCounts()

	if len(views) == 0 && runtimeExists {
		t.Fatalf("stale runtime remained after concurrent delete")
	}
	if len(views) == 1 && !runtimeExists {
		t.Fatalf("missing runtime after concurrent put/delete left DB row alive")
	}
	if counts.Total != len(views) {
		t.Fatalf("overview count mismatch with DB views: counts=%+v views=%d", counts, len(views))
	}
}
