package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/auth"
	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/server"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

func TestExtendedCronValidationSchedulerReloadPreservationAndOverlapSkip(t *testing.T) {
	// 1. Deterministic 5-field Extended Cron validation
	for _, valid := range []string{
		"*/15 * * * *",
		"* * * * *",
		"0 0 * * *",
		"@daily",
		"@hourly",
		"@every 1m",
		"@every 1h",
		"0 0 29 2 *", // leap day accepted from 2000-01-01 reference
	} {
		if _, err := ParseAndValidateCron(valid); err != nil {
			t.Fatalf("expected cron %q valid, got error: %v", valid, err)
		}
	}

	// Reject 6-field with seconds
	if _, err := ParseAndValidateCron("*/30 * * * * *"); err == nil || !strings.Contains(err.Error(), "5-field") {
		t.Fatalf("expected 5-field syntax rejection for 6-field cron, got %v", err)
	}
	// Reject sub-1m @every intervals
	for _, sub1m := range []string{"@every 30s", "@every 59s", "@every 500ms"} {
		if _, err := ParseAndValidateCron(sub1m); err == nil || !strings.Contains(err.Error(), "1 minute") {
			t.Fatalf("expected >=1m interval error for %q, got %v", sub1m, err)
		}
	}
	// Reject never-firing schedule (Feb 31)
	if _, err := ParseAndValidateCron("0 0 31 2 *"); err == nil || !strings.Contains(err.Error(), "never fires") {
		t.Fatalf("expected never-fires error for 0 0 31 2 *, got %v", err)
	}

	// 2. Scheduler Reload preservation + recomputation + 6+ consecutive ticks with rate_limit_count=0 + overlap skip
	_, whSvc, _, _, _, ruleStore, engine := setupEngineTestEnv(t)

	var hits atomic.Int32
	blockAction := make(chan struct{})
	actionEntered := make(chan struct{}, 2)
	var blockOnce atomic.Bool

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if blockOnce.Swap(false) {
			actionEntered <- struct{}{}
			<-blockAction
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	wh, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Cron Target",
		RuleID: "cron_target",
		Config: &webhooks.OutboundConfig{Method: http.MethodPost},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: targetSrv.URL + "/tick"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scheduled rule defaults rate_limit_count = 0 (unlimited across 6+ consecutive ticks!)
	rMin, err := ruleStore.SaveRule("", Rule{
		Name:           "Every Minute Watchdog",
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetCustom,
		CronExpression: "@every 1m",
		Expression:     "true",
		Actions:        []ActionConfig{{Type: "webhook", WebhookIDs: []string{wh.ID}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rMin.RateLimitCount != 0 {
		t.Fatalf("expected Scheduled rule default rate_limit_count=0, got %d", rMin.RateLimitCount)
	}

	rHour, err := ruleStore.SaveRule("", Rule{
		Name:           "Hourly Check",
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetCustom,
		CronExpression: "@every 1h",
		Expression:     "true",
		Actions:        []ActionConfig{{Type: "webhook", WebhookIDs: []string{wh.ID}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	sched := NewCronScheduler(ruleStore, engine, nil, nil)
	sched.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})

	sched.Reload()
	hourNextBefore, ok := sched.NextRunFor(rHour.ID)
	if !ok || !hourNextBefore.Equal(now.Add(time.Hour)) {
		t.Fatalf("expected hourly nextAt=%v, got %v (ok=%v)", now.Add(time.Hour), hourNextBefore, ok)
	}

	// Advance clock by 20m and edit an UNRELATED rule -> Reload() must preserve rHour's pending nextAt!
	clockMu.Lock()
	now = now.Add(20 * time.Minute)
	clockMu.Unlock()
	if _, err := ruleStore.SaveRule("", Rule{
		Name:       "Unrelated SMS Rule",
		Enabled:    true,
		Kind:       dsl.KindTrigger,
		Expression: `sms.slot eq 1`,
		Actions:    []ActionConfig{{Type: "webhook", WebhookIDs: []string{wh.ID}}},
	}); err != nil {
		t.Fatal(err)
	}
	sched.Reload()
	hourNextAfterUnrelated, _ := sched.NextRunFor(rHour.ID)
	if !hourNextAfterUnrelated.Equal(hourNextBefore) {
		t.Fatalf("unrelated Reload() reset @every 1h countdown! before=%v after=%v", hourNextBefore, hourNextAfterUnrelated)
	}

	// Editing rHour's schedule expression MUST recompute nextAt!
	if _, err := ruleStore.SaveRule(rHour.ID, Rule{
		Name:           rHour.Name,
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetCustom,
		CronExpression: "@every 2h",
		Expression:     "true",
		Actions:        rHour.Actions,
	}); err != nil {
		t.Fatal(err)
	}
	sched.Reload()
	hourNextEdited, _ := sched.NextRunFor(rHour.ID)
	if !hourNextEdited.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("expected edited schedule nextAt=%v, got %v", now.Add(2*time.Hour), hourNextEdited)
	}

	// Fire 7 consecutive @every 1m ticks -> all 7 must execute with ZERO rate_limited rows!
	for i := 1; i <= 7; i++ {
		clockMu.Lock()
		now = now.Add(time.Minute)
		clockMu.Unlock()
		sched.ProcessDue(context.Background())
		sched.WaitInFlight()
	}
	if hits.Load() != 7 {
		t.Fatalf("expected 7 consecutive scheduled hits with rate_limit_count=0, got %d", hits.Load())
	}

	// Overlap skip: block tick 8 in flight, advance clock 1m and call ProcessDue -> records skipped_overlap!
	blockOnce.Store(true)
	clockMu.Lock()
	now = now.Add(time.Minute)
	clockMu.Unlock()
	sched.ProcessDue(context.Background())
	<-actionEntered

	clockMu.Lock()
	now = now.Add(time.Minute)
	clockMu.Unlock()
	sched.ProcessDue(context.Background())

	close(blockAction)
	sched.WaitInFlight()

	logs, err := ruleStore.ListAuditLogsFiltered(AuditFilter{TriggerType: TriggerTypeSchedule, Status: "skipped"})
	if err != nil {
		t.Fatal(err)
	}
	var sawOverlap bool
	for _, lg := range logs {
		if lg.RuleID == rMin.ID && lg.ErrorCode == "skipped_overlap" && lg.ActionIndex == -1 && lg.ActionType == "schedule" {
			sawOverlap = true
		}
	}
	if !sawOverlap {
		t.Fatalf("expected skipped_overlap audit row with action_index=-1 and action_type=schedule, got %+v", logs)
	}
}

func TestSlot2ESIMPrecedenceSelectiveCellularGuardAndEmptyProbeBody(t *testing.T) {
	// 1. Authoritative Slot 2 eSIM mode precedence tested in BOTH disagreement directions
	// Failover.SlotType[2] = 1 wins over sl.Type = 0
	snap1 := cellular.Snapshot{
		Failover: &cellular.FailoverConfig{
			ESim2Enable: false,
			SlotType:    map[int]int{1: 0, 2: 1},
		},
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 2, Type: 0, ICCID: "89010000000000000002"},
		},
		ESIM: &cellular.ESIMStatus{Profiles: []cellular.ESIMProfile{}},
	}
	if !isSlot2ESIMMode(snap1) {
		t.Fatal("expected Failover.SlotType[2]=1 to override sl.Type=0 and ESim2Enable=false")
	}
	if deriveCellularAvailability(snap1).slot2SIM {
		t.Fatal("expected slot2.sim_available=false when SlotType[2]=1 and 0 eSIM profiles")
	}

	// Failover.SlotType[2] = 0 wins over sl.Type = 1 and ESim2Enable = true
	snap2 := cellular.Snapshot{
		Failover: &cellular.FailoverConfig{
			ESim2Enable: true,
			SlotType:    map[int]int{1: 0, 2: 0},
		},
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 2, Type: 1, ICCID: "89010000000000000002"},
		},
		ESIM: &cellular.ESIMStatus{Profiles: []cellular.ESIMProfile{}},
	}
	if isSlot2ESIMMode(snap2) {
		t.Fatal("expected Failover.SlotType[2]=0 to override sl.Type=1 and ESim2Enable=true")
	}
	if !deriveCellularAvailability(snap2).slot2SIM {
		t.Fatal("expected slot2.sim_available=true in Physical mode with valid ICCID")
	}

	// SlotType[2] absent -> falls back to ESim2Enable
	snap3 := cellular.Snapshot{
		Failover: &cellular.FailoverConfig{ESim2Enable: true, SlotType: map[int]int{}},
		Slots:    []cellular.SIMSlotSnapshot{{Slot: 2, Type: 0}},
	}
	if !isSlot2ESIMMode(snap3) {
		t.Fatal("expected fallback to ESim2Enable=true when SlotType[2] absent")
	}

	// 2. Selective cellular fail-closed + local watchdog during router outage + empty probe body + unreadable eSIM fail-closed
	credSvc, whSvc, conn, cellCol, _, ruleStore, engine := setupEngineTestEnv(t)

	var probeHits atomic.Int32
	var probeBodyReceived string
	var actionHits atomic.Int32
	var actionBodyReceived string
	var mu sync.Mutex

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		if r.URL.Path == "/probe" {
			probeHits.Add(1)
			probeBodyReceived = string(b)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"down"}`))
		} else {
			actionHits.Add(1)
			actionBodyReceived = string(b)
			w.WriteHeader(http.StatusOK)
		}
		mu.Unlock()
	}))
	defer probeSrv.Close()

	// Outbound webhook WITH omitted body_template -> condition probe MUST send empty body "" (NOT default JSON!)
	whProbePlain, _ := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Local Probe",
		RuleID: "local_probe",
		Config: &webhooks.OutboundConfig{Method: http.MethodPost, BodyTemplate: ""},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: probeSrv.URL + "/probe"},
		},
	})
	// Outbound webhook referencing {{cellular.active_slot}} in URL -> MUST fail closed with 0 probe hits when disconnected!
	whProbeCell, _ := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Cell Template Probe",
		RuleID: "cell_probe",
		Config: &webhooks.OutboundConfig{Method: http.MethodGet},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: probeSrv.URL + "/probe?slot={{cellular.active_slot}}"},
		},
	})
	whNotify, _ := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Notify",
		RuleID: "notify_out",
		Config: &webhooks.OutboundConfig{Method: http.MethodPost},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: probeSrv.URL + "/notify"},
		},
	})
	_ = whProbePlain

	// Router is DISCONNECTED!
	// (a) Local-only watchdog rule -> MUST run during router outage with zeroed cellular metadata, and probe sends empty body!
	rLocal, err := ruleStore.SaveRule("", Rule{
		Name:           "Local Outage Watchdog",
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetEveryMinute,
		Expression:     `on_device_request_status.local_probe ne 200`,
		Actions:        []ActionConfig{{Type: "webhook", WebhookIDs: []string{whNotify.ID}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.EvaluateScheduled(context.Background(), rLocal.ID, "* * * * *", time.Now().UTC())
	if probeHits.Load() != 1 || actionHits.Load() != 1 {
		t.Fatalf("expected local watchdog to run during router outage: probes=%d actions=%d", probeHits.Load(), actionHits.Load())
	}
	mu.Lock()
	gotProbeBody := probeBodyReceived
	gotActionBody := actionBodyReceived
	mu.Unlock()
	if gotProbeBody != "" {
		t.Fatalf("expected empty probe body when body_template omitted, got %q", gotProbeBody)
	}
	if !strings.Contains(gotActionBody, `"event":"schedule_triggered"`) || !strings.Contains(gotActionBody, `"active_slot":0`) {
		t.Fatalf("expected schedule_triggered default body with zeroed cellular metadata, got %s", gotActionBody)
	}

	// (b) Rule whose referenced active-probe Outbound Webhook uses {{cellular.*}} -> MUST fail closed with 0 probe hits!
	_ = whProbeCell
	rCellProbe, err := ruleStore.SaveRule("", Rule{
		Name:           "Cellular Probe Rule",
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetEveryMinute,
		Expression:     `on_device_request_status.cell_probe eq 200`,
		Actions:        []ActionConfig{{Type: "webhook", WebhookIDs: []string{whNotify.ID}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeProbes := probeHits.Load()
	engine.EvaluateScheduled(context.Background(), rCellProbe.ID, "* * * * *", time.Now().UTC())
	if probeHits.Load() != beforeProbes {
		t.Fatalf("expected 0 probe hits when cellular snapshot unavailable for {{cellular.*}} probe template")
	}

	// (c) Unreadable eSIM inventory (err_code 20002057 in Physical mode) -> fails closed as esim_status_unavailable!
	mh, mp := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "===PROFILE_INFO===") {
			return "===PROFILE_INFO===\n{\"result\":{\"err_code\":20002057,\"err_msg\":\"Curl request failed\"}}\n===LPA_INFO2===\n", 0
		}
		if strings.Contains(cmd, "===MODEM_STATUS===") {
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"iccid1\",\"status\":7,\"type\":0,\"technology\":5}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"}]}\n===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"esim2_enable\":false,\"current_sim\":1,\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":0}]}}\n", 0
		}
		return "{}", 0
	})
	mCred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "PhysicalRouter",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: mh, Port: mp, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: mCred.ID, Enabled: true}})
	cellCol.Invalidate()

	rESIM, err := ruleStore.SaveRule("", Rule{
		Name:           "ESIM Check",
		Enabled:        true,
		Kind:           dsl.KindSchedule,
		SchedulePreset: PresetEveryMinute,
		Expression:     `not cellular.esim.available`,
		Actions:        []ActionConfig{{Type: "webhook", WebhookIDs: []string{whNotify.ID}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeActions := actionHits.Load()
	engine.EvaluateScheduled(context.Background(), rESIM.ID, "* * * * *", time.Now().UTC())
	if actionHits.Load() != beforeActions {
		t.Fatal("expected unreadable eSIM rule to fail closed without firing actions")
	}
	esimLogs, _ := ruleStore.ListAuditLogsFiltered(AuditFilter{RuleID: rESIM.ID})
	if len(esimLogs) == 0 || esimLogs[0].ErrorCode != "esim_status_unavailable" {
		t.Fatalf("expected esim_status_unavailable audit entry, got %+v", esimLogs)
	}

	// (d) Connected -> polled -> disconnected -> local watchdog MUST emit zeroed cellular metadata, NOT stale pre-outage slot/RAT! (astra-B4 / gemini-B1 / I-4)
	if snapNow := cellCol.CurrentSnapshot(24); !snapNow.Available || snapNow.CurrentSimSlot != 1 {
		t.Fatalf("precondition failed: expected cached snapshot with slot 1 before disconnect, got %+v", snapNow)
	}
	if _, err := conn.SetEndpoints(context.Background(), nil); err != nil {
		t.Fatalf("disconnect endpoints: %v", err)
	}
	mu.Lock()
	actionBodyReceived = ""
	mu.Unlock()
	engine.EvaluateScheduled(context.Background(), rLocal.ID, "* * * * *", time.Now().UTC())
	mu.Lock()
	afterDisconnectBody := actionBodyReceived
	mu.Unlock()
	if !strings.Contains(afterDisconnectBody, `"active_slot":0`) || !strings.Contains(afterDisconnectBody, `"rat":""`) {
		t.Fatalf("expected zeroed cellular metadata after disconnect, got %s", afterDisconnectBody)
	}
	// Immediately after the same disconnect (while previous cached snapshot is <5s old!),
	// cellular-dependent rule MUST still fail closed with 0 probe hits and a NEW cellular_snapshot_unavailable row! (astra-R2-B1 / I-25 / deepseek-N7)
	beforeDisconnLogs, _ := ruleStore.ListAuditLogsFiltered(AuditFilter{RuleID: rCellProbe.ID})
	beforeDisconnCellProbes := probeHits.Load()
	engine.EvaluateScheduled(context.Background(), rCellProbe.ID, "* * * * *", time.Now().UTC())
	if probeHits.Load() != beforeDisconnCellProbes {
		t.Fatalf("disconnected cellular-dependent rule performed %d local probes, want 0", probeHits.Load()-beforeDisconnCellProbes)
	}
	cellFailLogs, _ := ruleStore.ListAuditLogsFiltered(AuditFilter{RuleID: rCellProbe.ID})
	if len(cellFailLogs) != len(beforeDisconnLogs)+1 || cellFailLogs[0].ErrorCode != "cellular_snapshot_unavailable" {
		t.Fatalf("expected 1 new cellular_snapshot_unavailable row after disconnect (before=%d after=%d), got %+v", len(beforeDisconnLogs), len(cellFailLogs), cellFailLogs)
	}

	// (e) Out-of-band switch from Built-In eSIM mode -> Physical mode must immediately fail closed within 30s (gemini-N1 / I-16)
	var physicalMode atomic.Bool
	mh2, mp2 := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "===PROFILE_INFO===") {
			if physicalMode.Load() {
				return "===PROFILE_INFO===\n{\"result\":{\"err_code\":20002057,\"err_msg\":\"Curl request failed\"}}\n===LPA_INFO2===\n", 0
			}
			return "===PROFILE_INFO===\n{\"result\":{\"err_code\":0,\"eid\":\"890001\",\"profile_list\":[{\"name\":\"Travel\",\"iccid\":\"8985201\",\"state\":1,\"enabled\":true}]}}\n===LPA_INFO2===\n", 0
		}
		if strings.Contains(cmd, "===MODEM_STATUS===") {
			if physicalMode.Load() {
				return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"iccid1\",\"status\":7,\"type\":0,\"technology\":5}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"}]}\n===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"esim2_enable\":false,\"current_sim\":1,\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":0}]}}\n", 0
			}
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"iccid1\",\"status\":7,\"type\":0,\"technology\":5}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"}]}\n===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"esim2_enable\":true,\"current_sim\":1,\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":1}]}}\n", 0
		}
		return "{}", 0
	})
	mCred2, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "ESIMSwitchRouter",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: mh2, Port: mp2, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: mCred2.ID, Enabled: true}})
	cellCol.Invalidate()
	// Prime fresh eSIM profile cache while in Built-In eSIM mode
	if _, err := cellCol.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := cellCol.RefreshESIM(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Now switch router to Physical mode out-of-band and run PollFast
	physicalMode.Store(true)
	if _, err := cellCol.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	beforeSwitchActions := actionHits.Load()
	engine.EvaluateScheduled(context.Background(), rESIM.ID, "* * * * *", time.Now().UTC())
	if actionHits.Load() != beforeSwitchActions {
		t.Fatal("expected out-of-band switch to Physical mode to fail closed immediately instead of using cached eSIM")
	}
	esimLogs2, _ := ruleStore.ListAuditLogsFiltered(AuditFilter{RuleID: rESIM.ID})
	if len(esimLogs2) < 2 || esimLogs2[0].ErrorCode != "esim_status_unavailable" {
		t.Fatalf("expected second esim_status_unavailable audit entry after out-of-band switch, got %+v", esimLogs2)
	}
}

func TestShellRunnerChildProcessE2BIGBoundsForWebhookAndSMSLargeCaptures(t *testing.T) {
	runner := NewShellRunner(nil, nil)

	// 1. Inbound Webhook child-process test: >10 KiB Content-Type + near-8 KiB query + 64 KiB body + large captures
	bigCapture := strings.Repeat("C", 64*1024)
	whEV := EventValues{
		TriggerType:        TriggerTypeInboundWebhook,
		WebhookRuleID:      "ha_hook",
		WebhookName:        "Home Assistant",
		WebhookMethod:      "POST",
		WebhookContentType: "application/" + strings.Repeat("x", 12*1024),
		WebhookQuery:       "q=" + strings.Repeat("y", 8000),
		WebhookBody:        "hello\x00world-" + strings.Repeat("b", 60*1024),
		CellularActiveSlot: 1,
		CellularRAT:        "NR5G-SA",
		Captures:           []string{bigCapture, bigCapture},
	}

	// Verify script spawns a real external child binary (/bin/echo / /usr/bin/env) without E2BIG,
	// and verify bounds on WEBHOOK_CONTENT_TYPE (<= 512) and AUTOMATION_EVENT_JSON (<= 96 KiB)
	scriptWH := `
/bin/echo child-ok >/dev/null
[ "${#WEBHOOK_CONTENT_TYPE}" -le 512 ] || exit 11
[ "${#AUTOMATION_EVENT_JSON}" -le 98304 ] || exit 12
[ "$AUTOMATION_TRIGGER_TYPE" = "inbound_webhook" ] || exit 13
[ "$WEBHOOK_RULE_ID" = "ha_hook" ] || exit 14
`
	resWH := runner.Run(context.Background(), TargetContainer, "sh", "", scriptWH, 5, whEV)
	if resWH.Status != "success" || resWH.ExitCode != 0 {
		t.Fatalf("webhook child-process shell E2BIG/bounds test failed: %+v", resWH)
	}

	// 2. Inbound SMS matching a 64 KiB active-probe body via (.+) -> BOTH SMS_EVENT_JSON and AUTOMATION_EVENT_JSON <= 96 KiB!
	smsEV := EventValues{
		TriggerType:        TriggerTypeInboundSMS,
		SMSID:              "sms-big-cap",
		SMSSlot:            1,
		SMSSender:          "+15550100123",
		SMSBody:            "trigger with quotes \"\" and " + strings.Repeat("s", 10*1024),
		CellularActiveSlot: 1,
		CellularRAT:        "LTE",
		Captures:           []string{bigCapture, bigCapture}, // two 64 KiB captures = 128 KiB+ if unbounded!
	}
	scriptSMS := `
/bin/echo child-ok >/dev/null
[ "${#AUTOMATION_EVENT_JSON}" -le 98304 ] || exit 21
[ "${#SMS_EVENT_JSON}" -le 98304 ] || exit 22
[ "$SMS_MATCH_1" = "$MATCH_1" ] || exit 23
printf '%s' "$SMS_EVENT_JSON" | grep -q '"event_truncated":true' || exit 24
printf '%s' "$AUTOMATION_EVENT_JSON" | grep -q '"event_truncated":true' || exit 25
`
	resSMS := runner.Run(context.Background(), TargetContainer, "sh", "", scriptSMS, 5, smsEV)
	if resSMS.Status != "success" || resSMS.ExitCode != 0 {
		t.Fatalf("sms large-capture child-process shell E2BIG/bounds test failed: %+v", resSMS)
	}
}

func TestHTTPWiringOverviewPrecedenceDryRunAndMaxHeaderBytes431(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "http-wiring-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	ruleStore := NewStore(sqlDB)
	whSvc.SetRefLookup(ruleStore)
	smsStore := sms.NewStore(sqlDB)
	runner := NewShellRunner(nil, credSvc)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, nil, nil, nil, runner, broker, red, logger)
	cronSched := NewCronScheduler(ruleStore, engine, broker, logger)
	ruleHandler := NewHandler(ruleStore, engine, whSvc, cronSched)
	whHandler := webhooks.NewHandler(whSvc, red)
	whSvc.SetOnInboundTrigger(engine.OnInboundWebhook)

	authMgr, err := auth.NewManager(sqlDB, vault, "", true, false, broker, red, logger)
	if err != nil {
		t.Fatal(err)
	}
	rootHandler, err := server.New(server.Handlers{
		Auth:                  authMgr,
		Broker:                broker,
		InboundWebhookHandler: whHandler.HandleInboundTrigger,
		RegisterAPI: func(apiMux *http.ServeMux) {
			whHandler.Register(apiMux)
			ruleHandler.Register(apiMux)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Real http.Server with MaxHeaderBytes = 64 << 10!
	ts := httptest.NewUnstartedServer(rootHandler)
	ts.Config.MaxHeaderBytes = 64 << 10
	ts.Start()
	defer ts.Close()

	doJSON := func(method, path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Create outbound & inbound webhooks
	outWH, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:    "Wan Check",
		RuleID:  "wan_check",
		Config:  &webhooks.OutboundConfig{Method: http.MethodGet},
		Secrets: &webhooks.OutboundSecretsInput{URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "http://127.0.0.1:1/never-called"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	inWH, err := whSvc.CreateInbound(webhooks.InboundSaveRequest{
		Name:   "Home Assistant",
		RuleID: "home_assistant",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. POST /api/rules/parse checks BOTH dnf and expression branches with live OutboundRuleIDs and context
	respParseDNF := doJSON(http.MethodPost, "/api/rules/parse", `{
		"kind":"schedule",
		"dnf":{"groups":[{"leaves":[{"field":"on_router_request_status.unknown_wh","operator":"eq","value":200}]}]}
	}`)
	var pRes dsl.ParseResponse
	_ = json.NewDecoder(respParseDNF.Body).Decode(&pRes)
	_ = respParseDNF.Body.Close()
	if pRes.Valid {
		t.Fatalf("expected DNF parse to reject unknown outbound rule_id, got %+v", pRes)
	}

	respParseOK := doJSON(http.MethodPost, "/api/rules/parse", `{
		"kind":"schedule",
		"dnf":{"groups":[{"leaves":[{"field":"on_router_request_status.wan_check","operator":"in","negated":true,"value":[200,204]}]}]}
	}`)
	pRes = dsl.ParseResponse{}
	_ = json.NewDecoder(respParseOK.Body).Decode(&pRes)
	_ = respParseOK.Body.Close()
	if !pRes.Valid || !strings.Contains(pRes.NormalizedExpression, "not in") {
		t.Fatalf("expected valid DNF parse with wan_check, got %+v", pRes)
	}

	// 2. Reject same_as_incoming send_sms outside inbound_sms
	respBadSlot := doJSON(http.MethodPost, "/api/rules", `{
		"name":"Bad Schedule SMS",
		"enabled":true,
		"kind":"schedule",
		"schedule_preset":"hourly",
		"expression":"true",
		"actions":[{"type":"send_sms","recipient":"+15550109999","slot_mode":"same_as_incoming","template":"hi"}]
	}`)
	_ = respBadSlot.Body.Close()
	if respBadSlot.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting same_as_incoming in Scheduled rule, got %d", respBadSlot.StatusCode)
	}

	// 3. Explicit rate_limit_count=0 preserved on Scheduled rule across create & unrelated edit
	respCreateSched := doJSON(http.MethodPost, "/api/rules", `{
		"name":"Monitor WAN",
		"enabled":true,
		"kind":"schedule",
		"schedule_preset":"every_minute",
		"expression":"on_router_request_status.wan_check ne 200",
		"rate_limit_count":0,
		"actions":[{"type":"webhook","webhook_ids":["`+outWH.ID+`"]}]
	}`)
	var createdSched Rule
	_ = json.NewDecoder(respCreateSched.Body).Decode(&createdSched)
	_ = respCreateSched.Body.Close()
	if respCreateSched.StatusCode != http.StatusCreated || createdSched.RateLimitCount != 0 {
		t.Fatalf("create scheduled rule failed: code=%d rule=%+v", respCreateSched.StatusCode, createdSched)
	}

	// 4. Dry-Run with simulated probe vs omitted probe (zero live HTTP requests!)
	respDry := doJSON(http.MethodPost, "/api/rules/dry-run", `{
		"kind":"schedule",
		"expression":"on_router_request_status.wan_check ne 200",
		"simulated_probes":{"router:wan_check":{"status_code":503,"body":"down"}},
		"actions":[{"type":"webhook","webhook_ids":["`+outWH.ID+`"]}]
	}`)
	var dryRes DryRunResponse
	_ = json.NewDecoder(respDry.Body).Decode(&dryRes)
	_ = respDry.Body.Close()
	if !dryRes.Valid || !dryRes.Matched || len(dryRes.ActionPreviews) != 1 || dryRes.ActionPreviews[0].Webhooks[0].URLPreview == "" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}

	// 5. Real http.Server > 68 KiB headers to /api/webhooks/inbound/{rule_id} -> HTTP 431 with ZERO rule evaluations!
	// Test both a fresh connection (> 68 KiB, hitting MaxHeaderBytes + 4 KiB slop) and a keep-alive connection (> 72 KiB, accounting for idle Peek(4) buffering).
	if _, err := ruleStore.SaveRule("", Rule{
		Name:             "HA Inbound",
		Enabled:          true,
		Kind:             dsl.KindTrigger,
		TriggerSource:    dsl.TriggerSourceInboundWebhook,
		InboundWebhookID: inWH.ID,
		Expression:       "true",
		Actions:          []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo ok"}},
	}); err != nil {
		t.Fatal(err)
	}
	freshClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	req431Fresh, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/webhooks/inbound/home_assistant", strings.NewReader(`{}`))
	req431Fresh.Header.Set("Authorization", "Bearer "+inWH.Token)
	for i := 0; i < 71; i++ {
		req431Fresh.Header.Add("X-Huge-"+strings.Repeat("H", 4), strings.Repeat("V", 1000))
	}
	resp431Fresh, err := freshClient.Do(req431Fresh)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp431Fresh.Body.Close()
	if resp431Fresh.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("expected HTTP 431 for >68 KiB inbound headers on fresh conn, got %d", resp431Fresh.StatusCode)
	}

	// Warm up a dedicated keep-alive client so the >72 KiB request genuinely reuses an idle keep-alive connection.
	kaClient := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1}}
	warmupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/webhooks/inbound/home_assistant", strings.NewReader(`{}`))
	warmupResp, err := kaClient.Do(warmupReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, warmupResp.Body)
	_ = warmupResp.Body.Close()

	req431KeepAlive, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/webhooks/inbound/home_assistant", strings.NewReader(`{}`))
	req431KeepAlive.Header.Set("Authorization", "Bearer "+inWH.Token)
	for i := 0; i < 80; i++ {
		req431KeepAlive.Header.Add("X-Huge-"+strings.Repeat("H", 4), strings.Repeat("V", 1000))
	}
	resp431KA, err := kaClient.Do(req431KeepAlive)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp431KA.Body.Close()
	if resp431KA.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("expected HTTP 431 for >72 KiB inbound headers on reused keep-alive conn, got %d", resp431KA.StatusCode)
	}
	time.Sleep(50 * time.Millisecond)
	inLogs, _ := ruleStore.ListAuditLogsFiltered(AuditFilter{TriggerType: TriggerTypeInboundWebhook})
	if len(inLogs) != 0 {
		t.Fatalf("expected 0 rule evaluations after HTTP 431 rejection, got %+v", inLogs)
	}

	// 6. Overview execution_id grouping & exact precedence:
	//    - Migrated two-action legacy fixture (legacy:r1:sms1: success + failed) -> total +1, failed +1
	//    - Standalone switch_sim skipped_target_unregistered -> total +1, skipped +1
	//    - Scheduler skipped_overlap -> total +1, skipped +1
	//    - Mixed success + skipped run -> total +1, success +1
	//    - manual_control -> excluded!
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	seedAudit := []AuditEntry{
		{ExecutionID: "legacy:r1:sms1", TriggerType: TriggerTypeInboundSMS, SMSID: "sms1", RuleID: "r1", RuleName: "Legacy", ActionIndex: 0, ActionType: "webhook", Status: "success", CreatedAt: nowStr},
		{ExecutionID: "legacy:r1:sms1", TriggerType: TriggerTypeInboundSMS, SMSID: "sms1", RuleID: "r1", RuleName: "Legacy", ActionIndex: 1, ActionType: "switch_sim", Status: "failed", CreatedAt: nowStr},
		{ExecutionID: "exec-skip-unreg", TriggerType: TriggerTypeInboundSMS, SMSID: "sms2", RuleID: "r1", RuleName: "SkipUnreg", ActionIndex: 0, ActionType: "switch_sim", Status: "skipped", ErrorCode: "skipped_target_unregistered", CreatedAt: nowStr},
		{ExecutionID: "exec-skip-overlap", TriggerType: TriggerTypeSchedule, RuleID: "r2", RuleName: "Overlap", ActionIndex: -1, ActionType: "schedule", Status: "skipped", ErrorCode: "skipped_overlap", CreatedAt: nowStr},
		{ExecutionID: "exec-mixed-ok", TriggerType: TriggerTypeSchedule, RuleID: "r2", RuleName: "MixedOK", ActionIndex: 0, ActionType: "webhook", Status: "success", CreatedAt: nowStr},
		{ExecutionID: "exec-mixed-ok", TriggerType: TriggerTypeSchedule, RuleID: "r2", RuleName: "MixedOK", ActionIndex: 1, ActionType: "switch_sim", Status: "skipped", ErrorCode: "skipped_target_unregistered", CreatedAt: nowStr},
		{ExecutionID: "exec-manual", TriggerType: TriggerTypeManualControl, RuleName: "manual_control", ActionIndex: 0, ActionType: "manual_switch", Status: "success", CreatedAt: nowStr},
	}
	for _, a := range seedAudit {
		if err := ruleStore.InsertAudit(a); err != nil {
			t.Fatal(err)
		}
	}

	respOv := doJSON(http.MethodGet, "/api/automation/overview", "")
	var ov struct {
		Executions24h ExecutionStats `json:"executions_24h"`
	}
	_ = json.NewDecoder(respOv.Body).Decode(&ov)
	_ = respOv.Body.Close()
	st := ov.Executions24h
	if st.Total != 4 || st.Failed != 1 || st.Success != 1 || st.Skipped != 2 || st.RateLimited != 0 ||
		st.Total != st.Success+st.Failed+st.RateLimited+st.Skipped {
		t.Fatalf("unexpected overview executions_24h: %+v (want total=4 failed=1 success=1 skipped=2 rate_limited=0)", st)
	}
}

func TestConcurrentWebhookDeleteRenameVsRuleSaveAndDBErrorFailClosed(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "concurrent-ref-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	redactor := redact.NewRedactor()
	broker := events.NewBroker()
	authMgr, err := auth.NewManager(sqlDB, vault, "", true, false, broker, redactor, nil)
	if err != nil {
		t.Fatal(err)
	}
	credSvc := credentials.NewService(sqlDB, vault, redactor)
	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, redactor)
	whSvc.SetRefLookup(ruleStore)
	whHandler := webhooks.NewHandler(whSvc, redactor)
	engine := NewEngine(ruleStore, sms.NewStore(sqlDB), credSvc, whSvc, nil, nil, nil, NewShellRunner(nil, credSvc), broker, redactor, nil)
	ruleHandler := NewHandler(ruleStore, engine, whSvc, nil)

	sharedMu := &sync.Mutex{}
	credSvc.SetMutationLock(sharedMu)
	whSvc.SetMutationLock(sharedMu)
	ruleHandler.SetMutationLock(sharedMu)

	h, err := server.New(server.Handlers{
		Auth:   authMgr,
		Broker: broker,
		RegisterAPI: func(apiMux *http.ServeMux) {
			whHandler.Register(apiMux)
			ruleHandler.Register(apiMux)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	// 1. Concurrent outbound webhook delete vs rule save referencing it: NEVER allow both to succeed (astra-B8 / I-8)
	for iter := 0; iter < 12; iter++ {
		rid := "race_out_" + strings.Repeat("a", iter+1)
		outWH, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
			Name:   "Race Out " + rid,
			RuleID: rid,
			Config: &webhooks.OutboundConfig{Method: http.MethodGet},
			Secrets: &webhooks.OutboundSecretsInput{
				URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "https://example.invalid/r"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var createCode, delCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			body := `{"name":"Rule ` + rid + `","enabled":true,"kind":"schedule","schedule_preset":"every_minute","expression":"on_device_request_status.` + rid + ` eq 200","actions":[{"type":"webhook","webhook_ids":["` + outWH.ID + `"]}]}`
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				createCode = resp.StatusCode
				_ = resp.Body.Close()
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/automation/webhooks/outbound/"+outWH.ID, nil)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				delCode = resp.StatusCode
				_ = resp.Body.Close()
			}
		}()
		close(start)
		wg.Wait()

		if createCode == http.StatusCreated && delCode == http.StatusOK {
			t.Fatalf("iter %d: dangling reference race! Both rule create (201) and webhook delete (200) succeeded", iter)
		}
		if createCode == http.StatusCreated {
			if _, err := whSvc.GetOutbound(outWH.ID); err != nil {
				t.Fatalf("iter %d: rule created but referenced webhook disappeared: %v", iter, err)
			}
		}
	}

	// 2. Concurrent outbound rule_id rename vs rule save referencing old rule_id in expression: NEVER leave dangling expr ref
	for iter := 0; iter < 12; iter++ {
		oldRID := "ren_old_" + strings.Repeat("b", iter+1)
		newRID := "ren_new_" + strings.Repeat("b", iter+1)
		outWH, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
			Name:   "Rename Out " + oldRID,
			RuleID: oldRID,
			Config: &webhooks.OutboundConfig{Method: http.MethodGet},
			Secrets: &webhooks.OutboundSecretsInput{
				URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "https://example.invalid/ren"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var createCode, renameCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			body := `{"name":"ExprRule ` + oldRID + `","enabled":true,"kind":"schedule","schedule_preset":"every_minute","expression":"on_device_request_status.` + oldRID + ` eq 200","actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]}`
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				createCode = resp.StatusCode
				_ = resp.Body.Close()
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			body := `{"name":"Rename Out ` + oldRID + `","rule_id":"` + newRID + `","config":{"method":"GET"}}`
			req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/automation/webhooks/outbound/"+outWH.ID, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				renameCode = resp.StatusCode
				_ = resp.Body.Close()
			}
		}()
		close(start)
		wg.Wait()

		if createCode == http.StatusCreated && renameCode == http.StatusOK {
			t.Fatalf("iter %d: dangling expression ref race! Both rule create (201) and rule_id rename (200) succeeded", iter)
		}
	}

	// 3. Concurrent scheduled rule saves must never lose an enabled schedule via out-of-order Reload() (astra-R2-B4 / I-28)
	cronSched := NewCronScheduler(ruleStore, engine, broker, nil)
	ruleHandler.cronSched = cronSched
	var cronWG sync.WaitGroup
	savedIDs := make([]string, 10)
	for i := 0; i < 10; i++ {
		cronWG.Add(1)
		go func(idx int) {
			defer cronWG.Done()
			body := `{"name":"ConcSched-` + strings.Repeat("s", idx+1) + `","enabled":true,"kind":"schedule","schedule_preset":"every_minute","expression":"true","actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]}`
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("concurrent schedule create %d: %v", idx, err)
				return
			}
			var saved Rule
			_ = json.NewDecoder(resp.Body).Decode(&saved)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusCreated || saved.ID == "" {
				t.Errorf("concurrent schedule create %d: code=%d", idx, resp.StatusCode)
				return
			}
			savedIDs[idx] = saved.ID
		}(i)
	}
	cronWG.Wait()
	for i, id := range savedIDs {
		if id == "" {
			t.Fatalf("concurrent schedule %d did not save", i)
		}
		if _, ok := cronSched.NextRunFor(id); !ok {
			t.Fatalf("concurrently saved enabled schedule %s missing from CronScheduler after Reload", id)
		}
	}

	// 4. DB error in outboundRuleIDSet / DryRun must fail closed rather than silently skipping unknown rule_id lookup (astra-N1 / astra-R2-N1 / claude-N2)
	_ = sqlDB.Close()
	reqDry, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules/dry-run", strings.NewReader(`{"kind":"schedule","expression":"on_device_request_status.nonexistent eq 0"}`))
	reqDry.Header.Set("Content-Type", "application/json")
	respDryClosed, err := http.DefaultClient.Do(reqDry)
	if err != nil {
		t.Fatal(err)
	}
	var drClosed DryRunResponse
	if err := json.NewDecoder(respDryClosed.Body).Decode(&drClosed); err != nil {
		t.Fatal(err)
	}
	_ = respDryClosed.Body.Close()
	if drClosed.Valid || drClosed.Diagnostic == nil {
		t.Fatalf("expected closed-DB dry-run to fail closed (Valid=false + diagnostic), got %+v", drClosed)
	}

	reqParse, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules/parse", strings.NewReader(`{"kind":"schedule","expression":"on_device_request_status.nonexistent eq 200"}`))
	reqParse.Header.Set("Content-Type", "application/json")
	respParse, err := http.DefaultClient.Do(reqParse)
	if err != nil {
		t.Fatal(err)
	}
	_ = respParse.Body.Close()
	if respParse.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when outbound rule_id lookup fails on closed DB, got %d", respParse.StatusCode)
	}
}

func TestBooleanComparisonComputedOperandsDryRunCaptures(t *testing.T) {
	_, hooks, _, _, _, store, engine := setupEngineTestEnv(t)
	if _, err := hooks.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Probe",
		RuleID: "probe",
		Config: &webhooks.OutboundConfig{Method: http.MethodGet},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "http://example.invalid/probe"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	NewHandler(store, engine, hooks, nil).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, atom := range []string{"sms.body", "on_device_request_body.probe"} {
		for _, rhs := range []string{"false", "(false or false)", "(sms.slot eq 2)"} {
			expr := `(not (` + atom + ` matches "(OK)")) eq ` + rhs
			body, err := json.Marshal(DryRunRequest{
				Kind:            dsl.KindTrigger,
				TriggerSource:   dsl.TriggerSourceInboundSMS,
				Expression:      expr,
				Sample:          &DryRunSample{Slot: 1, Body: "OK"},
				SimulatedProbes: map[string]DryRunSimulatedProbe{"device:probe": {StatusCode: 200, Body: "OK"}},
				Actions: []ActionConfig{{
					Type:      "send_sms",
					Recipient: "12345",
					SlotMode:  "same_as_incoming",
					Template:  "capture={{regex.1}}",
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.Post(srv.URL+"/api/rules/dry-run", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var result DryRunResponse
			decErr := json.NewDecoder(resp.Body).Decode(&result)
			_ = resp.Body.Close()
			if decErr != nil {
				t.Fatal(decErr)
			}
			if !result.Valid || !result.Matched || len(result.ActionPreviews) != 1 {
				t.Fatalf("%s: unexpected dry-run result %+v", expr, result)
			}
			if got := result.ActionPreviews[0].BodyPreview; got != "capture=OK" {
				t.Fatalf("%s: BodyPreview=%q want capture=OK (captures=%q)", expr, got, result.Captures)
			}
		}
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHTTPFieldConstraintsLegacyValidityWebhookRefsAndWarningDedup(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "field-constraints-http-test")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	var logBuf syncLogBuffer
	logger := redact.NewLogger(&logBuf, "warn", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	ruleStore := NewStore(sqlDB)
	whSvc.SetRefLookup(ruleStore)
	smsStore := sms.NewStore(sqlDB)
	runner := NewShellRunner(nil, credSvc)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, nil, nil, nil, runner, broker, red, logger)
	ruleHandler := NewHandler(ruleStore, engine, whSvc, nil)
	whHandler := webhooks.NewHandler(whSvc, red)

	sharedMu := &sync.Mutex{}
	credSvc.SetMutationLock(sharedMu)
	whSvc.SetMutationLock(sharedMu)
	ruleHandler.SetMutationLock(sharedMu)

	authMgr, err := auth.NewManager(sqlDB, vault, "", true, false, broker, red, logger)
	if err != nil {
		t.Fatal(err)
	}
	rootHandler, err := server.New(server.Handlers{
		Auth:   authMgr,
		Broker: broker,
		RegisterAPI: func(apiMux *http.ServeMux) {
			whHandler.Register(apiMux)
			ruleHandler.Register(apiMux)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(rootHandler)
	defer ts.Close()

	doJSON := func(method, path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	whWan, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "WAN Check",
		RuleID: "wan_check",
		Config: &webhooks.OutboundConfig{Method: http.MethodGet},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "http://127.0.0.1:1/wan"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	whUnused, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Unreferenced Probe",
		RuleID: "unreferenced_probe",
		Config: &webhooks.OutboundConfig{Method: http.MethodGet},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "http://127.0.0.1:1/unused"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. POST /api/rules/parse rejects invalid expressions and raw-JSON tampered DNF payloads (including 1.0000000000000001)
	for _, body := range []string{
		`{"kind":"trigger","trigger_source":"inbound_sms","expression":"cellular.active_slot ne 1"}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","expression":"(cellular.active_slot eq 1) eq false"}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","dnf":{"groups":[{"leaves":[{"field":"sms.slot","operator":"eq","value":1.0000000000000001}]}]}}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","dnf":{"groups":[{"leaves":[{"field":"sms.slot","operator":"eq","value":1.5}]}]}}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","dnf":{"groups":[{"leaves":[{"field":" cellular.active_slot ","operator":"eq","value":1}]}]}}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","dnf":{"groups":[{"leaves":[{"field":"sms.length","operator":"eq","value":9007199254740993}]}]}}`,
		`{"kind":"trigger","trigger_source":"inbound_sms","dnf":{"match_all":true,"groups":[{"leaves":[{"field":"sms.slot","operator":"eq","value":1}]}]}}`,
	} {
		resp := doJSON(http.MethodPost, "/api/rules/parse", body)
		var pr dsl.ParseResponse
		_ = json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || pr.Valid || pr.Diagnostic == nil {
			t.Fatalf("expected parse rejection for %s, got code=%d resp=%+v", body, resp.StatusCode, pr)
		}
	}

	// Raw-mode parse of 64-bit integer outside JS safe range succeeds with IsDNF=false
	{
		resp := doJSON(http.MethodPost, "/api/rules/parse", `{"kind":"trigger","trigger_source":"inbound_sms","expression":"sms.length eq 9007199254740993"}`)
		var pr dsl.ParseResponse
		_ = json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !pr.Valid || pr.IsDNF {
			t.Fatalf("expected valid raw-only response for JS-unsafe int64, got %+v", pr)
		}
	}

	// 2. POST /api/rules and PUT /api/rules/{id} return HTTP 400 on field constraint violations
	respCreateBad := doJSON(http.MethodPost, "/api/rules", `{
		"name":"Bad Operator Rule",
		"enabled":true,
		"kind":"trigger",
		"trigger_source":"inbound_sms",
		"expression":"cellular.active_slot ne 1",
		"actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]
	}`)
	var rvErr RuleValidationError
	_ = json.NewDecoder(respCreateBad.Body).Decode(&rvErr)
	_ = respCreateBad.Body.Close()
	if respCreateBad.StatusCode != http.StatusBadRequest || rvErr.Diagnostic == nil {
		t.Fatalf("expected 400 with diagnostic on POST /api/rules, got %d %+v", respCreateBad.StatusCode, rvErr)
	}

	respCreateGood := doJSON(http.MethodPost, "/api/rules", `{
		"name":"Good SMS Rule",
		"enabled":true,
		"kind":"trigger",
		"trigger_source":"inbound_sms",
		"expression":"sms.body not contains \"spam\" and sms.body contains \"on_router_request_status.unreferenced_probe\"",
		"actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]
	}`)
	var goodRule Rule
	_ = json.NewDecoder(respCreateGood.Body).Decode(&goodRule)
	_ = respCreateGood.Body.Close()
	if respCreateGood.StatusCode != http.StatusCreated || !goodRule.ExpressionValid {
		t.Fatalf("expected 201 with ExpressionValid=true, got %d %+v", respCreateGood.StatusCode, goodRule)
	}

	respUpdateBad := doJSON(http.MethodPut, "/api/rules/"+goodRule.ID, `{
		"name":"Good SMS Rule",
		"enabled":true,
		"kind":"trigger",
		"trigger_source":"inbound_sms",
		"expression":"lower(cellular.rat) eq \"lte\"",
		"actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]
	}`)
	_ = respUpdateBad.Body.Close()
	if respUpdateBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT /api/rules/{id} with forbidden transform, got %d", respUpdateBad.StatusCode)
	}

	// Quoted string containing probe-like text must NOT block deleting unreferenced_probe
	respDelUnused := doJSON(http.MethodDelete, "/api/automation/webhooks/outbound/"+whUnused.ID, "")
	_ = respDelUnused.Body.Close()
	if respDelUnused.StatusCode != http.StatusOK {
		t.Fatalf("expected quoted string literal not to block outbound delete, got %d", respDelUnused.StatusCode)
	}

	// 3. POST /api/rules/dry-run rejects disallowed expression and preserves infix-negated probe notice + result
	respDryBad := doJSON(http.MethodPost, "/api/rules/dry-run", `{
		"kind":"trigger",
		"trigger_source":"inbound_sms",
		"expression":"cellular.failover_enabled eq true"
	}`)
	var dryBad DryRunResponse
	_ = json.NewDecoder(respDryBad.Body).Decode(&dryBad)
	_ = respDryBad.Body.Close()
	if dryBad.Valid || dryBad.Diagnostic == nil {
		t.Fatalf("expected dry-run rejection for Bool eq true, got %+v", dryBad)
	}

	respDryInfix := doJSON(http.MethodPost, "/api/rules/dry-run", `{
		"kind":"schedule",
		"expression":"on_router_request_status.wan_check not in {200}"
	}`)
	var dryInfix DryRunResponse
	_ = json.NewDecoder(respDryInfix.Body).Decode(&dryInfix)
	_ = respDryInfix.Body.Close()
	if !dryInfix.Valid || !dryInfix.Matched || len(dryInfix.Trace) != 1 || !dryInfix.Trace[0].Result || dryInfix.Trace[0].Notice == "" {
		t.Fatalf("expected infix-negated probe dry-run matched=true with trace Result=true and notice, got %+v", dryInfix)
	}

	// 4. Seed a pre-existing invalid rule referencing wan_check and a synthetic secret marker
	seeded, err := ruleStore.SaveRule("", Rule{
		Name:          "Legacy Seeded Rule",
		Enabled:       true,
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceInboundSMS,
		Expression:    "on_router_request_status.wan_check ne 200",
		Actions:       []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo should_not_run"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyExpr := `on_router_request_status.wan_check ne 200 and sms.body contains "SECRET_MARKER_XYZ" and cellular.active_slot ne 1`
	if _, err := sqlDB.Exec(`UPDATE automation_rules SET expression = ? WHERE id = ?`, legacyExpr, seeded.ID); err != nil {
		t.Fatal(err)
	}

	// GET /api/rules reports expression_valid=false and non-empty expression_error
	respList := doJSON(http.MethodGet, "/api/rules", "")
	var listRes struct {
		Rules []Rule `json:"rules"`
	}
	_ = json.NewDecoder(respList.Body).Decode(&listRes)
	_ = respList.Body.Close()
	var foundSeeded *Rule
	for i := range listRes.Rules {
		if listRes.Rules[i].ID == seeded.ID {
			foundSeeded = &listRes.Rules[i]
		}
	}
	if foundSeeded == nil || foundSeeded.ExpressionValid || foundSeeded.ExpressionError == "" || foundSeeded.IsDNF {
		t.Fatalf("expected GET /api/rules to expose expression_valid=false and expression_error, got %+v", foundSeeded)
	}

	// Outbound delete & rule_id rename MUST still return 409 Conflict via lexical fallback
	respDelWan := doJSON(http.MethodDelete, "/api/automation/webhooks/outbound/"+whWan.ID, "")
	_ = respDelWan.Body.Close()
	if respDelWan.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict deleting wan_check referenced by invalid legacy rule, got %d", respDelWan.StatusCode)
	}
	respRenWan := doJSON(http.MethodPut, "/api/automation/webhooks/outbound/"+whWan.ID, `{"name":"WAN Check","rule_id":"wan_check_renamed","config":{"method":"GET"}}`)
	_ = respRenWan.Body.Close()
	if respRenWan.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict renaming wan_check referenced by invalid legacy rule, got %d", respRenWan.StatusCode)
	}

	// Engine fails closed, logs secret-free warning ONCE per (rule.ID, rule.UpdatedAt), and logs again if UpdatedAt changes
	engine.EvaluateInbound(context.Background(), sms.Message{ID: "msg-1", Slot: 1, Body: "SECRET_MARKER_XYZ"})
	engine.EvaluateInbound(context.Background(), sms.Message{ID: "msg-2", Slot: 1, Body: "SECRET_MARKER_XYZ"})
	logs1 := logBuf.String()
	if strings.Contains(logs1, "SECRET_MARKER_XYZ") || strings.Contains(logs1, foundSeeded.ExpressionError) {
		t.Fatalf("warning log leaked secret marker or diagnostic message: %s", logs1)
	}
	if cnt := strings.Count(logs1, "invalid_expression"); cnt != 1 {
		t.Fatalf("expected exactly 1 deduplicated invalid_expression warning for same UpdatedAt, got %d: %s", cnt, logs1)
	}
	if _, err := sqlDB.Exec(`UPDATE automation_rules SET updated_at = ? WHERE id = ?`, "2099-01-01T00:00:00Z", seeded.ID); err != nil {
		t.Fatal(err)
	}
	engine.EvaluateInbound(context.Background(), sms.Message{ID: "msg-3", Slot: 1, Body: "SECRET_MARKER_XYZ"})
	logs2 := logBuf.String()
	if cnt := strings.Count(logs2, "invalid_expression"); cnt != 2 {
		t.Fatalf("expected warning to re-emit once after UpdatedAt changed, got %d: %s", cnt, logs2)
	}
}
