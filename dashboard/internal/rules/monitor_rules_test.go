package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

type stubMonitorLookup struct {
	meta   map[string][2]string
	counts monitors.OverviewCounts
}

func (s *stubMonitorLookup) GetMonitorMeta(id string) (string, string, error) {
	if pair, ok := s.meta[id]; ok {
		return pair[0], pair[1], nil
	}
	return "", "", errors.New("monitor not found")
}

func (s *stubMonitorLookup) OverviewCounts() monitors.OverviewCounts {
	return s.counts
}

func TestNetworkMonitorEnginePriorityStopRateLimitSwitchSimAndWebhook(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "mon-rules-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	cfg := router.DefaultConnectorConfig(5)
	cfg.SwitchPollInterval = 20 * time.Millisecond
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	cellCol := cellular.NewCollector(conn, sched, broker, red)
	smsStore := sms.NewStore(sqlDB)
	smsSyncer := sms.NewSyncer(smsStore, conn, cellCol, broker, red, logger, 5*time.Second, 10*time.Minute)
	smsSender := sms.NewSender(smsStore, conn, cellCol, broker, red, smsSyncer)
	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	whSvc.SetRefLookup(ruleStore)
	runner := NewShellRunner(conn, credSvc)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, cellCol, smsSender, runner, broker, red, logger)

	var mu sync.Mutex
	activeSlot := 1
	vh, vp := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		mu.Lock()
		cur := activeSlot
		mu.Unlock()
		switch {
		case strings.Contains(cmd, "===MODEM_STATUS==="):
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n" +
				"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7,\"type\":0,\"technology\":5}]}\n" +
				"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"imsi\":\"001010000000001\",\"phone_number\":\"+15550101111\"},{\"slot\":2,\"imsi\":\"001010000000002\",\"phone_number\":\"+15550102222\"}]}\n" +
				"===CM_1===\n{\"cms\":[{\"slot\":" + strconv.Itoa(cur) + ",\"status\":7}]}\n" +
				"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + ",\"slot_priority\":[1,2]}}\n" +
				"===MODEM_CONFIG===\n{\"slot_feature\":{\"bcpu_p0133_v2c7c\":{\"failover\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + "}}}}\n", 0
		case strings.Contains(cmd, "set_feature_config"):
			if strings.Contains(cmd, `"current_sim":2`) {
				mu.Lock()
				activeSlot = 2
				mu.Unlock()
			}
			return `{"ok":true,"changed":true}`, 0
		case strings.Contains(cmd, "===MS==="):
			return "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(cur) + ",\"status\":7}]}\n", 0
		}
		return "{}", 0
	})
	cred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "RouterMock",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: vh, Port: vp, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: cred.ID, Enabled: true}})
	if _, err := cellCol.EnsureFresh(context.Background(), 0); err != nil {
		t.Fatal(err)
	}

	var whMu sync.Mutex
	var bodies []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		whMu.Lock()
		bodies = append(bodies, string(b))
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	whTemplated, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Switch Alert",
		RuleID: "switch_alert",
		Config: &webhooks.OutboundConfig{
			Method:       http.MethodPost,
			BodyTemplate: `{"rule":"{{monitor.rule_id}}","reason":"{{monitor.reason}}","slot":"{{cellular.active_slot}}"}`,
		},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: whSrv.URL + "/templated"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	whDefault, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Default Alert",
		RuleID: "default_alert",
		Config: &webhooks.OutboundConfig{Method: http.MethodPost},
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: whSrv.URL + "/default"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	lookup := &stubMonitorLookup{
		meta: map[string][2]string{
			"mon-1": {"wan_health", "WAN Health"},
			"mon-2": {"dns_health", "DNS Health"},
		},
		counts: monitors.OverviewCounts{
			Total:   2,
			Enabled: 2,
			Online:  1,
			Offline: 1,
		},
	}
	engine.SetMonitorLookup(lookup)
	cronSched := NewCronScheduler(ruleStore, engine, broker, logger)
	handler := NewHandler(ruleStore, engine, whSvc, cronSched)
	handler.SetMonitorLookup(lookup)
	apiMux := http.NewServeMux()
	handler.Register(apiMux)

	// Priority 1: Scoped to mon-1, stop_on_match=true, switch_sim(slot_2) then webhook(templated)
	_, err = ruleStore.SaveRule("", Rule{
		Name:                   "Failover WAN Health",
		Enabled:                true,
		Priority:               1,
		Kind:                   dsl.KindTrigger,
		TriggerSource:          dsl.TriggerSourceNetworkMonitor,
		NetworkMonitorID:       "mon-1",
		Expression:             `monitor.status eq "offline" and monitor.slot eq 1 and cellular.active_slot eq 1 and cellular.slot2.registered`,
		StopOnMatch:            true,
		RateLimitCount:         1,
		RateLimitCountSet:      true,
		RateLimitWindowSeconds: 300,
		Actions: []ActionConfig{
			{Type: "switch_sim", SwitchTarget: "slot_2"},
			{Type: "webhook", WebhookIDs: []string{whTemplated.ID}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Priority 2: Unscoped fallback webhook emitting default JSON body
	_, err = ruleStore.SaveRule("", Rule{
		Name:                   "Fallback Monitor Alert",
		Enabled:                true,
		Priority:               2,
		Kind:                   dsl.KindTrigger,
		TriggerSource:          dsl.TriggerSourceNetworkMonitor,
		NetworkMonitorID:       "",
		Expression:             `monitor.status eq "offline"`,
		StopOnMatch:            false,
		RateLimitCount:         0,
		RateLimitCountSet:      true,
		RateLimitWindowSeconds: 300,
		Actions: []ActionConfig{
			{Type: "webhook", WebhookIDs: []string{whDefault.ID}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. mon-1 offline on slot 1 matches Rule 1 -> switches to slot 2, sends webhook with cellular.active_slot=2 & monitor.* preserved, and stop_on_match halts before Rule 2.
	engine.OnNetworkMonitor(context.Background(), monitors.MonitorEvent{
		EventID:             "ev-1",
		MonitorID:           "mon-1",
		RuleID:              "wan_health",
		Name:                "WAN Health",
		Status:              monitors.StatusOffline,
		PrevStatus:          monitors.StatusOnline,
		Reason:              monitors.ReasonHTTPFailed,
		Slot:                1,
		Interface:           "rmnet_data1",
		ConsecutiveFailures: 3,
		FailedCount:         2,
		PassedCount:         0,
		LatencyMS:           5000,
		PacketLossPct:       0,
	})

	whMu.Lock()
	if len(bodies) != 1 {
		t.Fatalf("expected 1 webhook call stopped by stop_on_match, got %d (%v)", len(bodies), bodies)
	}
	if bodies[0] != `{"rule":"wan_health","reason":"http_failed","slot":"2"}` {
		t.Fatalf("expected post-switch slot=2 with preserved monitor fields, got %s", bodies[0])
	}
	whMu.Unlock()

	// 2. Second event for mon-1 hits rate limit (Rule 1 rate_limit=1), and since Rule 1 matched & stop_on_match=true... wait: verify rate_limit stops Rule 2? Let's test mon-2 which is NOT bound by Rule 1 and hits Rule 2 emitting default JSON!
	engine.OnNetworkMonitor(context.Background(), monitors.MonitorEvent{
		EventID:             "ev-2",
		MonitorID:           "mon-2",
		RuleID:              "dns_health",
		Name:                "DNS Health",
		Status:              monitors.StatusOffline,
		PrevStatus:          monitors.StatusOnline,
		Reason:              monitors.ReasonDNSFailed,
		Slot:                2,
		Interface:           "rmnet_data2",
		ConsecutiveFailures: 2,
		FailedCount:         1,
		PassedCount:         0,
		LatencyMS:           3000,
		PacketLossPct:       0,
	})
	whMu.Lock()
	if len(bodies) != 2 {
		t.Fatalf("expected mon-2 to fall through to Rule 2 default webhook, got %d (%v)", len(bodies), bodies)
	}
	var defaultPayload map[string]any
	if err := json.Unmarshal([]byte(bodies[1]), &defaultPayload); err != nil {
		t.Fatalf("expected valid default JSON webhook body, got %q: %v", bodies[1], err)
	}
	if defaultPayload["event"] != "network_monitor_event" {
		t.Fatalf("expected event=network_monitor_event, got %v", defaultPayload)
	}
	monObj, ok := defaultPayload["monitor"].(map[string]any)
	if !ok || monObj["rule_id"] != "dns_health" || monObj["reason"] != "dns_failed" {
		t.Fatalf("expected monitor fields in default payload, got %v", defaultPayload["monitor"])
	}
	whMu.Unlock()

	// 3. Re-fire mon-1 matching Rule 1 to verify rate_limited audit row
	mu.Lock()
	activeSlot = 1
	mu.Unlock()
	_, _ = cellCol.EnsureFresh(context.Background(), 0)
	engine.OnNetworkMonitor(context.Background(), monitors.MonitorEvent{
		EventID:             "ev-3",
		MonitorID:           "mon-1",
		RuleID:              "wan_health",
		Name:                "WAN Health",
		Status:              monitors.StatusOffline,
		PrevStatus:          monitors.StatusOnline,
		Reason:              monitors.ReasonHTTPFailed,
		Slot:                1,
		Interface:           "rmnet_data1",
		ConsecutiveFailures: 3,
	})

	// 4. Verify audit filter GET /api/rules/audit?trigger_type=network_monitor & trigger_ref formatting
	recAudit := httptest.NewRecorder()
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/rules/audit?trigger_type=network_monitor", nil)
	apiMux.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit filter, got %d", recAudit.Code)
	}
	var auditResp struct {
		Logs []AuditEntry `json:"logs"`
	}
	if err := json.Unmarshal(recAudit.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	var sawSwitchSuccess, sawRateLimited, sawRule2Default bool
	for _, entry := range auditResp.Logs {
		if entry.TriggerType != TriggerTypeNetworkMonitor {
			t.Fatalf("expected filtered trigger_type=network_monitor, got %q", entry.TriggerType)
		}
		if entry.TriggerRef == "wan_health:ev-1" && entry.ActionType == "switch_sim" && entry.Status == "success" {
			sawSwitchSuccess = true
		}
		if entry.TriggerRef == "wan_health:ev-3" && entry.Status == "rate_limited" {
			sawRateLimited = true
		}
		if entry.TriggerRef == "dns_health:ev-2" && entry.ActionType == "webhook" && entry.Status == "success" {
			sawRule2Default = true
		}
	}
	if !sawSwitchSuccess || !sawRateLimited || !sawRule2Default {
		t.Fatalf("missing expected audit entries: switch=%v rate_limited=%v rule2=%v logs=%+v", sawSwitchSuccess, sawRateLimited, sawRule2Default, auditResp.Logs)
	}

	// 5. Verify GET /api/automation/overview includes monitors counts
	recOv := httptest.NewRecorder()
	reqOv := httptest.NewRequest(http.MethodGet, "/api/automation/overview", nil)
	apiMux.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("expected 200 on overview, got %d", recOv.Code)
	}
	var ovResp struct {
		Monitors monitors.OverviewCounts `json:"monitors"`
	}
	if err := json.Unmarshal(recOv.Body.Bytes(), &ovResp); err != nil {
		t.Fatal(err)
	}
	if ovResp.Monitors != lookup.counts {
		t.Fatalf("expected overview monitor counts %+v, got %+v", lookup.counts, ovResp.Monitors)
	}

	// 6. Verify DryRun with monitor_sample + network_monitor_id fallback
	dry := engine.DryRun(context.Background(), DryRunRequest{
		Kind:             dsl.KindTrigger,
		TriggerSource:    dsl.TriggerSourceNetworkMonitor,
		NetworkMonitorID: "mon-1",
		Expression:       `monitor.rule_id eq "wan_health" and monitor.status eq "offline" and monitor.slot eq 1`,
		Actions: []ActionConfig{
			{Type: "webhook", WebhookIDs: []string{whTemplated.ID}},
		},
		MonitorSample: &DryRunMonitorSample{
			Status:    "offline",
			Reason:    "http_failed",
			Slot:      1,
			Interface: "rmnet_data1",
		},
	})
	if !dry.Valid || !dry.Matched || len(dry.ActionPreviews) != 1 || len(dry.ActionPreviews[0].Webhooks) != 1 {
		t.Fatalf("expected valid matched monitor dry-run, got %+v", dry)
	}
	if !strings.Contains(dry.ActionPreviews[0].Webhooks[0].BodyPreview, `"rule":"wan_health"`) {
		t.Fatalf("expected rendered {{monitor.rule_id}} in dry-run preview, got %s", dry.ActionPreviews[0].Webhooks[0].BodyPreview)
	}

	// 7. Verify POST /api/rules rejects same_as_incoming on network_monitor and rejects unknown network_monitor_id
	recSame := httptest.NewRecorder()
	reqSame := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Bad SMS Slot",
		"enabled":true,
		"kind":"trigger",
		"trigger_source":"network_monitor",
		"network_monitor_id":"mon-1",
		"expression":"monitor.status eq \"offline\"",
		"actions":[{"type":"send_sms","recipient":"+15550109999","slot_mode":"same_as_incoming","template":"hi"}]
	}`))
	apiMux.ServeHTTP(recSame, reqSame)
	if recSame.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting same_as_incoming on network_monitor rule, got %d body=%s", recSame.Code, recSame.Body.String())
	}

	recUnknownMon := httptest.NewRecorder()
	reqUnknownMon := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Missing Mon",
		"enabled":true,
		"kind":"trigger",
		"trigger_source":"network_monitor",
		"network_monitor_id":"mon-does-not-exist",
		"expression":"monitor.status eq \"offline\"",
		"actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]
	}`))
	apiMux.ServeHTTP(recUnknownMon, reqUnknownMon)
	if recUnknownMon.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unknown network_monitor_id, got %d body=%s", recUnknownMon.Code, recUnknownMon.Body.String())
	}
}

func TestNetworkMonitorShellRunnerVarsAndStoreMonitorReferences(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "mon-shell-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(5))
	runner := NewShellRunner(conn, credSvc)
	ruleStore := NewStore(sqlDB)

	ev := EventValues{
		TriggerType:                TriggerTypeNetworkMonitor,
		MonitorRuleID:              "wan_health",
		MonitorName:                "WAN 'Health' #1",
		MonitorStatus:              "offline",
		MonitorPrevStatus:          "degraded",
		MonitorReason:              "http_failed",
		MonitorSlot:                1,
		MonitorInterface:           "rmnet_data1",
		MonitorConsecutiveFailures: 3,
		MonitorFailedCount:         2,
		MonitorPassedCount:         1,
		MonitorLatencyMS:           4500,
		MonitorPacketLossPct:       25,
		CellularActiveSlot:         1,
		CellularRAT:                "NR5G-SA",
	}

	// Verify both POSIX sh (container) and fish (external_ssh) receive MONITOR_* and AUTOMATION_EVENT_JSON
	posixOutPath := filepath.Join(t.TempDir(), "posix.out")
	posixScript := `printf '%s|%s|%s|%s|%s' "$AUTOMATION_TRIGGER_TYPE" "$MONITOR_RULE_ID" "$MONITOR_NAME" "$MONITOR_INTERFACE" "$MONITOR_CONSECUTIVE_FAILURES" > ` + quotePOSIX(posixOutPath)
	resPOSIX := runner.Run(context.Background(), TargetContainer, "sh", "", posixScript, 10, ev)
	if resPOSIX.Status != "success" {
		t.Fatalf("unexpected POSIX MONITOR_* shell run failure: %+v", resPOSIX)
	}
	posixBytes, err := os.ReadFile(posixOutPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(posixBytes) != "network_monitor|wan_health|WAN 'Health' #1|rmnet_data1|3" {
		t.Fatalf("unexpected POSIX MONITOR_* shell output: %q", string(posixBytes))
	}

	var mu sync.Mutex
	var cmds []string
	h, p := startRealExecSSHServer(t, &cmds, &mu)
	// Verify BuildStdinPayload escapes MONITOR_* and AUTOMATION_EVENT_JSON for fish dialect.
	fishInterp, fishStdin, err := BuildStdinPayload("fish", ev, "printf '%s' \"$MONITOR_RULE_ID\"")
	if err != nil || fishInterp != "fish" {
		t.Fatalf("BuildStdinPayload fish failed: interp=%q err=%v", fishInterp, err)
	}
	if !strings.Contains(fishStdin, "set -gx MONITOR_RULE_ID 'wan_health'") || !strings.Contains(fishStdin, `WAN \'Health\' #1`) || !strings.Contains(fishStdin, `"monitor"`) {
		t.Fatalf("unexpected fish MONITOR_* stdin prologue:\n%s", fishStdin)
	}

	sshCred, err := credSvc.Create(credentials.SaveRequest{
		Name:       "POSIXHost",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h, Port: p, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sshOutPath := filepath.Join(t.TempDir(), "ssh.json")
	sshScript := `printf '%s' "$AUTOMATION_EVENT_JSON" > ` + quotePOSIX(sshOutPath)
	resSSH := runner.Run(context.Background(), TargetExternalSSH, "", sshCred.ID, sshScript, 10, ev)
	if resSSH.Status != "success" {
		t.Fatalf("expected external_ssh success, got %+v", resSSH)
	}
	sshJSONBytes, err := os.ReadFile(sshOutPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsedJSON map[string]any
	if err := json.Unmarshal(sshJSONBytes, &parsedJSON); err != nil {
		t.Fatalf("expected valid AUTOMATION_EVENT_JSON, got %q: %v", string(sshJSONBytes), err)
	}
	monObj, ok := parsedJSON["monitor"].(map[string]any)
	if !ok || monObj["rule_id"] != "wan_health" || monObj["interface"] != "rmnet_data1" {
		t.Fatalf("unexpected monitor object in AUTOMATION_EVENT_JSON: %v", parsedJSON)
	}

	// Verify Store.MonitorReferences across UUID binding, forward/reversed AST expr, and broken-AST lexical fallback
	rBind, err := ruleStore.SaveRule("", Rule{
		Name:             "UUID Binding",
		Enabled:          true,
		Kind:             dsl.KindTrigger,
		TriggerSource:    dsl.TriggerSourceNetworkMonitor,
		NetworkMonitorID: "mon-uuid-1",
		Expression:       `monitor.status eq "offline"`,
		Actions:          []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo ok"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rExpr, err := ruleStore.SaveRule("", Rule{
		Name:          "AST Expr",
		Enabled:       true,
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceNetworkMonitor,
		Expression:    `"alpha_mon" eq monitor.rule_id or monitor.rule_id in {"beta_mon" "gamma_mon"}`,
		Actions:       []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo ok"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rBroken, err := ruleStore.SaveRule("", Rule{
		Name:          "Broken Legacy Expr",
		Enabled:       true,
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceNetworkMonitor,
		Expression:    `monitor.status eq "offline"`,
		Actions:       []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo ok"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`UPDATE automation_rules SET expression = ? WHERE id = ?`, `monitor.rule_id eq "broken_mon" and monitor.slot ne 1`, rBroken.ID); err != nil {
		t.Fatal(err)
	}

	bindingRefs, exprRefs, err := ruleStore.MonitorReferences()
	if err != nil {
		t.Fatal(err)
	}
	if len(bindingRefs["mon-uuid-1"]) != 1 || bindingRefs["mon-uuid-1"][0].ID != rBind.ID {
		t.Fatalf("expected UUID binding ref for rBind, got %+v", bindingRefs)
	}
	for _, rid := range []string{"alpha_mon", "beta_mon", "gamma_mon"} {
		if len(exprRefs[rid]) != 1 || exprRefs[rid][0].ID != rExpr.ID {
			t.Fatalf("expected AST expr ref for %q -> rExpr, got %+v", rid, exprRefs)
		}
	}
	if len(exprRefs["broken_mon"]) != 1 || exprRefs["broken_mon"][0].ID != rBroken.ID {
		t.Fatalf("expected lexical fallback expr ref for broken_mon -> rBroken, got %+v", exprRefs)
	}
}

func TestSMSWaitForSentDelayReconnectWorkflowAndMonitorRecoveryPause(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "baydata-workflow-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)

	var (
		mu              sync.Mutex
		activeSlot      = 2
		deliveryOutcome = "sent" // "sent" | "failed"
		deliveryProbes  = 0
		reconnectCount  = 0
		verifyPolls     = 0
		rtEpoch         = int64(39)
		rtDialStart     = int64(1000)
		ifaceUp         = true
		ifaceUptime     = int64(1200)
	)

	h, p := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "mkdir -p /etc/spool/sms/.staging") || strings.HasPrefix(cmd, "mv "):
			return "", 0
		case strings.Contains(cmd, "echo sent; elif [ -f "):
			deliveryProbes++
			if deliveryProbes == 1 {
				return "checked\n", 0
			}
			return deliveryOutcome + "\n", 0
		case strings.Contains(cmd, "sh -c") && strings.Contains(cmd, `"func\":\"disconnect\"`):
			reconnectCount++
			verifyPolls = 0
			return "", 0
		case strings.Contains(cmd, "===RT1==="):
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===IF===\n{\"up\":%t,\"uptime\":%d,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}]}\n"+
					"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n"+
					"===RT2===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n",
				activeSlot, ifaceUp, ifaceUptime, rtEpoch, rtDialStart,
			), 0
		case strings.Contains(cmd, "===RT==="):
			verifyPolls++
			if verifyPolls == 1 {
				return fmt.Sprintf(
					"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
						"===CM===\n{\"cms\":[{\"slot\":%d,\"status\":8}]}\n"+
						"===RT===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n"+
						"===IF===\n{\"up\":false,\"uptime\":0,\"ipv4-address\":[],\"ipv6-address\":[]}\n",
					activeSlot, activeSlot, rtEpoch+1, rtDialStart,
				), 0
			}
			rtEpoch += 2
			rtDialStart += 30
			ifaceUp = true
			ifaceUptime = 2
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===CM===\n{\"cms\":[{\"slot\":%d,\"status\":7}]}\n"+
					"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n"+
					"===IF===\n{\"up\":true,\"uptime\":2,\"ipv4-address\":[{\"address\":\"10.0.0.22\",\"mask\":29}],\"ipv6-address\":[]}\n",
				activeSlot, activeSlot, rtEpoch, rtDialStart,
			), 0
		case strings.Contains(cmd, "===MODEM_INFO==="):
			cm1, cm2 := 8, 7
			if activeSlot == 1 {
				cm1, cm2 = 7, 8
			}
			return fmt.Sprintf(`
===MODEM_INFO===
{"modems":[{"bus":"cpu","name":"RG650V","version":"V1","standby_type":1,"slot_support_esim":[2]}]}
===MODEM_STATUS===
{"modems":[{"bus":"cpu","slot_switch_enable":false,"current_sim_slot":%d}]}
===SIM_STATUS===
{"sims":[{"slot":1,"iccid":"89010000000000000001","carrier":"CMHK","name":"SIM1","status":7,"type":0,"technology":5},{"slot":2,"iccid":"89010000000000000002","carrier":"CMHK","name":"SIM2","status":7,"type":0,"technology":5}]}
===SIM_INFO===
{"sims":[{"slot":1,"iccid":"89010000000000000001","imsi":"001","mcc":"454","mnc":"12","phone_number":"+15550100001"},{"slot":2,"iccid":"89010000000000000002","imsi":"002","mcc":"454","mnc":"12","phone_number":"+15550100002"}]}
===CM_1===
{"cms":[{"slot":1,"status":%d}]}
===CM_2===
{"cms":[{"slot":2,"status":%d}]}
===NET_INFO===
{"networks":[{"slot":"%d","bus":"cpu","network_mode":"NR5G","network_interface":"modem_cpu"}]}
===IFACE_MODEM===
{"up":true,"uptime":%d,"l3_device":"rmnet_data1","proto":"rmnet","ipv4-address":[{"address":"10.0.0.22","mask":29}],"ipv6-address":[],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.1"}],"dns-server":["10.0.0.1"]}
===FAILOVER===
{"result":{"failover_interval":300,"enable_switch":false,"esim2_enable":false,"slot_type":[{"type":0,"slot":1},{"type":0,"slot":2}],"current_sim":%d,"slot_priority":[1,2]}}
`, activeSlot, cm1, cm2, activeSlot, ifaceUptime, activeSlot), 0
		}
		return "", 0
	})

	cfg := router.DefaultConnectorConfig(5)
	cfg.SwitchPollInterval = 15 * time.Millisecond
	cfg.SwitchCompletedHold = 50 * time.Millisecond
	conn, err := router.NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h, Port: p, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: cred.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := cellular.NewCollector(conn, sched, broker, red)
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}

	monStore := monitors.NewStore(sqlDB)
	monEnabled := true
	intervalSec := 10
	failThresh := 3
	recoverThresh := 2
	graceSec := 15
	icmpTimeout := 2
	icmpCount := 1
	mon, err := monStore.Create(monitors.SaveRequest{
		Name:               "Cellular WAN",
		RuleID:             "cell_wan",
		Enabled:            &monEnabled,
		Executor:           monitors.ExecutorRouterCellular,
		Policy:             monitors.PolicyAnyPass,
		IntervalSec:        &intervalSec,
		FailThreshold:      &failThresh,
		RecoverThreshold:   &recoverThresh,
		PostSwitchGraceSec: &graceSec,
		Probes: []monitors.ProbeInput{
			{Type: monitors.ProbeTypeICMP, Target: "1.1.1.1", TimeoutSec: &icmpTimeout, Count: &icmpCount},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	monMgr := monitors.NewManager(monStore, conn, col, broker, red, logger)
	if err := monMgr.Reload(); err != nil {
		t.Fatal(err)
	}
	col.AddSwitchLifecycleListener(monMgr.HandleSwitchLifecycle)

	smsStore := sms.NewStore(sqlDB)
	sender := sms.NewSender(smsStore, conn, col, broker, red, nil)
	sender.SetDeliveryWaitConfig(10*time.Millisecond, 200*time.Millisecond)

	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, col, sender, NewShellRunner(conn, credSvc), broker, red, logger)
	engine.SetMonitorLookup(monMgr)

	var observedPausedDuringDelay string
	var observedDelayDur time.Duration
	engine.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		observedDelayDur = d
		if view, err := monMgr.GetView(mon.ID); err == nil && view != nil {
			observedPausedDuringDelay = view.Runtime.PausedReason
		}
		return nil
	})

	ruleHandler := NewHandler(ruleStore, engine, whSvc, nil)
	ruleHandler.SetMonitorLookup(monMgr)
	mux := http.NewServeMux()
	ruleHandler.Register(mux)

	// 1. Validation checks via HTTP POST /api/rules
	badDelay := httptest.NewRecorder()
	mux.ServeHTTP(badDelay, httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Bad Delay","enabled":true,"kind":"trigger","trigger_source":"inbound_sms",
		"expression":"sms.body contains \"quota\"",
		"actions":[{"type":"delay","delay_seconds":0}]
	}`)))
	if badDelay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for delay_seconds=0, got %d %s", badDelay.Code, badDelay.Body.String())
	}

	badDelayMax := httptest.NewRecorder()
	mux.ServeHTTP(badDelayMax, httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Bad Delay Max","enabled":true,"kind":"trigger","trigger_source":"inbound_sms",
		"expression":"sms.body contains \"quota\"",
		"actions":[{"type":"delay","delay_seconds":301}]
	}`)))
	if badDelayMax.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for delay_seconds=301, got %d %s", badDelayMax.Code, badDelayMax.Body.String())
	}

	badDelayTotal := httptest.NewRecorder()
	mux.ServeHTTP(badDelayTotal, httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Bad Cumulative Delay","enabled":true,"kind":"trigger","trigger_source":"inbound_sms",
		"expression":"sms.body contains \"quota\"",
		"actions":[{"type":"delay","delay_seconds":200},{"type":"delay","delay_seconds":150}]
	}`)))
	if badDelayTotal.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when cumulative delay_seconds > 300, got %d %s", badDelayTotal.Code, badDelayTotal.Body.String())
	}

	badReconnectSlot := httptest.NewRecorder()
	mux.ServeHTTP(badReconnectSlot, httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"Bad Reconnect Slot","enabled":true,"kind":"schedule","schedule_preset":"hourly",
		"expression":"true",
		"actions":[{"type":"reconnect_data","slot_mode":"same_as_incoming"}]
	}`)))
	if badReconnectSlot.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting same_as_incoming reconnect_data on schedule rule, got %d %s", badReconnectSlot.Code, badReconnectSlot.Body.String())
	}

	// Create valid BAYDATA recovery rule via HTTP
	createRec := httptest.NewRecorder()
	mux.ServeHTTP(createRec, httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{
		"name":"BAYDATA Auto Topup","enabled":true,"kind":"trigger","trigger_source":"inbound_sms",
		"rate_limit_count":0,
		"expression":"sms.body contains \"quota\"",
		"actions":[
			{"type":"send_sms","recipient":"15550999","slot_mode":"same_as_incoming","template":"BAYDATA","wait_for_sent":true},
			{"type":"delay","delay_seconds":25},
			{"type":"reconnect_data","slot_mode":"same_as_incoming"}
		]
	}`)))
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating BAYDATA rule, got %d %s", createRec.Code, createRec.Body.String())
	}

	// 2. Dry-Run previews for active slot (Slot 2) vs standby slot (Slot 1)
	dryActive := engine.DryRun(context.Background(), DryRunRequest{
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceInboundSMS,
		Expression:    `sms.body contains "quota"`,
		Sample:        &DryRunSample{Sender: "Carrier", Slot: 2, Body: "Your quota is exhausted"},
		Actions: []ActionConfig{
			{Type: "send_sms", Recipient: "15550999", SlotMode: "same_as_incoming", Template: "BAYDATA", WaitForSent: true},
			{Type: "delay", DelaySeconds: 25},
			{Type: "reconnect_data", SlotMode: "same_as_incoming"},
		},
	})
	if !dryActive.Valid || !dryActive.Matched || len(dryActive.ActionPreviews) != 3 {
		t.Fatalf("unexpected dry-run active preview: %+v", dryActive)
	}
	if !strings.Contains(dryActive.ActionPreviews[0].Detail, "sent/") ||
		!strings.Contains(dryActive.ActionPreviews[1].Detail, "25 seconds") ||
		dryActive.ActionPreviews[2].Status != "ready" {
		t.Fatalf("unexpected dry-run active action previews: %+v", dryActive.ActionPreviews)
	}

	dryStandby := engine.DryRun(context.Background(), DryRunRequest{
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceInboundSMS,
		Expression:    `sms.body contains "quota"`,
		Sample:        &DryRunSample{Sender: "Carrier", Slot: 1, Body: "Your quota is exhausted"},
		Actions:       []ActionConfig{{Type: "reconnect_data", SlotMode: "same_as_incoming"}},
	})
	if len(dryStandby.ActionPreviews) != 1 || dryStandby.ActionPreviews[0].Status != "skipped_not_active_slot" {
		t.Fatalf("expected skipped_not_active_slot preview on standby Slot 1, got %+v", dryStandby.ActionPreviews)
	}

	// 3. Failed OTA delivery guard first (on fresh monitor): send_sms lands in failed/ -> delay & reconnect_data skipped,
	//    and monitor PausedCellularRecovery is released back to "" immediately.
	mu.Lock()
	deliveryOutcome = "failed"
	deliveryProbes = 0
	reconnectCount = 0
	mu.Unlock()
	observedDelayDur = 0

	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "in-fail-sms", Direction: "inbound", Slot: 2, Sender: "Carrier", Body: "Your quota is exhausted",
	})
	if observedDelayDur != 0 {
		t.Fatalf("expected delay action to be skipped when send_sms failed, got %s", observedDelayDur)
	}
	mu.Lock()
	if reconnectCount != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect dispatches when send_sms failed, got %d", reconnectCount)
	}
	mu.Unlock()
	if view, err := monMgr.GetView(mon.ID); err != nil || view.Runtime.PausedReason != "" {
		t.Fatalf("expected monitor recovery pause cleared after failed send_sms, got err=%v reason=%q", err, view.Runtime.PausedReason)
	}
	failAudits, err := ruleStore.ListAuditLogs(20)
	if err != nil {
		t.Fatal(err)
	}
	var gotSendFail, gotDelaySkip, gotReconnectSkip bool
	for _, a := range failAudits {
		if a.SMSID != "in-fail-sms" {
			continue
		}
		if a.ActionType == "send_sms" && a.Status == "failed" && a.ErrorCode == "send_failed" {
			gotSendFail = true
		}
		if a.ActionType == "delay" && a.Status == "skipped" && a.ErrorCode == "skipped_send_not_confirmed" {
			gotDelaySkip = true
		}
		if a.ActionType == "reconnect_data" && a.Status == "skipped" && a.ErrorCode == "skipped_send_not_confirmed" {
			gotReconnectSkip = true
		}
	}
	if !gotSendFail || !gotDelaySkip || !gotReconnectSkip {
		t.Fatalf("expected send_failed + skipped_send_not_confirmed on delay & reconnect_data, got %+v", failAudits)
	}

	// 4. Happy path: inbound SMS on active Slot 2 -> wait_for_sent + delay(25s) [Monitor paused as cellular_recovery] + reconnect_data [PostSwitchGrace]
	mu.Lock()
	deliveryOutcome = "sent"
	deliveryProbes = 0
	reconnectCount = 0
	mu.Unlock()
	observedDelayDur = 0
	observedPausedDuringDelay = ""

	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "in-happy", Direction: "inbound", Slot: 2, Sender: "Carrier", Body: "Your quota is exhausted",
	})
	if observedDelayDur != 25*time.Second {
		t.Fatalf("expected delay sleep of 25s, got %s", observedDelayDur)
	}
	if observedPausedDuringDelay != monitors.PausedCellularRecovery {
		t.Fatalf("expected router_cellular monitor paused as %q during wait+delay, got %q", monitors.PausedCellularRecovery, observedPausedDuringDelay)
	}
	mu.Lock()
	if reconnectCount != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 reconnect dispatch on happy path, got %d", reconnectCount)
	}
	mu.Unlock()
	if view, err := monMgr.GetView(mon.ID); err != nil || view.Runtime.PausedReason != monitors.PausedPostSwitchGrace {
		t.Fatalf("expected monitor to enter %q after reconnect_data, got err=%v reason=%q", monitors.PausedPostSwitchGrace, err, view.Runtime.PausedReason)
	}
	audits, err := ruleStore.ListAuditLogs(20)
	if err != nil {
		t.Fatal(err)
	}
	happyCount := 0
	for _, a := range audits {
		if a.SMSID != "in-happy" {
			continue
		}
		happyCount++
		if a.Status != "success" {
			t.Fatalf("expected success for happy-path action %s, got %+v", a.ActionType, a)
		}
	}
	if happyCount != 3 {
		t.Fatalf("expected 3 happy-path audit rows, got %d", happyCount)
	}

	// 5. Standby-slot guard: incoming SMS on standby Slot 1 while Slot 2 is active skips reconnect_data
	//    AND must NOT pause active-slot router_cellular monitors as cellular_recovery.
	mu.Lock()
	deliveryOutcome = "sent"
	deliveryProbes = 0
	reconnectCount = 0
	mu.Unlock()
	observedPausedDuringDelay = ""

	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "in-standby", Direction: "inbound", Slot: 1, Sender: "Carrier", Body: "Your quota is exhausted",
	})
	if observedPausedDuringDelay == monitors.PausedCellularRecovery {
		t.Fatalf("standby-slot SMS must NOT pause active-slot monitor as %q", monitors.PausedCellularRecovery)
	}
	mu.Lock()
	if reconnectCount != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect dispatches for standby Slot 1 incoming SMS, got %d", reconnectCount)
	}
	mu.Unlock()
	standbyAudits, err := ruleStore.ListAuditLogs(30)
	if err != nil {
		t.Fatal(err)
	}
	var gotNotActiveSkip bool
	for _, a := range standbyAudits {
		if a.SMSID == "in-standby" && a.ActionType == "reconnect_data" && a.Status == "skipped" && a.ErrorCode == "skipped_not_active_slot" {
			gotNotActiveSkip = true
		}
	}
	if !gotNotActiveSkip {
		t.Fatalf("expected skipped_not_active_slot for standby Slot 1 reconnect_data, got %+v", standbyAudits)
	}

	// 6. Unknown inbound SMS slot provenance (SlotUnverified=true) must NOT disconnect active Slot 1
	mu.Lock()
	activeSlot = 1
	reconnectCount = 0
	mu.Unlock()
	_, _ = col.PollFast(context.Background())

	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "in-unverified-slot", Direction: "inbound", Slot: 1, SlotUnverified: true, Sender: "Carrier", Body: "Your quota is exhausted",
	})
	mu.Lock()
	if reconnectCount != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect dispatches when incoming SMS slot is unverified, got %d", reconnectCount)
	}
	mu.Unlock()
	unverifiedAudits, _ := ruleStore.ListAuditLogs(40)
	var gotUnknownSendFail, gotUnknownReconnectSkip bool
	for _, a := range unverifiedAudits {
		if a.SMSID != "in-unverified-slot" {
			continue
		}
		if a.ActionType == "send_sms" && a.Status == "failed" && a.ErrorCode == "unknown_incoming_slot" {
			gotUnknownSendFail = true
		}
		if a.ActionType == "reconnect_data" && a.Status == "skipped" {
			gotUnknownReconnectSkip = true
		}
	}
	if !gotUnknownSendFail || !gotUnknownReconnectSkip {
		t.Fatalf("expected unknown_incoming_slot on send_sms and skipped reconnect_data, got %+v", unverifiedAudits)
	}
}

func TestDelayedRecoveryScopeAndFailureGuards(t *testing.T) {
	// 1. findLastEligibleReconnectAfter must ONLY identify eligible registered active-slot reconnect_data targets,
	//    never switch_sim, unavailable snapshots, unregistered slots, or standby/unknown targets.
	snapSlot2 := cellular.Snapshot{
		Available:      true,
		CurrentSimSlot: 2,
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 1, ICCID: "89010000000000000001", SIMStatus: 7},
			{Slot: 2, ICCID: "89010000000000000002", SIMStatus: 7},
		},
	}
	if idx := findLastEligibleReconnectAfter(TriggerTypeNetworkMonitor, []ActionConfig{
		{Type: "webhook", WebhookIDs: []string{"w1"}},
		{Type: "switch_sim", SwitchTarget: "other_slot"},
	}, 0, 0, snapSlot2); idx != -1 {
		t.Fatalf("webhook + switch_sim must NOT qualify for cellular_recovery pause, got %d", idx)
	}
	if idx := findLastEligibleReconnectAfter(TriggerTypeInboundSMS, []ActionConfig{
		{Type: "send_sms", WaitForSent: true},
		{Type: "delay", DelaySeconds: 25},
		{Type: "reconnect_data", SlotMode: "same_as_incoming"},
	}, 0, 1, snapSlot2); idx != -1 {
		t.Fatalf("standby Slot 1 incoming SMS targeting same_as_incoming while Slot 2 is active must NOT qualify, got %d", idx)
	}
	if idx := findLastEligibleReconnectAfter(TriggerTypeInboundSMS, []ActionConfig{
		{Type: "delay", DelaySeconds: 10},
		{Type: "reconnect_data", SlotMode: "active_data_slot"},
	}, 0, 2, cellular.Snapshot{Available: false, CurrentSimSlot: 2}); idx != -1 {
		t.Fatalf("unavailable snapshot must NOT qualify for cellular_recovery pause, got %d", idx)
	}
	snapSlot2Unreg := cellular.Snapshot{
		Available:      true,
		CurrentSimSlot: 2,
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 1, ICCID: "89010000000000000001", SIMStatus: 7},
			{Slot: 2, ICCID: "89010000000000000002", SIMStatus: 0},
		},
	}
	if idx := findLastEligibleReconnectAfter(TriggerTypeInboundSMS, []ActionConfig{
		{Type: "delay", DelaySeconds: 10},
		{Type: "reconnect_data", SlotMode: "same_as_incoming"},
	}, 0, 2, snapSlot2Unreg); idx != -1 {
		t.Fatalf("unregistered active slot must NOT qualify for cellular_recovery pause, got %d", idx)
	}
	if idx := findLastEligibleReconnectAfter(TriggerTypeInboundSMS, []ActionConfig{
		{Type: "exec_shell", Script: "true"},
		{Type: "send_sms", WaitForSent: true},
		{Type: "delay", DelaySeconds: 25},
		{Type: "reconnect_data", SlotMode: "same_as_incoming"},
		{Type: "exec_shell", Script: "true"},
	}, 1, 2, snapSlot2); idx != 3 {
		t.Fatalf("expected eligible reconnect at idx 3, got %d", idx)
	}

	// 2. End-to-end guard tests:
	//    - Rule A: guarded send_sms failing in !snap.Available latches unconfirmedSend=true
	//    - Rule B: post-delay EnsureFresh failure invalidates pre-delay snap and fails closed
	//    - Rule C: monotonic unconfirmedSend (2nd succeeding guarded send_sms MUST NOT clear failure latch)
	//    - Rule D: dynamic recovery hold after preceding switch_sim (Slot 1 -> Slot 2) pauses monitor during delay
	//    - Rule E: SlotUnverified inbound SMS MUST NOT match `sms.slot eq 1`
	//    - DryRun cumulative delay_seconds > 300 flagged as error
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "guard-edges-key")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)

	var (
		mu                sync.Mutex
		activeSlot        = 2
		failFastPoll      bool
		allowSwitch       bool
		reconnectCalls    int
		sendIdx           int
		verifyPolls       int
		rtEpoch           = int64(39)
		rtDialStart       = int64(1000)
		onAfterDelayShell func()
	)
	h, p := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		mu.Lock()
		cb := onAfterDelayShell
		switch {
		case strings.TrimSpace(cmd) == "sh -s":
			mu.Unlock()
			if cb != nil {
				cb()
			}
			return "after_delay_fail\n", 0
		}
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "mkdir -p /etc/spool/sms/.staging") || strings.HasPrefix(cmd, "mv "):
			if strings.HasPrefix(cmd, "mv ") {
				sendIdx++
			}
			return "", 0
		case strings.Contains(cmd, "echo sent; elif [ -f "):
			if sendIdx == 1 {
				return "failed\n", 0
			}
			return "sent\n", 0
		case strings.Contains(cmd, "===MODEM_INFO==="):
			if failFastPoll {
				return "", 1
			}
			cm1, cm2 := 8, 7
			if activeSlot == 1 {
				cm1, cm2 = 7, 8
			}
			return fmt.Sprintf(`
===MODEM_INFO===
{"modems":[{"bus":"cpu","name":"RG650V","version":"V1","standby_type":1,"slot_support_esim":[2]}]}
===MODEM_STATUS===
{"modems":[{"bus":"cpu","slot_switch_enable":false,"current_sim_slot":%d}]}
===SIM_STATUS===
{"sims":[{"slot":1,"iccid":"89010000000000000001","carrier":"CMHK","name":"SIM1","status":7,"type":0,"technology":5},{"slot":2,"iccid":"89010000000000000002","carrier":"CMHK","name":"SIM2","status":7,"type":0,"technology":5}]}
===SIM_INFO===
{"sims":[{"slot":1,"iccid":"89010000000000000001","imsi":"001","mcc":"454","mnc":"12","phone_number":"+15550100001"},{"slot":2,"iccid":"89010000000000000002","imsi":"002","mcc":"454","mnc":"12","phone_number":"+15550100002"}]}
===CM_1===
{"cms":[{"slot":1,"status":%d}]}
===CM_2===
{"cms":[{"slot":2,"status":%d}]}
===NET_INFO===
{"networks":[{"slot":"%d","bus":"cpu","network_mode":"NR5G","network_interface":"modem_cpu"}]}
===IFACE_MODEM===
{"up":true,"uptime":1200,"l3_device":"rmnet_data1","proto":"rmnet","ipv4-address":[{"address":"10.0.0.22","mask":29}],"ipv6-address":[]}
===FAILOVER===
{"result":{"failover_interval":300,"enable_switch":false,"esim2_enable":false,"slot_type":[{"type":0,"slot":1},{"type":0,"slot":2}],"current_sim":%d,"slot_priority":[1,2]}}
`, activeSlot, cm1, cm2, activeSlot, activeSlot), 0
		case strings.Contains(cmd, "get_all_config"):
			if !allowSwitch {
				return `{"error":"boom"}`, 1
			}
			return `{"slot_feature":{"bcpu_test":{"failover":{"enable_switch":false,"current_sim":1}}}}`, 0
		case strings.Contains(cmd, "set_feature_config"):
			if strings.Contains(cmd, `"current_sim":2`) {
				activeSlot = 2
			} else if strings.Contains(cmd, `"current_sim":1`) {
				activeSlot = 1
			}
			return `{"ok":true,"changed":true}`, 0
		case strings.Contains(cmd, "===MS===") && strings.Contains(cmd, "===CM===") && !strings.Contains(cmd, "===RT==="):
			return fmt.Sprintf("===MS===\n{\"modems\":[{\"current_sim_slot\":%d}]}\n===CM===\n{\"cms\":[{\"slot\":%d,\"status\":7}]}\n", activeSlot, activeSlot), 0
		case strings.Contains(cmd, "===RT1==="):
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===IF===\n{\"up\":true,\"uptime\":1200,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}]}\n"+
					"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n"+
					"===RT2===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n",
				activeSlot, rtEpoch, rtDialStart,
			), 0
		case strings.Contains(cmd, "===RT==="):
			verifyPolls++
			rtEpoch += 2
			rtDialStart += 30
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===CM===\n{\"cms\":[{\"slot\":%d,\"status\":7}]}\n"+
					"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n"+
					"===IF===\n{\"up\":true,\"uptime\":2,\"ipv4-address\":[{\"address\":\"10.0.0.22\",\"mask\":29}],\"ipv6-address\":[]}\n",
				activeSlot, activeSlot, rtEpoch, rtDialStart,
			), 0
		case strings.Contains(cmd, "sh -c") && strings.Contains(cmd, `"func\":\"disconnect\"`):
			reconnectCalls++
			verifyPolls = 0
			return "", 0
		}
		return "", 0
	})

	cfg := router.DefaultConnectorConfig(2)
	cfg.SwitchPollInterval = 15 * time.Millisecond
	cfg.SwitchCompletedHold = 50 * time.Millisecond
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	cred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h, Port: p, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: cred.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := cellular.NewCollector(conn, sched, broker, red)
	_, _ = col.PollFast(context.Background())

	monStore := monitors.NewStore(sqlDB)
	monEnabled := true
	intervalSec := 10
	failThresh := 3
	recoverThresh := 2
	graceSec := 0 // 0 so post_switch_grace doesn't mask dynamic cellular_recovery during delay
	icmpTimeout := 2
	icmpCount := 1
	mon, err := monStore.Create(monitors.SaveRequest{
		Name:               "Cellular WAN",
		RuleID:             "cell_wan_dyn",
		Enabled:            &monEnabled,
		Executor:           monitors.ExecutorRouterCellular,
		Policy:             monitors.PolicyAnyPass,
		IntervalSec:        &intervalSec,
		FailThreshold:      &failThresh,
		RecoverThreshold:   &recoverThresh,
		PostSwitchGraceSec: &graceSec,
		Probes: []monitors.ProbeInput{
			{Type: monitors.ProbeTypeICMP, Target: "1.1.1.1", TimeoutSec: &icmpTimeout, Count: &icmpCount},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	monMgr := monitors.NewManager(monStore, conn, col, broker, red, logger)
	if err := monMgr.Reload(); err != nil {
		t.Fatal(err)
	}
	col.AddSwitchLifecycleListener(monMgr.HandleSwitchLifecycle)

	smsStore := sms.NewStore(sqlDB)
	sender := sms.NewSender(smsStore, conn, col, broker, red, nil)
	sender.SetDeliveryWaitConfig(10*time.Millisecond, 200*time.Millisecond)
	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, col, sender, NewShellRunner(conn, credSvc), broker, red, logger)
	engine.SetMonitorLookup(monMgr)

	// DryRun cumulative delay_seconds > 300 check
	dryOverDelay := engine.DryRun(context.Background(), DryRunRequest{
		Kind:          dsl.KindTrigger,
		TriggerSource: dsl.TriggerSourceInboundSMS,
		Expression:    `sms.body contains "quota"`,
		Sample:        &DryRunSample{Sender: "Carrier", Slot: 2, Body: "quota"},
		Actions: []ActionConfig{
			{Type: "delay", DelaySeconds: 200},
			{Type: "delay", DelaySeconds: 150},
		},
	})
	if len(dryOverDelay.ActionPreviews) != 2 || dryOverDelay.ActionPreviews[0].Status != "ready" || dryOverDelay.ActionPreviews[1].Status != "error" {
		t.Fatalf("expected DryRun to flag cumulative delay > 300 as error on action 2, got %+v", dryOverDelay.ActionPreviews)
	}

	// Rule A: [switch_sim(fails -> wipes snap), send_sms(wait_for_sent=true -> fails !snap.Available), delay(10), reconnect_data]
	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Guard Unavailable Send",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceInboundSMS,
		RateLimitCount: 0,
		Expression:     `sms.body contains "case_a"`,
		Actions: []ActionConfig{
			{Type: "switch_sim", SwitchTarget: "slot_1"},
			{Type: "send_sms", Recipient: "15550999", SlotMode: "same_as_incoming", Template: "BAYDATA", WaitForSent: true},
			{Type: "delay", DelaySeconds: 10},
			{Type: "reconnect_data", SlotMode: "same_as_incoming"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var delaySlept bool
	engine.SetSleepFunc(func(_ context.Context, _ time.Duration) error {
		delaySlept = true
		return nil
	})
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "case-a-sms", Direction: "inbound", Slot: 2, Sender: "Carrier", Body: "trigger case_a",
	})
	if delaySlept {
		t.Fatal("expected delay to be skipped when guarded send_sms failed with cellular_snapshot_unavailable")
	}
	mu.Lock()
	if reconnectCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect calls in case A, got %d", reconnectCalls)
	}
	mu.Unlock()

	// Rule B: [delay(5), exec_shell, reconnect_data] where post-delay EnsureFresh fails ->
	// must release cellular_recovery hold BEFORE intervening exec_shell runs, invalidate stale snap, and fail closed.
	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Post Delay Refresh Fail",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceInboundSMS,
		RateLimitCount: 0,
		Expression:     `sms.body contains "case_b"`,
		Actions: []ActionConfig{
			{Type: "delay", DelaySeconds: 5},
			{Type: "exec_shell", Target: "router", Script: "echo after_delay_fail", TimeoutSeconds: 5},
			{Type: "reconnect_data", SlotMode: "same_as_incoming"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var (
		pausedDuringCaseBDelay string
		pausedDuringCaseBShell = "not_run"
	)
	mu.Lock()
	onAfterDelayShell = func() {
		if view, vErr := monMgr.GetView(mon.ID); vErr == nil && view != nil {
			pausedDuringCaseBShell = view.Runtime.PausedReason
		}
	}
	mu.Unlock()
	engine.SetSleepFunc(func(_ context.Context, _ time.Duration) error {
		if view, vErr := monMgr.GetView(mon.ID); vErr == nil && view != nil {
			pausedDuringCaseBDelay = view.Runtime.PausedReason
		}
		mu.Lock()
		failFastPoll = true
		mu.Unlock()
		return nil
	})
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "case-b-sms", Direction: "inbound", Slot: 2, Sender: "Carrier", Body: "trigger case_b",
	})
	mu.Lock()
	failFastPoll = false
	onAfterDelayShell = nil
	if reconnectCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect calls when post-delay EnsureFresh failed, got %d", reconnectCalls)
	}
	mu.Unlock()
	if pausedDuringCaseBDelay != monitors.PausedCellularRecovery {
		t.Fatalf("expected cellular_recovery pause during Rule B delay, got %q", pausedDuringCaseBDelay)
	}
	if pausedDuringCaseBShell != "" {
		t.Fatalf("expected cellular_recovery hold to release immediately after post-delay refresh failure before intervening exec_shell, got %q", pausedDuringCaseBShell)
	}
	audits, _ := ruleStore.ListAuditLogs(30)
	var gotSnapUnavail bool
	for _, a := range audits {
		if a.SMSID == "case-b-sms" && a.ActionType == "reconnect_data" && a.Status == "failed" && a.ErrorCode == "cellular_snapshot_unavailable" {
			gotSnapUnavail = true
		}
	}
	if !gotSnapUnavail {
		t.Fatalf("expected reconnect_data to fail closed with cellular_snapshot_unavailable after post-delay refresh failure, got %+v", audits)
	}

	// Rule C: monotonic unconfirmedSend — first guarded send fails, second guarded send succeeds -> delay & reconnect MUST stay skipped
	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Monotonic Unconfirmed Send",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceInboundSMS,
		RateLimitCount: 0,
		Expression:     `sms.body contains "case_c"`,
		Actions: []ActionConfig{
			{Type: "send_sms", Recipient: "15550999", SlotMode: "same_as_incoming", Template: "BAYDATA", WaitForSent: true},
			{Type: "send_sms", Recipient: "15550888", SlotMode: "same_as_incoming", Template: "NOTIFY", WaitForSent: true},
			{Type: "delay", DelaySeconds: 10},
			{Type: "reconnect_data", SlotMode: "same_as_incoming"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	delaySlept = false
	engine.SetSleepFunc(func(_ context.Context, _ time.Duration) error {
		delaySlept = true
		return nil
	})
	mu.Lock()
	sendIdx = 0
	reconnectCalls = 0
	mu.Unlock()
	_, _ = col.PollFast(context.Background())
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "case-c-sms", Direction: "inbound", Slot: 2, Sender: "Carrier", Body: "trigger case_c",
	})
	if delaySlept {
		t.Fatal("expected delay to stay skipped after first guarded send failed even though second send succeeded")
	}
	mu.Lock()
	if reconnectCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 reconnect calls in case C, got %d", reconnectCalls)
	}
	mu.Unlock()

	// Rule D: dynamic recovery hold after switch_sim (Slot 1 -> Slot 2 -> delay -> reconnect Slot 2)
	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Switch Then Delayed Reconnect",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceInboundSMS,
		RateLimitCount: 0,
		Expression:     `sms.body contains "case_d"`,
		Actions: []ActionConfig{
			{Type: "switch_sim", SwitchTarget: "slot_2"},
			{Type: "delay", DelaySeconds: 10},
			{Type: "reconnect_data", SlotMode: "slot_2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	activeSlot = 1
	allowSwitch = true
	reconnectCalls = 0
	mu.Unlock()
	_, _ = col.PollFast(context.Background())

	var pausedDuringCaseD string
	engine.SetSleepFunc(func(_ context.Context, _ time.Duration) error {
		if view, vErr := monMgr.GetView(mon.ID); vErr == nil && view != nil {
			pausedDuringCaseD = view.Runtime.PausedReason
		}
		return nil
	})
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "case-d-sms", Direction: "inbound", Slot: 1, Sender: "Carrier", Body: "trigger case_d",
	})
	if pausedDuringCaseD != monitors.PausedCellularRecovery {
		t.Fatalf("expected dynamic cellular_recovery pause during delay after switch_sim to Slot 2, got %q", pausedDuringCaseD)
	}
	mu.Lock()
	if reconnectCalls != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 reconnect call in case D, got %d", reconnectCalls)
	}
	mu.Unlock()

	// Rule E: SlotUnverified inbound SMS MUST NOT match `sms.slot eq 1`
	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Slot 1 Specific Rule",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceInboundSMS,
		RateLimitCount: 0,
		Expression:     `sms.slot eq 1 and sms.body contains "case_e"`,
		Actions: []ActionConfig{
			{Type: "reconnect_data", SlotMode: "active_data_slot"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	reconnectCalls = 0
	mu.Unlock()
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID: "case-e-sms", Direction: "inbound", Slot: 1, SlotUnverified: true, Sender: "Carrier", Body: "trigger case_e",
	})
	mu.Lock()
	if reconnectCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected SlotUnverified SMS NOT to match `sms.slot eq 1`, got %d reconnect calls", reconnectCalls)
	}
	mu.Unlock()
}

type funcBatchRunner struct {
	fn func(ctx context.Context, script string, deadline time.Duration, maxBytes int) (router.ProbeBatchResult, error)
}

func (f funcBatchRunner) RunProbeBatch(ctx context.Context, script string, deadline time.Duration, maxBytes int) (router.ProbeBatchResult, error) {
	return f.fn(ctx, script, deadline, maxBytes)
}

func TestPostTimeoutReconnectHelperGuardPausesMonitorAndPreservesSingleShotFailover(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "post-timeout-failover-key")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)

	var (
		mu             sync.Mutex
		activeSlot     = 2
		probeHealthy   = true
		reconnectCalls int
		switchCalls    int
	)
	h, p := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "===MODEM_INFO==="):
			cm1, cm2 := 8, 7
			if activeSlot == 1 {
				cm1, cm2 = 7, 8
			}
			return fmt.Sprintf(`
===MODEM_INFO===
{"modems":[{"bus":"cpu","name":"RG650V","version":"V1","standby_type":1,"slot_support_esim":[2]}]}
===MODEM_STATUS===
{"modems":[{"bus":"cpu","slot_switch_enable":false,"current_sim_slot":%d}]}
===SIM_STATUS===
{"sims":[{"slot":1,"iccid":"89010000000000000001","carrier":"CMHK","name":"SIM1","status":7,"type":0,"technology":5},{"slot":2,"iccid":"89010000000000000002","carrier":"CMHK","name":"SIM2","status":7,"type":0,"technology":5}]}
===SIM_INFO===
{"sims":[{"slot":1,"iccid":"89010000000000000001","imsi":"001","mcc":"454","mnc":"12","phone_number":"+15550100001"},{"slot":2,"iccid":"89010000000000000002","imsi":"002","mcc":"454","mnc":"12","phone_number":"+15550100002"}]}
===CM_1===
{"cms":[{"slot":1,"status":%d}]}
===CM_2===
{"cms":[{"slot":2,"status":%d}]}
===NET_INFO===
{"networks":[{"slot":"%d","bus":"cpu","network_mode":"NR5G","network_interface":"modem_cpu"}]}
===IFACE_MODEM===
{"up":true,"uptime":1200,"l3_device":"rmnet_data1","proto":"rmnet","ipv4-address":[{"address":"10.0.0.22","mask":29}],"ipv6-address":[]}
===FAILOVER===
{"result":{"failover_interval":300,"enable_switch":false,"esim2_enable":false,"slot_type":[{"type":0,"slot":1},{"type":0,"slot":2}],"current_sim":%d,"slot_priority":[1,2]}}
`, activeSlot, cm1, cm2, activeSlot, activeSlot), 0
		case strings.Contains(cmd, "get_all_config"):
			return `{"slot_feature":{"bcpu_test":{"failover":{"enable_switch":false,"current_sim":2}}}}`, 0
		case strings.Contains(cmd, "set_feature_config"):
			switchCalls++
			if strings.Contains(cmd, `"current_sim":1`) {
				activeSlot = 1
			} else if strings.Contains(cmd, `"current_sim":2`) {
				activeSlot = 2
			}
			return `{"ok":true,"changed":true}`, 0
		case strings.Contains(cmd, "===MS===") && strings.Contains(cmd, "===CM===") && !strings.Contains(cmd, "===RT==="):
			return fmt.Sprintf("===MS===\n{\"modems\":[{\"current_sim_slot\":%d}]}\n===CM===\n{\"cms\":[{\"slot\":%d,\"status\":7}]}\n", activeSlot, activeSlot), 0
		case strings.Contains(cmd, "===RT1==="):
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===IF===\n{\"up\":true,\"uptime\":1200,\"ipv4-address\":[{\"address\":\"10.0.0.22\",\"mask\":29}]}\n"+
					"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n"+
					"===RT2===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n",
				activeSlot,
			), 0
		case strings.Contains(cmd, "===RT==="):
			// Return unchanged old session so the short 80ms grace window deterministically times out.
			return fmt.Sprintf(
				"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
					"===CM===\n{\"cms\":[{\"slot\":%d,\"status\":7}]}\n"+
					"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n"+
					"===IF===\n{\"up\":true,\"uptime\":1205,\"ipv4-address\":[{\"address\":\"10.0.0.22\",\"mask\":29}],\"ipv6-address\":[]}\n",
				activeSlot, activeSlot,
			), 0
		case strings.Contains(cmd, "sh -c") && strings.Contains(cmd, `"func\":\"disconnect\"`):
			reconnectCalls++
			return "", 0
		}
		return "", 0
	})

	cfg := router.DefaultConnectorConfig(2)
	cfg.SwitchGraceWindow = 80 * time.Millisecond
	cfg.SwitchPollInterval = 20 * time.Millisecond
	cfg.SwitchCompletedHold = 20 * time.Millisecond
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	cred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h, Port: p, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: cred.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := cellular.NewCollector(conn, sched, broker, red)
	col.SetReconnectHelperMaxDuration(600 * time.Millisecond)
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}

	monStore := monitors.NewStore(sqlDB)
	monEnabled := true
	intervalSec := 60
	failThresh := 1
	recoverThresh := 1
	repeatSec := 0
	graceSec := 0
	icmpTimeout := 2
	icmpCount := 1
	mon, err := monStore.Create(monitors.SaveRequest{
		Name:               "Cellular Failover Guard",
		RuleID:             "cell_wan_guard",
		Enabled:            &monEnabled,
		Executor:           monitors.ExecutorRouterCellular,
		Policy:             monitors.PolicyAnyPass,
		IntervalSec:        &intervalSec,
		FailThreshold:      &failThresh,
		RecoverThreshold:   &recoverThresh,
		RepeatIntervalSec:  &repeatSec,
		PostSwitchGraceSec: &graceSec,
		Probes: []monitors.ProbeInput{
			{Type: monitors.ProbeTypeICMP, Target: "1.1.1.1", TimeoutSec: &icmpTimeout, Count: &icmpCount},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	batchRunner := funcBatchRunner{
		fn: func(_ context.Context, _ string, _ time.Duration, _ int) (router.ProbeBatchResult, error) {
			mu.Lock()
			slot := activeSlot
			healthy := probeHealthy
			mu.Unlock()
			if healthy {
				return router.ProbeBatchResult{
					Stdout: []byte(fmt.Sprintf("META|%d|true|rmnet_data1|10.0.0.22||1.1.1.1|\nPROBE|0|icmp|ok|12|0|0|1.1.1.1\n", slot)),
				}, nil
			}
			return router.ProbeBatchResult{
				Stdout: []byte(fmt.Sprintf("META|%d|true|rmnet_data1|10.0.0.22||1.1.1.1|\nPROBE|0|fail|timeout|0|0|100|1.1.1.1\n", slot)),
			}, nil
		},
	}
	monMgr := monitors.NewManagerWithDeps(monStore, batchRunner, monitors.NewCellularStateSource(col, conn), broker, red, logger)
	col.AddSwitchLifecycleListener(monMgr.HandleSwitchLifecycle)

	smsStore := sms.NewStore(sqlDB)
	sender := sms.NewSender(smsStore, conn, col, broker, red, nil)
	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, col, sender, NewShellRunner(conn, credSvc), broker, red, logger)
	engine.SetMonitorLookup(monMgr)

	_, err = ruleStore.SaveRule("", Rule{
		Name:           "Single-Shot Cellular Failover",
		Enabled:        true,
		Kind:           dsl.KindTrigger,
		TriggerSource:  dsl.TriggerSourceNetworkMonitor,
		RateLimitCount: 0,
		Expression:     `monitor.status eq "offline"`,
		Actions: []ActionConfig{
			{Type: "switch_sim", SwitchTarget: "other_slot"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		evMu     sync.Mutex
		events   []monitors.MonitorEvent
		evDoneCh = make(chan struct{}, 4)
	)
	monMgr.SetOnMonitorEvent(func(ctx context.Context, ev monitors.MonitorEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
		engine.OnNetworkMonitor(ctx, ev)
		evDoneCh <- struct{}{}
	})

	startCtx, startCancel := context.WithCancel(context.Background())
	defer startCancel()
	if err := monMgr.Start(startCtx); err != nil {
		t.Fatal(err)
	}

	// Wait for the initial passing round from Start() to establish StatusOnline on Slot 2.
	onlineDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(onlineDeadline) {
		if view, vErr := monMgr.GetView(mon.ID); vErr == nil && view != nil && view.Runtime.Status == monitors.StatusOnline {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if view, vErr := monMgr.GetView(mon.ID); vErr != nil || view == nil || view.Runtime.Status != monitors.StatusOnline {
		t.Fatalf("expected monitor to reach online baseline on Slot 2, got view=%+v err=%v", view, vErr)
	}

	// Simulate exhausted bearer still holding IP while L7 connectivity probes fail.
	mu.Lock()
	probeHealthy = false
	mu.Unlock()

	// Dispatch active-slot reconnect whose 80ms grace window times out before the 600ms helper guard expires.
	out, err := col.ReconnectDataAndWait(context.Background(), cellular.ReconnectDataRequest{Slot: 2, Confirmed: true})
	if err != nil {
		t.Fatalf("unexpected ReconnectDataAndWait error: %v", err)
	}
	if out.OK || out.ErrorCode != "reconnect_timeout" {
		t.Fatalf("expected reconnect_timeout after 80ms grace window, got %+v", out)
	}
	if !col.IsReconnectInFlight() {
		t.Fatal("expected helper guard to remain active after short reconnect_timeout")
	}

	// Run two failing monitor rounds while the retained helper guard is still active:
	// monitor must remain paused (switching), count 0 failures, and emit 0 failover events.
	monMgr.ExecuteMonitorRound(context.Background(), mon.ID)
	monMgr.ExecuteMonitorRound(context.Background(), mon.ID)
	if !col.IsReconnectInFlight() {
		t.Fatal("helper guard expired before post-timeout monitor probe assertions completed")
	}
	viewDuringGuard, err := monMgr.GetView(mon.ID)
	if err != nil || viewDuringGuard == nil {
		t.Fatalf("GetView during guard failed: %v", err)
	}
	if viewDuringGuard.Runtime.PausedReason != monitors.PausedSwitching {
		t.Fatalf("expected monitor paused with %q during retained helper guard, got %q", monitors.PausedSwitching, viewDuringGuard.Runtime.PausedReason)
	}
	evMu.Lock()
	duringCount := len(events)
	evMu.Unlock()
	if duringCount != 0 {
		t.Fatalf("expected 0 failover events during retained helper guard, got %d", duringCount)
	}
	mu.Lock()
	if switchCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 switch_sim calls during retained helper guard, got %d", switchCalls)
	}
	mu.Unlock()

	// Wait for the 600ms helper guard to expire; GetView must immediately clear PausedSwitching.
	guardDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(guardDeadline) {
		if !col.IsReconnectInFlight() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if col.IsReconnectInFlight() {
		t.Fatal("timed out waiting for helper guard expiry")
	}
	viewAfterGuard, err := monMgr.GetView(mon.ID)
	if err != nil || viewAfterGuard == nil {
		t.Fatalf("GetView after guard expiry failed: %v", err)
	}
	if viewAfterGuard.Runtime.PausedReason != "" {
		t.Fatalf("expected PausedReason to clear once helper guard expired, got %q", viewAfterGuard.Runtime.PausedReason)
	}

	// One failing round after guard expiry must fire exactly one actionable offline event
	// and execute switch_sim successfully (switching active data to standby Slot 1).
	monMgr.ExecuteMonitorRound(context.Background(), mon.ID)
	select {
	case <-evDoneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-guard offline failover event")
	}

	evMu.Lock()
	gotEvents := append([]monitors.MonitorEvent(nil), events...)
	evMu.Unlock()
	if len(gotEvents) != 1 || gotEvents[0].Status != monitors.StatusOffline || gotEvents[0].IsRepeat {
		t.Fatalf("expected exactly 1 non-repeat offline event after helper guard expiry, got %+v", gotEvents)
	}

	mu.Lock()
	finalSlot := activeSlot
	gotSwitches := switchCalls
	gotReconnects := reconnectCalls
	mu.Unlock()
	if gotReconnects != 1 || gotSwitches != 1 || finalSlot != 1 {
		t.Fatalf("expected 1 reconnect, 1 switch_sim, and final activeSlot=1, got reconnects=%d switches=%d slot=%d", gotReconnects, gotSwitches, finalSlot)
	}

	audits, err := ruleStore.ListAuditLogs(20)
	if err != nil {
		t.Fatal(err)
	}
	var gotSwitchSuccess bool
	for _, a := range audits {
		if a.ActionType == "switch_sim" && a.ErrorCode == "skipped_transition_in_progress" {
			t.Fatalf("switch_sim must not be skipped_transition_in_progress once guard expired, got %+v", audits)
		}
		if a.ActionType == "switch_sim" && a.Status == "success" {
			gotSwitchSuccess = true
		}
	}
	if !gotSwitchSuccess {
		t.Fatalf("expected successful switch_sim audit entry after helper guard expiry, got %+v", audits)
	}
}
