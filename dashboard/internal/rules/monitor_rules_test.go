package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
