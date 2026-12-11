package rules

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

func startRealExecSSHServer(t *testing.T, observedCmds *[]string, mu *sync.Mutex) (string, int) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, reqs2, _ := nc.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &payload)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							*observedCmds = append(*observedCmds, payload.Cmd)
							mu.Unlock()

							// Simulate remote login shell vs requested bare interpreter:
							// execute the exact bare interpreter requested on the exec line (`sh -s`, `bash -s`, `zsh -s`)
							parts := strings.Fields(payload.Cmd)
							var cmd *exec.Cmd
							if len(parts) >= 2 {
								cmd = exec.Command(parts[0], parts[1:]...)
							} else {
								cmd = exec.Command(parts[0])
							}
							cmd.Stdin = ch
							var outBuf, errBuf bytes.Buffer
							cmd.Stdout = &outBuf
							cmd.Stderr = &errBuf
							runErr := cmd.Run()
							if outBuf.Len() > 0 {
								_, _ = ch.Write(outBuf.Bytes())
							}
							if errBuf.Len() > 0 {
								_, _ = ch.Stderr().Write(errBuf.Bytes())
							}
							exitCode := uint32(0)
							if runErr != nil {
								if ee, ok := runErr.(*exec.ExitError); ok {
									exitCode = uint32(ee.ExitCode())
								} else {
									exitCode = 1
								}
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitCode}))
							return
						}
					}()
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func startMockUbusSSHServer(t *testing.T, handler func(cmd string) (string, uint32)) (string, int) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							if strings.Contains(p.Cmd, "cat >") {
								_, _ = io.ReadAll(ch)
							}
							out, code := handler(p.Cmd)
							if out != "" {
								_, _ = ch.Write([]byte(out))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: code}))
							return
						}
					}()
				}
			}(c)
		}
	}()
	h, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return h, port
}

func setupEngineTestEnv(t *testing.T) (
	*credentials.Service,
	*webhooks.Service,
	*router.Connector,
	*cellular.Collector,
	*sms.Store,
	*Store,
	*Engine,
) {
	t.Helper()
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "rules-test-key")
	sqlDB, _ := db.Open(dir, vault)
	t.Cleanup(func() { _ = sqlDB.Close() })

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	cell := cellular.NewCollector(conn, sched, broker, red)
	smsStore := sms.NewStore(sqlDB)
	smsSyncer := sms.NewSyncer(smsStore, conn, cell, broker, red, logger, 5*time.Second, 10*time.Minute)
	smsSender := sms.NewSender(smsStore, conn, cell, broker, red, smsSyncer)
	ruleStore := NewStore(sqlDB)
	whSvc.SetRefLookup(ruleStore)
	runner := NewShellRunner(conn, credSvc)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, cell, smsSender, runner, broker, red, logger)
	return credSvc, whSvc, conn, cell, smsStore, ruleStore, engine
}

func TestEngineDryRunWebhooksSelfMSISDNRateLimitAndAuditRedaction(t *testing.T) {
	credSvc, whSvc, conn, _, _, ruleStore, engine := setupEngineTestEnv(t)

	var hits atomic.Int32
	var receivedRequestURI string
	var receivedBody string
	var mu sync.Mutex

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		receivedRequestURI = r.RequestURI
		receivedBody = string(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	whCred, err := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "Webhook Channel",
		RuleID: "webhook_channel",
		Config: &webhooks.OutboundConfig{
			Method:       http.MethodPost,
			Headers:      map[string]string{"X-Custom": "ok"},
			BodyTemplate: `{"sender":"{{sms.sender}}","msg":"{{sms.body}}"}`,
		},
		Secrets: &webhooks.OutboundSecretsInput{
			URL:           &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: whSrv.URL + "/{{secret.token}}/{{sms.sender}}?body={{sms.body}}"},
			Token:         &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: "SECRET_WEBHOOK_KEY"},
			SecretHeaders: map[string]*webhooks.SecretInput{"X-Secret-Auth": {Mode: webhooks.ModeReplace, Value: "TOP_SECRET"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dry-Run must return url_preview + header names ONLY and trigger ZERO HTTP hits
	dry := engine.DryRun(context.Background(), DryRunRequest{
		Expression: `sms.sender == "#Carrier Alert" and sms.body contains "line"`,
		Actions: []ActionConfig{
			{Type: "webhook", WebhookIDs: []string{whCred.ID}},
			{Type: "send_sms", Recipient: "{{sms.sender}}", SlotMode: "slot_1", Template: "reply"},
			{Type: "switch_sim", SwitchTarget: "slot_2"},
		},
		Sample: &DryRunSample{
			Sender: "#Carrier Alert",
			Slot:   1,
			Body:   "line 1 \"quoted\" \\ end",
		},
	})
	if !dry.Valid || !dry.Matched {
		t.Fatalf("expected valid matched dry-run, got %+v", dry)
	}
	if hits.Load() != 0 {
		t.Fatalf("dry-run must trigger zero webhook hits, got %d", hits.Load())
	}
	dryJSON, _ := json.Marshal(dry)
	if strings.Contains(string(dryJSON), "SECRET_WEBHOOK_KEY") || strings.Contains(string(dryJSON), "TOP_SECRET") {
		t.Fatalf("dry-run leaked webhook secret: %s", string(dryJSON))
	}
	if dry.ActionPreviews[0].Webhooks[0].URLPreview != strings.Replace(whSrv.URL, "http://", "http://", 1)+"/•••" {
		t.Fatalf("unexpected url_preview: %q", dry.ActionPreviews[0].Webhooks[0].URLPreview)
	}
	if dry.ActionPreviews[1].Status != "invalid_recipient" {
		t.Fatalf("expected invalid_recipient for alphanumeric {{sms.sender}}, got %s", dry.ActionPreviews[1].Status)
	}
	if dry.ActionPreviews[2].Status != "skipped_target_unregistered" {
		t.Fatalf("expected skipped_target_unregistered on empty slot 2, got %s", dry.ActionPreviews[2].Status)
	}

	// 2. Wire mock router so live EvaluateInbound has a valid cellular snapshot,
	// then test webhook URL path (%23Carrier%20Alert) + query escaping + JSON escaping
	mh, mp := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "===MODEM_STATUS===") {
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"iccid1\",\"status\":7,\"type\":0,\"technology\":5}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550101111\"}]}\n===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1,\"slot_priority\":[1,2]}}\n", 0
		}
		return "{}", 0
	})
	mCred, err := credSvc.Create(credentials.SaveRequest{
		Name:       "MockRouter",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: mh, Port: mp, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: mCred.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	_, err = ruleStore.SaveRule("", Rule{
		Name:                   "Webhook + Container Shell",
		Enabled:                true,
		Priority:               1,
		Expression:             `sms.sender == "#Carrier Alert"`,
		RateLimitCount:         2,
		RateLimitWindowSeconds: 300,
		Actions: []ActionConfig{
			{Type: "webhook", WebhookIDs: []string{whCred.ID}},
			{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: `printf '%s' "$SMS_EVENT_JSON"`},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	secretSMSBody := "Line1 \"quote\"\nLine2 \\ slash SECRET_SMS_MARKER"
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID:        "sms-100",
		Slot:      1,
		Sender:    "#Carrier Alert",
		SenderTOA: "d0 alphanumeric",
		Body:      secretSMSBody,
	})

	if hits.Load() != 1 {
		t.Fatalf("expected 1 live webhook hit, got %d", hits.Load())
	}
	mu.Lock()
	gotURI := receivedRequestURI
	gotBody := receivedBody
	mu.Unlock()
	if !strings.Contains(gotURI, "/SECRET_WEBHOOK_KEY/%23Carrier%20Alert?") {
		t.Fatalf("expected path-escaped #Carrier Alert -> %%23Carrier%%20Alert, got %q", gotURI)
	}
	var parsedBody map[string]string
	if err := json.Unmarshal([]byte(gotBody), &parsedBody); err != nil {
		t.Fatalf("webhook rendered invalid JSON: %v (%s)", err, gotBody)
	}
	if parsedBody["sender"] != "#Carrier Alert" || parsedBody["msg"] != secretSMSBody {
		t.Fatalf("unexpected webhook JSON fields: %+v", parsedBody)
	}

	// Verify audit logs store byte counts and NEVER store SMS_EVENT_JSON or SMS body text
	logs, err := ruleStore.ListAuditLogs(20)
	if err != nil || len(logs) < 2 {
		t.Fatalf("expected audit logs, got %+v err=%v", logs, err)
	}
	auditJSON, _ := json.Marshal(logs)
	if strings.Contains(string(auditJSON), "SECRET_SMS_MARKER") || strings.Contains(string(auditJSON), "#Carrier Alert") {
		t.Fatalf("audit log leaked SMS text/sender: %s", string(auditJSON))
	}
	if logs[0].StdoutBytes == 0 && logs[1].StdoutBytes == 0 {
		t.Fatalf("expected non-zero stdout_bytes recorded for exec_shell printing SMS_EVENT_JSON: %+v", logs)
	}

	// 3. Rate limiting on 3rd hit (limit=2)
	engine.EvaluateInbound(context.Background(), sms.Message{ID: "sms-101", Slot: 1, Sender: "#Carrier Alert", Body: "2nd"})
	engine.EvaluateInbound(context.Background(), sms.Message{ID: "sms-102", Slot: 1, Sender: "#Carrier Alert", Body: "3rd"})
	logsAfter, _ := ruleStore.ListAuditLogs(20)
	var foundRateLimited bool
	for _, l := range logsAfter {
		if l.Status == "rate_limited" {
			foundRateLimited = true
		}
	}
	if !foundRateLimited {
		t.Fatal("expected rate_limited audit entry on 3rd hit")
	}

	// 4. Self-MSISDN blocking & DSDS standby switch_sim check + EvaluateInbound guards
	selfSnap := cellular.Snapshot{
		CurrentSimSlot: 1,
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 1, ICCID: "iccid1", SIMStatus: 7, MSISDN: "+15550101111"},
			{Slot: 2, ICCID: "iccid2", SIMStatus: 7, MSISDN: ""},
		},
	}
	if !isSelfMSISDN("15550101111", selfSnap) || !isSelfMSISDN("+15550101111", selfSnap) {
		t.Fatal("expected self MSISDN match regardless of leading +")
	}
	if !isSlotRegistered(selfSnap, 2) {
		t.Fatal("expected registered DSDS standby Slot 2 (iccid != '' && sim_status == 7) to pass")
	}

	// EvaluateInbound integration check for invalid_recipient, blocked_self_msisdn, and skipped_target_unregistered
	guardRule, err := ruleStore.SaveRule("", Rule{
		Name:       "Guard Verification Rule",
		Enabled:    true,
		Priority:   10,
		Expression: `sms.body contains "guardcheck"`,
		Actions: []ActionConfig{
			{Type: "send_sms", Recipient: "{{sms.sender}}", SlotMode: "slot_1", Template: "ack"},
			{Type: "switch_sim", SwitchTarget: "slot_2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID:     "sms-guard-1",
		Slot:   1,
		Sender: "#Carrier Alert",
		Body:   "guardcheck",
	})
	// Direct executeAction check with populated selfSnap for blocked_self_msisdn
	selfEV := EventValues{}
	selfMsg := sms.Message{ID: "sms-guard-2", Slot: 1}
	selfEntry := engine.executeAction(
		context.Background(),
		"exec-self-1",
		TriggerTypeInboundSMS,
		"sms-guard-2",
		"sms-guard-2",
		1,
		&selfSnap,
		*guardRule,
		0,
		ActionConfig{Type: "send_sms", Recipient: "+15550101111", SlotMode: "slot_1", Template: "loop"},
		&selfEV,
		&selfMsg,
		nil,
		nil,
		"",
		time.Time{},
	)
	if selfEntry.ErrorCode != "blocked_self_msisdn" {
		t.Fatalf("expected blocked_self_msisdn, got %+v", selfEntry)
	}

	guardLogs, _ := ruleStore.ListAuditLogs(20)
	var sawInvalidRecip, sawSkippedUnreg bool
	for _, gl := range guardLogs {
		if gl.SMSID == "sms-guard-1" && gl.ErrorCode == "invalid_recipient" {
			sawInvalidRecip = true
		}
		if gl.SMSID == "sms-guard-1" && gl.ErrorCode == "skipped_target_unregistered" {
			sawSkippedUnreg = true
		}
	}
	if !sawInvalidRecip || !sawSkippedUnreg {
		t.Fatalf("expected invalid_recipient and skipped_target_unregistered in EvaluateInbound audit logs, got %+v", guardLogs)
	}
}

func TestAdversarialShellRunnerPOSIXAndContainerIsolation(t *testing.T) {
	t.Setenv("APP_SECRET_KEY", "SHOULD_NEVER_LEAK")
	t.Setenv("DASHBOARD_PASSWORD", "SHOULD_NEVER_LEAK_PW")

	var mu sync.Mutex
	var observedCmds []string
	host, port := startRealExecSSHServer(t, &observedCmds, &mu)

	credSvc, _, _, _, _, _, engine := setupEngineTestEnv(t)
	runner := engine.runner

	ev := EventValues{
		SMSID:              "sms-adv-1",
		SMSSlot:            1,
		SMSSimName:         "SIM 1",
		SMSSender:          "#Carrier Alert",
		SMSSenderTOA:       "d0 alphanumeric",
		SMSBody:            "$(id) `uname` \\ ' \" \nLine2 $HOME",
		SMSTimestamp:       "2026-11-25 18:00:00",
		CellularActiveSlot: 2,
		Captures:           []string{"full", "cap1"},
	}

	// Test sh, bash, zsh, and fish (where installed) over real SSH exec boundary
	shellsToTest := []string{"sh", "bash"}
	if _, err := exec.LookPath("zsh"); err == nil {
		shellsToTest = append(shellsToTest, "zsh")
	}
	if _, err := exec.LookPath("fish"); err == nil {
		shellsToTest = append(shellsToTest, "fish")
	}

	for _, sh := range shellsToTest {
		t.Run("external_ssh_"+sh, func(t *testing.T) {
			cred, err := credSvc.Create(credentials.SaveRequest{
				Name:       "Host-" + sh,
				Type:       credentials.TypeSSH,
				SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: sh},
				SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
			})
			if err != nil {
				t.Fatal(err)
			}

			// Adversarial payload check: verify literal SMS_SENDER and SMS_BODY without command substitution
			script := `
[ "$SMS_SENDER" = "#Carrier Alert" ] || exit 11
EXPECTED_BODY='$(id) ` + "`uname`" + ` \ '\'' " 
Line2 $HOME'
[ "$SMS_BODY" = "$EXPECTED_BODY" ] || exit 12
printf 'OK:%s' "$SMS_MATCH_1"
`
			if sh == "fish" {
				script = `test "$SMS_SENDER" = "#Carrier Alert"; or exit 11
string match -q '*$(id)*' -- "$SMS_BODY"; or exit 12
printf 'OK:%s' "$SMS_MATCH_1"`
			}
			res := runner.Run(context.Background(), TargetExternalSSH, "", cred.ID, script, 5, ev)
			if res.Status != "success" || res.ExitCode != 0 {
				t.Fatalf("%s adversarial script failed: %+v", sh, res)
			}

			// Comment-only script must exit 0
			resComment := runner.Run(context.Background(), TargetExternalSSH, "", cred.ID, "# just a comment", 5, ev)
			if resComment.Status != "success" || resComment.ExitCode != 0 {
				t.Fatalf("%s comment-only script failed: %+v", sh, resComment)
			}
		})
	}

	// Verify SSH exec commands were strictly bare "<shell> -s" (never -c, never SMS text)
	mu.Lock()
	cmds := append([]string(nil), observedCmds...)
	mu.Unlock()
	for _, c := range cmds {
		if strings.Contains(c, "-c") || strings.Contains(c, "Carrier") || strings.Contains(c, "uname") {
			t.Fatalf("SSH exec command line leaked arguments or -c: %q", c)
		}
	}

	// Verify container target isolates APP_SECRET_KEY and DASHBOARD_PASSWORD
	resIso := runner.Run(context.Background(), TargetContainer, "sh", "", `
[ -z "${APP_SECRET_KEY:-}" ] || exit 21
[ -z "${DASHBOARD_PASSWORD:-}" ] || exit 22
[ "$SMS_SENDER" = "#Carrier Alert" ] || exit 23
`, 5, ev)
	if resIso.Status != "success" || resIso.ExitCode != 0 {
		t.Fatalf("container env isolation failed: %+v", resIso)
	}

	// Verify Fish stdin payload formatting works cleanly
	interp, fishStdin, err := BuildStdinPayload("fish", ev, "# comment only\ntest \"$SMS_SENDER\" = \"#Carrier Alert\"; or exit 31\necho $SMS_BODY")
	if err != nil || interp != "fish" || !strings.Contains(fishStdin, `set -gx SMS_SENDER '#Carrier Alert'`) || !strings.Contains(fishStdin, "end </dev/null") {
		t.Fatalf("unexpected fish stdin payload: interp=%q err=%v\n%s", interp, err, fishStdin)
	}
}

func TestRuleEditPreservesPriorityDebugLogsAndCellularUnavailableGuard(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "rule-extra-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	var logBuf bytes.Buffer
	red := redact.NewRedactor()
	logger := redact.NewLogger(&logBuf, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	cellCol := cellular.NewCollector(conn, sched, broker, red)
	smsStore := sms.NewStore(sqlDB)
	ruleStore := NewStore(sqlDB)
	whSvc.SetRefLookup(ruleStore)

	// Multi-webhook failing HTTP status must NOT be overwritten by a succeeding channel's 200
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvFail.Close()
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srvOK.Close()

	whFail, _ := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "WH-Fail",
		RuleID: "wh_fail",
		Secrets: &webhooks.OutboundSecretsInput{
			URL:           &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: srvFail.URL + "/fail"},
			SecretHeaders: map[string]*webhooks.SecretInput{"X-Top-Secret": {Mode: webhooks.ModeReplace, Value: "s3cr3t"}},
		},
		Config: &webhooks.OutboundConfig{
			Method:  http.MethodPost,
			Headers: map[string]string{"X-Non-Secret": "ok"},
		},
	})
	whOK, _ := whSvc.CreateOutbound(webhooks.OutboundSaveRequest{
		Name:   "WH-OK",
		RuleID: "wh_ok",
		Secrets: &webhooks.OutboundSecretsInput{
			URL: &webhooks.SecretInput{Mode: webhooks.ModeReplace, Value: srvOK.URL + "/ok"},
		},
	})

	r1, err := ruleStore.SaveRule("", Rule{
		Name:        "Rule One",
		Enabled:     true,
		StopOnMatch: true,
		Expression:  `sms.slot eq 1`,
		Actions: []ActionConfig{
			{Type: typeOrDefault("webhook"), WebhookIDs: []string{whFail.ID, whOK.ID}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ruleStore.SaveRule("", Rule{
		Name:       "Rule Two",
		Enabled:    true,
		Expression: `cellular.active_slot eq 1`,
		Actions:    []ActionConfig{{Type: "exec_shell", Target: TargetContainer, ContainerShell: "sh", Script: "echo ok"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Updating r1 without passing Priority MUST preserve r1.Priority == 1 (must NOT demote below r2!)
	updated1, err := ruleStore.SaveRule(r1.ID, Rule{
		Name:        "Rule One Renamed",
		Enabled:     true,
		StopOnMatch: true,
		Expression:  `sms.slot eq 1`,
		Actions:     r1.Actions,
	})
	if err != nil || updated1.Priority != r1.Priority || updated1.Priority >= r2.Priority {
		t.Fatalf("expected edit without priority to preserve priority %d < %d, got %d (err=%v)", r1.Priority, r2.Priority, updated1.Priority, err)
	}

	// Invalid enum action validation
	if _, err := ruleStore.SaveRule("", Rule{
		Name:       "BadEnum",
		Enabled:    true,
		Expression: `sms.slot eq 1`,
		Actions:    []ActionConfig{{Type: "send_sms", Recipient: "+15550100123", SlotMode: "invalid_mode", Template: "hi"}},
	}); err == nil {
		t.Fatal("expected unsupported slot_mode validation error")
	}

	// Wire mock router so r1 executes webhook fan-out with full redacted debug logs
	mh, mp := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "===MODEM_STATUS===") {
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"iccid1\",\"status\":7,\"type\":0,\"technology\":5}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550101111\"}]}\n===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1,\"slot_priority\":[1,2]}}\n", 0
		}
		return "{}", 0
	})
	mCred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "MockRouterDebug",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: mh, Port: mp, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: mCred.ID, Enabled: true}})

	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, cellCol, nil, NewShellRunner(conn, credSvc), broker, red, logger)

	// Dry-Run must omit secret header keys from header_names
	dr := engine.DryRun(context.Background(), DryRunRequest{
		Expression: `sms.slot eq 1`,
		Actions:    []ActionConfig{{Type: "webhook", WebhookIDs: []string{whFail.ID}}},
		Sample:     &DryRunSample{Sender: "+15550100123", Slot: 1, Body: "OTP 999999"},
	})
	if !dr.Valid || len(dr.ActionPreviews) != 1 || len(dr.ActionPreviews[0].Webhooks) != 1 {
		t.Fatalf("unexpected dry-run result: %+v", dr)
	}
	hdrs := dr.ActionPreviews[0].Webhooks[0].HeaderNames
	if len(hdrs) != 1 || hdrs[0] != "X-Non-Secret" {
		t.Fatalf("expected only non-secret header names in DryRun, got %v", hdrs)
	}

	// Evaluating live SMS triggers r1 (multi-webhook fails with HTTP 500 preserved) and writes redacted debug/info logs;
	// if r1 didn't stop, r2 would fail with cellular_snapshot_unavailable when router disconnected
	if err := smsStore.MarkInitialBackfillDone(); err != nil {
		t.Fatal(err)
	}
	_, msg, _ := smsStore.UpsertInbound(sms.Message{
		ID:            "sms-log-1",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "+15550100123",
		Body:          "Secret OTP 654321",
		SpoolDir:      "incoming",
		SpoolBasename: "GSM1.99",
		ContentHash:   "h99",
		Status:        "received",
		ReceivedAt:    time.Now().UTC().Format(time.RFC3339),
	})
	_ = msg
	savedMsg, _ := smsStore.Get("sms-log-1")
	engine.EvaluateInbound(context.Background(), *savedMsg)

	logs, _ := ruleStore.ListAuditLogs(10)
	if len(logs) == 0 || logs[0].Status != "failed" || logs[0].HTTPStatus == nil || *logs[0].HTTPStatus != 500 {
		t.Fatalf("expected audit log to preserve HTTP 500 failure across multi-webhook fan-out, got %+v", logs)
	}

	// Application logs must contain sms_id and status while never leaking phone number or SMS body
	logText := logBuf.String()
	if !strings.Contains(logText, "sms-log-1") || !strings.Contains(logText, "automation action executed") {
		t.Fatalf("expected structured rule execution logs with event IDs and status, got:\n%s", logText)
	}
	if strings.Contains(logText, "15550100123") || strings.Contains(logText, "654321") || strings.Contains(logText, "s3cr3t") {
		t.Fatalf("logs leaked PII or secret:\n%s", logText)
	}

	// Disabling r1 and adding an SMS-only fixed-slot rule, then disconnecting router -> BOTH rules must fail with cellular_snapshot_unavailable
	_, _ = ruleStore.SaveRule(r1.ID, Rule{
		Name:       r1.Name,
		Enabled:    false,
		Expression: r1.Expression,
		Actions:    r1.Actions,
	})
	_, _ = ruleStore.SaveRule("", Rule{
		Name:       "SMS-only Fixed Slot",
		Enabled:    true,
		Priority:   3,
		Expression: `sms.slot eq 1`,
		Actions:    []ActionConfig{{Type: "send_sms", Recipient: "{{sms.sender}}", SlotMode: "slot_1", Template: "pong"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), nil)
	cellCol.Invalidate()

	_, _, _ = smsStore.UpsertInbound(sms.Message{
		ID:            "sms-cell-2",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "+15550100123",
		Body:          "test",
		SpoolDir:      "incoming",
		SpoolBasename: "GSM1.100",
		ContentHash:   "h100",
		Status:        "received",
		ReceivedAt:    time.Now().UTC().Format(time.RFC3339),
	})
	savedMsg2, _ := smsStore.Get("sms-cell-2")
	engine.EvaluateInbound(context.Background(), *savedMsg2)
	logs2, _ := ruleStore.ListAuditLogs(10)
	var unavailCount int
	for _, lg := range logs2 {
		if lg.SMSID == "sms-cell-2" && lg.ErrorCode == "cellular_snapshot_unavailable" {
			unavailCount++
		}
	}
	if unavailCount != 2 {
		t.Fatalf("expected BOTH cellular and SMS-only rules to fail closed with cellular_snapshot_unavailable when disconnected, got count=%d logs=%+v", unavailCount, logs2)
	}
}

func TestPostSwitchRefreshFailureCachedSelfMSISDNStalledExternalSSHAndFullDebugLogRedaction(t *testing.T) {
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "round3-rules-test")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()

	var logBuf bytes.Buffer
	red := redact.NewRedactor()
	logger := redact.NewLogger(&logBuf, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	cfg := router.DefaultConnectorConfig(5)
	cfg.SwitchPollInterval = 25 * time.Millisecond
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	cellCol := cellular.NewCollector(conn, sched, broker, red)
	cellCol.SetLogger(logger)
	smsStore := sms.NewStore(sqlDB)
	smsSyncer := sms.NewSyncer(smsStore, conn, cellCol, broker, red, logger, 5*time.Second, 10*time.Minute)
	smsSender := sms.NewSender(smsStore, conn, cellCol, broker, red, smsSyncer)
	ruleStore := NewStore(sqlDB)
	whSvc := webhooks.NewService(sqlDB, vault, red)
	whSvc.SetRefLookup(ruleStore)
	runner := NewShellRunner(conn, credSvc)
	engine := NewEngine(ruleStore, smsStore, credSvc, whSvc, conn, cellCol, smsSender, runner, broker, red, logger)

	const mockInboundSpool = "From: +15550105555\nFrom_TOA: 91 international\nSent: 26-11-25 17:59:58\nReceived: 26-11-25 17:59:58\nSlot: 1\nAlphabet: UTF-8\n\nPRIVATE_OTP_987654"
	var mu sync.Mutex
	var failBatchAfterSwitch atomic.Bool
	var sentSMSCount atomic.Int32
	activeSlot := 1
	vh, vp := startMockUbusSSHServer(t, func(cmd string) (string, uint32) {
		mu.Lock()
		cur := activeSlot
		mu.Unlock()
		switch {
		case strings.Contains(cmd, "===MODEM_STATUS==="):
			if failBatchAfterSwitch.Load() {
				return "ubus error", 1
			}
			return "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n" +
				"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7,\"type\":0,\"technology\":5}]}\n" +
				"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"imsi\":\"001010000000001\",\"phone_number\":\"+15550101111\"},{\"slot\":2,\"imsi\":\"001010000000002\",\"phone_number\":\"+15550102222\"}]}\n" +
				"===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n" +
				"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + ",\"slot_priority\":[1,2]}}\n" +
				"===MODEM_CONFIG===\n{\"slot_feature\":{\"bcpu_p0133_v2c7c\":{\"failover\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + "}}}}\n", 0
		case strings.Contains(cmd, "set_feature_config"):
			if strings.Contains(cmd, `"current_sim":2`) {
				mu.Lock()
				activeSlot = 2
				failBatchAfterSwitch.Store(true)
				mu.Unlock()
			}
			return `{"ok":true,"changed":true}`, 0
		case strings.Contains(cmd, "===MS==="):
			return "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(cur) + ",\"status\":7}]}\n", 0
		case strings.Contains(cmd, "===CLOCK==="):
			return "===CLOCK===\n2026-11-25 18:00:00 +0800\n===STAT===\n/etc/spool/sms/incoming/GSM1.in1 " + strconv.Itoa(len(mockInboundSpool)) + " 1700000000\n", 0
		case strings.HasPrefix(cmd, "cat "):
			return mockInboundSpool, 0
		case strings.Contains(cmd, "outgoing/dash_"):
			sentSMSCount.Add(1)
			return "", 0
		}
		return "{}", 0
	})

	cred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "LiveMock",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: vh, Port: vp, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "MY_SUPER_SECRET_PW"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: cred.ID, Enabled: true}})

	// Seed snapshot + test syncer ingestion logging under debug without triggering automation
	if _, err := cellCol.EnsureFresh(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := smsSyncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 1. Direct executeAction(send_sms) with an empty invalidated snapshot still enforces cached self-MSISDN guard
	evSelf := EventValues{}
	msgSelf := sms.Message{ID: "sms-self-cached", Slot: 1}
	selfEntry := engine.executeAction(
		context.Background(),
		"exec-self-cached",
		TriggerTypeInboundSMS,
		"sms-self-cached",
		"sms-self-cached",
		1,
		&cellular.Snapshot{},
		Rule{ID: "r-self", Name: "Self"},
		0,
		ActionConfig{Type: "send_sms", Recipient: "+15550101111", SlotMode: "slot_1", Template: "hi"},
		&evSelf,
		&msgSelf,
		nil,
		nil,
		"",
		time.Time{},
	)
	if selfEntry.ErrorCode != "blocked_self_msisdn" {
		t.Fatalf("expected cached self-MSISDN guard to block even with empty snap, got %+v", selfEntry)
	}

	// 2. [switch_sim(slot_2), send_sms(active_data_slot)] when post-switch EnsureFresh fails ->
	// switch_sim succeeds, send_sms FAILS CLOSED with cellular_snapshot_unavailable (must NOT send on Slot 1!)
	_, err := ruleStore.SaveRule("", Rule{
		Name:       "Switch Then Send Active",
		Enabled:    true,
		Priority:   1,
		Expression: `sms.body contains "OTP"`,
		Actions: []ActionConfig{
			{Type: "switch_sim", SwitchTarget: "slot_2"},
			{Type: "send_sms", Recipient: "+15550109999", SlotMode: "active_data_slot", Template: "switched"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.EvaluateInbound(context.Background(), sms.Message{
		ID:     "sms-switch-failpost",
		Slot:   1,
		Sender: "+15550105555",
		Body:   "PRIVATE_OTP_987654",
	})
	if sentSMSCount.Load() != 0 {
		t.Fatalf("expected send_sms on active_data_slot NOT to dispatch on old Slot 1 when post-switch refresh failed, got sends=%d", sentSMSCount.Load())
	}
	logs, _ := ruleStore.ListAuditLogs(10)
	var sawSwitchOK, sawSendUnavail bool
	for _, lg := range logs {
		if lg.SMSID == "sms-switch-failpost" && lg.ActionType == "switch_sim" && lg.Status == "success" {
			sawSwitchOK = true
		}
		if lg.SMSID == "sms-switch-failpost" && lg.ActionType == "send_sms" && lg.ErrorCode == "cellular_snapshot_unavailable" {
			sawSendUnavail = true
		}
	}
	if !sawSwitchOK || !sawSendUnavail {
		t.Fatalf("expected switch_sim=success and send_sms=cellular_snapshot_unavailable, got logs=%+v", logs)
	}

	// 3. Stalled external SSH NewSession is bounded by TimeoutSeconds
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	stallLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = stallLn.Close() }()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for range chans {
					time.Sleep(2 * time.Second)
				}
			}(c)
		}
	}()
	shHost, shPortStr, _ := net.SplitHostPort(stallLn.Addr().String())
	shPort, _ := strconv.Atoi(shPortStr)
	stallCred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "StallExt",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: shHost, Port: shPort, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	startStall := time.Now()
	stallRes := runner.Run(context.Background(), TargetExternalSSH, "", stallCred.ID, "echo hi", 1, EventValues{})
	if stallRes.ErrorCode != "timeout" || time.Since(startStall) > 2*time.Second {
		t.Fatalf("expected stalled external SSH NewSession to timeout cleanly within budget, got res=%+v elapsed=%v", stallRes, time.Since(startStall))
	}

	// 4. Multi-component debug log redaction check (connector, syncer, cellular control, rules engine)
	allLogs := logBuf.String()
	for _, mustContain := range []string{"ingested inbound sms", "dispatched data SIM switch", "automation action executed"} {
		if !strings.Contains(allLogs, mustContain) {
			t.Fatalf("expected debug log coverage containing %q, got:\n%s", mustContain, allLogs)
		}
	}
	for _, secret := range []string{"MY_SUPER_SECRET_PW", "PRIVATE_OTP_987654", "15550105555", "15550101111", "15550102222", "89010000000000000001", "001010000000001"} {
		if strings.Contains(allLogs, secret) {
			t.Fatalf("multi-component debug logs leaked secret/PII %q:\n%s", secret, allLogs)
		}
	}

	// 5. DryRun with unknown SMS ID returns diagnostic error instead of fake Slot 1 evaluation
	badDry := engine.DryRun(context.Background(), DryRunRequest{
		Expression: `sms.slot eq 1`,
		SMSID:      "non-existent-sms-id",
	})
	if badDry.Valid || badDry.Diagnostic == nil || !strings.Contains(badDry.Diagnostic.Message, "not found") {
		t.Fatalf("expected DryRun with unknown sms_id to fail with diagnostic, got %+v", badDry)
	}

	// 6. Switch timeout inside multi-action rule MUST invalidate snap so follow-up send_sms fails closed instead of sending on pre-switch slot
	// Note: mock's activeSlot is now 2 and only flips on set_feature_config current_sim:2, so switching to slot_1 never confirms within 20ms.
	snapPreTimeout := cellular.Snapshot{
		Available:      true,
		CurrentSimSlot: 2,
		Slots: []cellular.SIMSlotSnapshot{
			{Slot: 1, ICCID: "89010000000000000001", SIMStatus: 7, MSISDN: "+15550101111"},
			{Slot: 2, ICCID: "89010000000000000002", SIMStatus: 7, MSISDN: "+15550102222"},
		},
	}
	evTimeout := EventValues{CellularActiveSlot: 2}
	msgTimeout := sms.Message{ID: "sms-timeout-seq", Slot: 2}
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer timeoutCancel()
	timeOutEntry := engine.executeAction(
		timeoutCtx,
		"exec-timeout-seq",
		TriggerTypeInboundSMS,
		"sms-timeout-seq",
		"sms-timeout-seq",
		2,
		&snapPreTimeout,
		Rule{ID: "r-to", Name: "TimeoutRule"},
		0,
		ActionConfig{Type: "switch_sim", SwitchTarget: "slot_1"},
		&evTimeout,
		&msgTimeout,
		nil,
		nil,
		"",
		time.Time{},
	)
	if timeOutEntry.ErrorCode != "switch_timeout" {
		t.Fatalf("expected switch_timeout entry, got %+v", timeOutEntry)
	}
	if snapPreTimeout.Available || snapPreTimeout.CurrentSimSlot != 0 {
		t.Fatalf("expected timed-out switch_sim to invalidate snapshot for subsequent actions, got %+v", snapPreTimeout)
	}
	msgFollow := sms.Message{ID: "sms-timeout-seq", Slot: 1}
	followUpSend := engine.executeAction(
		context.Background(),
		"exec-timeout-seq",
		TriggerTypeInboundSMS,
		"sms-timeout-seq",
		"sms-timeout-seq",
		1,
		&snapPreTimeout,
		Rule{ID: "r-to", Name: "TimeoutRule"},
		1,
		ActionConfig{Type: "send_sms", Recipient: "+15550109999", SlotMode: "active_data_slot", Template: "should-not-send"},
		&evTimeout,
		&msgFollow,
		nil,
		nil,
		"",
		time.Time{},
	)
	if followUpSend.ErrorCode != "cellular_snapshot_unavailable" {
		t.Fatalf("expected post-timeout send_sms on active_data_slot to fail closed with cellular_snapshot_unavailable, got %+v", followUpSend)
	}
}

func typeOrDefault(t string) string { return t }
