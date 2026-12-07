package main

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
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/config"
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/rules"
)

func startMockMainSSHServer(t *testing.T) (string, int) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer func() { _ = ch.Close() }()
						for req := range chReqs {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Cmd string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							stdinBytes, _ := io.ReadAll(ch)
							stdinStr := string(stdinBytes)
							cmd := payload.Cmd

							var out string
							switch {
							case cmd == "sh -s" && strings.Contains(stdinStr, "META|"):
								out = "META|1|true|rmnet_data0|10.0.0.2||10.0.0.1|\nPROBE|0|fail|http_timeout|5000|0|0|\n"
							case strings.Contains(cmd, "===MODEM_STATUS==="):
								out = "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":1}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"imsi\":\"001010000000001\",\"phone_number\":\"\"}]}\n" +
									"===CM_1===\n{\"cms\":[{\"slot\":1,\"status\":7}]}\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1,\"slot_priority\":[1,2]}}\n" +
									"===MODEM_CONFIG===\n{\"slot_feature\":{\"bcpu_p0133_v2c7c\":{\"failover\":{\"enable_switch\":false,\"current_sim\":1}}}}\n"
							case strings.Contains(cmd, "===CLOCK==="):
								out = "===CLOCK===\n2026-12-07 14:00:00 +0800\n===STAT===\n"
							default:
								out = "ok\n"
							}
							if out != "" {
								_, _ = ch.Write([]byte(out))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: 0}))
							return
						}
					}()
				}
			}(raw)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestMainAssembledAppMonitorRuleAuditE2E(t *testing.T) {
	host, port := startMockMainSSHServer(t)

	cfg := config.Config{
		Port:                        "0",
		DataDir:                     t.TempDir(),
		AppSecretKey:                "main-e2e-test-secret",
		AuthDisabled:                true,
		LogLevel:                    "warn",
		SwitchReconnectGraceSeconds: 60,
		AutomationMaxSMSAge:         10 * time.Minute,
		ShellMaxOutputBytes:         64 * 1024,
	}
	red := redact.NewRedactor(cfg.AppSecretKey)
	logger := redact.NewLogger(&bytes.Buffer{}, "warn", red)

	app, err := assembleApp(cfg, logger, red)
	if err != nil {
		t.Fatalf("assembleApp failed: %v", err)
	}
	defer func() { _ = app.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := app.Start(ctx); err != nil {
		t.Fatalf("app.Start failed: %v", err)
	}

	ts := httptest.NewServer(app.Handler)
	defer ts.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	doJSON := func(method, path, body string) (int, []byte) {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rBody)
		if err != nil {
			t.Fatal(err)
		}
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}

	// 1. Create SSH credential & attach active router endpoint
	code, credBody := doJSON(http.MethodPost, "/api/credentials", `{
		"name":"Mock Mudi7",
		"type":"ssh",
		"ssh_config":{"host":"`+host+`","port":`+strconv.Itoa(port)+`,"username":"root","shell":"sh","auth_mode":"password"},
		"ssh_secrets":{"password":{"mode":"replace","value":"pw"}}
	}`)
	if code != http.StatusCreated {
		t.Fatalf("create credential expected 201, got %d: %s", code, string(credBody))
	}
	var credResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(credBody, &credResp); err != nil {
		t.Fatal(err)
	}
	code, epBody := doJSON(http.MethodPut, "/api/router/endpoints", `{"endpoints":[{"credential_id":"`+credResp.ID+`","priority":1,"enabled":true}]}`)
	if code != http.StatusOK {
		t.Fatalf("set endpoints expected 200, got %d: %s", code, string(epBody))
	}

	// 2. Create disabled Monitor (interval_sec=5, fail_threshold=1)
	code, monBody := doJSON(http.MethodPost, "/api/automation/monitors", `{
		"name":"Main E2E Health",
		"rule_id":"main_e2e_health",
		"enabled":false,
		"executor":"router_cellular",
		"policy":"any_pass",
		"interval_sec":5,
		"fail_threshold":1,
		"recover_threshold":1,
		"post_switch_grace_sec":0,
		"probes":[{"type":"http","url":"https://cp.cloudflare.com/generate_204","expected_statuses":[204],"timeout_sec":2}]
	}`)
	if code != http.StatusCreated {
		t.Fatalf("create monitor expected 201, got %d: %s", code, string(monBody))
	}
	var monView monitors.MonitorView
	if err := json.Unmarshal(monBody, &monView); err != nil {
		t.Fatal(err)
	}

	// 3. Create enabled scoped network_monitor rule -> container shell "echo ok"
	code, ruleBody := doJSON(http.MethodPost, "/api/rules", `{
		"name":"Main E2E Trigger",
		"enabled":true,
		"priority":1,
		"kind":"trigger",
		"trigger_source":"network_monitor",
		"network_monitor_id":"`+monView.ID+`",
		"expression":"monitor.status eq \"offline\" and monitor.slot eq 1",
		"stop_on_match":true,
		"actions":[{"type":"exec_shell","target":"container","container_shell":"sh","script":"echo ok"}]
	}`)
	if code != http.StatusCreated {
		t.Fatalf("create rule expected 201, got %d: %s", code, string(ruleBody))
	}

	// 4. Enable the Monitor -> first round runs immediately and triggers offline -> rule execution -> audit log
	code, updBody := doJSON(http.MethodPut, "/api/automation/monitors/"+monView.ID, `{
		"name":"Main E2E Health",
		"rule_id":"main_e2e_health",
		"enabled":true,
		"executor":"router_cellular",
		"policy":"any_pass",
		"interval_sec":5,
		"fail_threshold":1,
		"recover_threshold":1,
		"post_switch_grace_sec":0,
		"probes":[{"type":"http","url":"https://cp.cloudflare.com/generate_204","expected_statuses":[204],"timeout_sec":2}]
	}`)
	if code != http.StatusOK {
		t.Fatalf("enable monitor expected 200, got %d: %s", code, string(updBody))
	}

	deadline := time.Now().Add(8 * time.Second)
	var matched bool
	for time.Now().Before(deadline) {
		c, aBody := doJSON(http.MethodGet, "/api/rules/audit?trigger_type=network_monitor", "")
		if c == http.StatusOK {
			var auditResp struct {
				Logs []rules.AuditEntry `json:"logs"`
			}
			_ = json.Unmarshal(aBody, &auditResp)
			for _, lg := range auditResp.Logs {
				if lg.TriggerType == rules.TriggerTypeNetworkMonitor && lg.ActionType == "exec_shell" && lg.Status == "success" {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !matched {
		_, lastAudit := doJSON(http.MethodGet, "/api/rules/audit?limit=10", "")
		_, lastMons := doJSON(http.MethodGet, "/api/automation/monitors", "")
		t.Fatalf("timed out waiting for network_monitor audit entry; audit=%s monitors=%s", string(lastAudit), string(lastMons))
	}

	code, ovBody := doJSON(http.MethodGet, "/api/automation/overview", "")
	if code != http.StatusOK {
		t.Fatalf("overview expected 200, got %d", code)
	}
	var ov struct {
		Monitors monitors.OverviewCounts `json:"monitors"`
	}
	if err := json.Unmarshal(ovBody, &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Monitors.Total != 1 || ov.Monitors.Enabled != 1 || ov.Monitors.Offline != 1 {
		t.Fatalf("expected overview monitors total=1 enabled=1 offline=1, got %+v", ov.Monitors)
	}
}
