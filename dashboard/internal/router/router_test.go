package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/auth"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/server"
)

type mockSSHBehavior struct {
	accepting       atomic.Bool
	keepaliveOK     atomic.Bool
	hangKeepalive   atomic.Bool
	stallNewSession atomic.Bool
	concurrentAT    atomic.Int32
	maxConcurrentAT atomic.Int32
	cmdDelay        time.Duration
	hangATOnce      atomic.Bool
	execHandler     func(cmd string) (stdout string, exitCode uint32)
	execFull        func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32
}

func startMockSSH(t *testing.T, beh *mockSSHBehavior, user, pass string) (string, int) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(p) == pass {
				return &ssh.Permissions{}, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	cfg.AddHostKey(hostSigner)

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
			if !beh.accepting.Load() {
				_ = conn.Close()
				continue
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go func() {
					for req := range reqs {
						if req.Type == "keepalive@openssh.com" {
							if beh.hangKeepalive.Load() {
								time.Sleep(500 * time.Millisecond)
								continue
							}
							if req.WantReply {
								_ = req.Reply(beh.keepaliveOK.Load(), nil)
							}
							continue
						}
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
					}
				}()
				for newChan := range chans {
					if beh.stallNewSession.Load() {
						// Accept transport keepalives while never answering session channel open until closed.
						time.Sleep(2 * time.Second)
						continue
					}
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = ch.Close() }()
						for req := range requests {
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
							if strings.Contains(payload.Cmd, "gl_modem") {
								cur := beh.concurrentAT.Add(1)
								for {
									prev := beh.maxConcurrentAT.Load()
									if cur <= prev || beh.maxConcurrentAT.CompareAndSwap(prev, cur) {
										break
									}
								}
								if beh.hangATOnce.Swap(false) {
									time.Sleep(400 * time.Millisecond)
								} else if beh.cmdDelay > 0 {
									time.Sleep(beh.cmdDelay)
								}
								beh.concurrentAT.Add(-1)
							} else if beh.cmdDelay > 0 && payload.Cmd != "true" {
								time.Sleep(beh.cmdDelay)
							}

							var code uint32
							if beh.execFull != nil {
								code = beh.execFull(payload.Cmd, ch, ch, ch.Stderr())
							} else {
								var out string
								if beh.execHandler != nil {
									out, code = beh.execHandler(payload.Cmd)
								}
								if out != "" {
									_, _ = ch.Write([]byte(out))
								}
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: code}))
							return
						}
					}()
				}
				_ = sc.Wait()
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func setupRouterTestEnv(t *testing.T, cfg ConnectorConfig) (*credentials.Service, *Connector, *events.Broker, *InboundWebhook) {
	t.Helper()
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "router-test-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	conn, err := NewConnector(sqlDB, credSvc, broker, red, logger, cfg)
	if err != nil {
		t.Fatal(err)
	}
	wh, err := NewInboundWebhook(sqlDB, vault, red)
	if err != nil {
		t.Fatal(err)
	}
	return credSvc, conn, broker, wh
}

func genDummyKey(t *testing.T) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := ssh.MarshalPrivateKey(priv, "")
	return string(pem.EncodeToMemory(b))
}

func TestMultiPathFailoverFailbackDropbearKeepaliveAndSwitchGrace(t *testing.T) {
	beh1 := &mockSSHBehavior{}
	beh1.accepting.Store(true)
	beh1.keepaliveOK.Store(false) // Dropbear rejects keepalive@openssh.com with ok=false!

	beh2 := &mockSSHBehavior{}
	beh2.accepting.Store(true)
	beh2.keepaliveOK.Store(false)

	h1, p1 := startMockSSH(t, beh1, "root", "pw1")
	h2, p2 := startMockSSH(t, beh2, "root", "pw2")

	cfg := ConnectorConfig{
		KeepaliveInterval:    50 * time.Millisecond,
		KeepaliveTimeout:     100 * time.Millisecond,
		StandbyProbeInterval: 60 * time.Millisecond,
		DialTimeout:          500 * time.Millisecond,
		SwitchGraceWindow:    350 * time.Millisecond,
		SwitchPollInterval:   40 * time.Millisecond,
		FailbackThreshold:    2,
	}
	credSvc, conn, _, _ := setupRouterTestEnv(t, cfg)

	c1, err := credSvc.Create(credentials.SaveRequest{
		Name:       "LAN",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h1, Port: p1, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Tailscale",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h2, Port: p2, Username: "root", Shell: "bash"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cZsh, err := credSvc.Create(credentials.SaveRequest{
		Name:       "ZshHost",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h2, Port: p2, Username: "root", Shell: "zsh"},
		SSHSecrets: &credentials.SSHSecretsInput{PrivateKey: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: genDummyKey(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject unsupported router shell zsh
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cZsh.ID, Enabled: true}}); err == nil {
		t.Fatal("expected zsh credential to be rejected for router pool")
	}

	// Initial configure: before first probe, standby can show unprobed; mixing sh and bash warns
	st, err := conn.SetEndpoints(context.Background(), []EndpointInput{
		{CredentialID: c1.ID, Enabled: true},
		{CredentialID: c2.ID, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !st.ShellMismatchWarning {
		t.Fatal("expected shell_mismatch_warning when mixing sh and bash")
	}
	if st.Endpoints[1].HealthStatus != HealthUnprobed {
		t.Fatalf("expected standby path to start unprobed, got %s", st.Endpoints[1].HealthStatus)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn.Start(ctx)

	// Wait for initial connection to c1 and Dropbear ok=false keepalive ticks without failing over
	time.Sleep(180 * time.Millisecond)
	st = conn.Status()
	if !st.Connected || st.ActiveCredentialID != c1.ID {
		t.Fatalf("expected active c1 surviving Dropbear ok=false keepalive, got %+v", st)
	}
	if st.Endpoints[1].HealthStatus != HealthHealthy || st.Endpoints[1].RTTMS == nil {
		t.Fatalf("expected standby c2 probed healthy with RTT, got %+v", st.Endpoints[1])
	}

	// Simulate LAN failure: drop keepalive and refuse new accepts -> fails over to Tailscale (c2)
	beh1.accepting.Store(false)
	beh1.hangKeepalive.Store(true)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = conn.Status()
		if st.Connected && st.ActiveCredentialID == c2.ID && st.IsFallbackPath {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st.ActiveCredentialID != c2.ID || !st.IsFallbackPath {
		t.Fatalf("expected failover to c2, got %+v", st)
	}

	// Start an in-flight command on c2, then bring c1 back -> failback must NOT abort the in-flight command!
	beh2.cmdDelay = 220 * time.Millisecond
	inFlightDone := make(chan error, 1)
	go func() {
		_, _, err := conn.RunCommand(ctx, "echo inflight", nil)
		inFlightDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	beh1.hangKeepalive.Store(false)
	beh1.accepting.Store(true)

	if err := <-inFlightDone; err != nil {
		t.Fatalf("in-flight command aborted during failback: %v", err)
	}

	// Wait for 2 consecutive healthy checks on c1 -> automatic failback
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = conn.Status()
		if st.Connected && st.ActiveCredentialID == c1.ID && !st.IsFallbackPath {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st.ActiveCredentialID != c1.ID {
		t.Fatalf("expected failback to c1, got %+v", st)
	}

	// Priority reordering promotes c2 immediately when reordered above c1
	st, err = conn.SetEndpoints(ctx, []EndpointInput{
		{CredentialID: c2.ID, Enabled: true},
		{CredentialID: c1.ID, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveCredentialID != c2.ID {
		t.Fatalf("expected priority reorder to promote c2, got %+v", st)
	}

	// Switch grace window: recovery vs timeout
	var checkCount atomic.Int32
	doneCh := make(chan bool, 1)
	conn.EnterSwitchWindow(ctx, SwitchKindManual, 1, 0, false, func(_ context.Context) (bool, error) {
		return checkCount.Add(1) >= 2, nil
	}, func(ok bool, _ string) {
		doneCh <- ok
	})
	if ok := <-doneCh; !ok {
		t.Fatal("expected switch window to complete successfully")
	}

	// Switch timeout when never verified
	timeoutCh := make(chan string, 1)
	conn.EnterSwitchWindow(ctx, SwitchKindSlotType, 2, 1, false, func(_ context.Context) (bool, error) {
		return false, nil
	}, func(ok bool, errMsg string) {
		if !ok {
			timeoutCh <- errMsg
		}
	})
	msg := <-timeoutCh
	if !strings.Contains(msg, "timeout") {
		t.Fatalf("expected timeout error message, got %q", msg)
	}
}

func TestSchedulerModemATMutexSerializationAndAdaptiveCadence(t *testing.T) {
	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.cmdDelay = 40 * time.Millisecond
	beh.execHandler = func(cmd string) (string, uint32) {
		return "OK\n", 0
	}
	h, p := startMockSSH(t, beh, "root", "pw")

	credSvc, conn, broker, _ := setupRouterTestEnv(t, ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     500 * time.Millisecond,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    time.Second,
		SwitchPollInterval:   100 * time.Millisecond,
		FailbackThreshold:    2,
	})
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h, Port: p, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: c1.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	sched := NewScheduler(conn, broker, SchedulerConfig{
		FastIntervalActive:  5 * time.Second,
		FastIntervalRelaxed: 30 * time.Second,
		SlowIntervalActive:  30 * time.Second,
		SlowTimeoutSeconds:  1,
	})

	// 0 subscribers -> relaxed 30s
	if got := sched.CurrentFastInterval(); got != 30*time.Second {
		t.Fatalf("expected 30s without SSE subscribers, got %v", got)
	}
	_, unsub := broker.Subscribe()
	if got := sched.CurrentFastInterval(); got != 5*time.Second {
		t.Fatalf("expected 5s with SSE subscriber on primary path, got %v", got)
	}
	unsub()

	// Hang first AT command slightly, fire 5 concurrent RunModemAT calls -> never overlap!
	beh.hangATOnce.Store(true)
	errCh := make(chan error, 5)
	for i := 0; i < 5; i++ {
		go func() {
			_, err := sched.RunModemAT(context.Background(), 2, "AT+QNWINFO")
			errCh <- err
		}()
	}
	for i := 0; i < 5; i++ {
		<-errCh
	}
	if max := beh.maxConcurrentAT.Load(); max > 1 {
		t.Fatalf("gl_modem executions overlapped! maxConcurrentAT=%d", max)
	}
}

func TestInboundWebhookAuthAndPOSIXHookGenerator(t *testing.T) {
	_, _, _, wh := setupRouterTestEnv(t, DefaultConnectorConfig(60))

	var wakes atomic.Int32
	wh.SetOnWakeup(func() {
		wakes.Add(1)
	})

	// Even with AUTH_DISABLED=true, /api/webhooks/router/sms MUST enforce Bearer auth!
	authMgr, err := auth.NewManager(nil, nil, "", true, false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := server.New(server.Handlers{
		Auth:           authMgr,
		WebhookHandler: wh.HandleWebhook,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Missing token -> 401
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/webhooks/router/sms", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token even with AUTH_DISABLED=true, got %d", rec.Code)
	}

	// Valid token -> 200 and wakeup fires within 1s
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/router/sms", nil)
	req.Header.Set("Authorization", "Bearer "+wh.Secret())
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", rec.Code)
	}
	time.Sleep(100 * time.Millisecond)
	if wakes.Load() != 1 {
		t.Fatalf("expected 1 wakeup, got %d", wakes.Load())
	}

	// Rotate invalidates old secret
	oldSec := wh.Secret()
	if _, err := wh.Rotate(); err != nil {
		t.Fatal(err)
	}
	reqOld := httptest.NewRequest(http.MethodPost, "/api/webhooks/router/sms", nil)
	reqOld.Header.Set("Authorization", "Bearer "+oldSec)
	recOld := httptest.NewRecorder()
	mux.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for rotated old secret, got %d", recOld.Code)
	}

	// Hook script syntax check (sh -n) & detached multi-URL fallback with zero leaked FDs
	hookScript, err := BuildHookScript([]string{
		"http://127.0.0.1:9/api/webhooks/router/sms",
		"http://100.64.0.2:8080/api/webhooks/router/sms",
		"http://unused-third.example/api/webhooks/router/sms",
	}, "test-token-123")
	if err != nil {
		t.Fatalf("BuildHookScript failed: %v", err)
	}

	tmpDir := t.TempDir()
	hookPath := filepath.Join(tmpDir, "mudi7-dashboard-hook.sh")
	if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", hookPath).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed on hook script: %v\n%s", err, string(out))
	}

	// Test multi-URL fallback recording exact unquoted URLs passed to curl (URL 1 fails -> URL 2 succeeds -> stops before URL 3)
	binDir := filepath.Join(tmpDir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	curlLog := filepath.Join(tmpDir, "curl_urls.log")
	curlStub := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nprintf '%%s\\n' \"$last\" >> %s\ncase \"$last\" in\n  *100.64.0.2*) exit 0 ;;\n  *) exit 1 ;;\nesac\n", posixSingleQuote(curlLog))
	_ = os.WriteFile(filepath.Join(binDir, "curl"), []byte(curlStub), 0o755)
	patchedHook := strings.ReplaceAll(hookScript, "/usr/bin/curl", filepath.Join(binDir, "curl"))
	_ = os.WriteFile(hookPath, []byte(patchedHook), 0o755)
	if out, err := exec.Command(hookPath).CombinedOutput(); err != nil {
		t.Fatalf("multi-URL fallback hook failed: %v (%s)", err, string(out))
	}
	loggedBytes, err := os.ReadFile(curlLog)
	if err != nil {
		t.Fatalf("read curl_urls.log: %v", err)
	}
	loggedLines := strings.Split(strings.TrimSpace(string(loggedBytes)), "\n")
	if len(loggedLines) != 2 ||
		loggedLines[0] != "http://127.0.0.1:9/api/webhooks/router/sms" ||
		loggedLines[1] != "http://100.64.0.2:8080/api/webhooks/router/sms" {
		t.Fatalf("unexpected curl URL sequence (must be unquoted & stop after URL 2): %q", loggedLines)
	}

	// Test detached background invocation with stubbed curl sleeping -> pipe EOF must return immediately
	_ = os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\nsleep 1\nexit 1\n"), 0o755)
	fwdWrapper := filepath.Join(tmpDir, "forward")
	_ = os.WriteFile(fwdWrapper, []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"RECEIVED\" ]; then %s </dev/null >/dev/null 2>&1 & fi %s\n", hookPath, HookTag)), 0o755)

	start := time.Now()
	out, err := exec.Command("sh", "-c", fmt.Sprintf(`"%s" RECEIVED /dev/null`, fwdWrapper)).CombinedOutput()
	if err != nil {
		t.Fatalf("detached hook wrapper failed: %v (%s)", err, string(out))
	}
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("hook held stdout/stderr open! elapsed=%v", elapsed)
	}
}

func TestSSHManagedWebhookInspectDeployRestore(t *testing.T) {
	stockScript := "#!/bin/sh\nif [ \"$1\" = \"RECEIVED\" ]; then\n  MAIL=ops@example.invalid\n  logger -t forward \"stock\" >/dev/null 2>&1\nfi\n"
	patchedScript := "#!/bin/sh\nif [ \"$1\" = \"RECEIVED\" ]; then\n  FROM_ADDR=$(sed -n 's/^From:[[:space:]]*//p' \"$2\" | head -n 1)\n  printf 'From: %s\\n' \"$FROM_ADDR\" >/dev/null 2>&1\nfi\n"
	stockSum := sha256.Sum256([]byte(stockScript))
	stockHex := hex.EncodeToString(stockSum[:])
	patchedSum := sha256.Sum256([]byte(patchedScript))
	patchedHex := hex.EncodeToString(patchedSum[:])

	var seenCmds []string
	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.execFull = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		seenCmds = append(seenCmds, cmd)
		c := exec.Command("sh", "-c", cmd)
		c.Stdin = stdin
		c.Stdout = stdout
		c.Stderr = stderr
		if err := c.Run(); err != nil {
			var ee *exec.ExitError
			if errorsAsExit(err, &ee) {
				return uint32(ee.ExitCode())
			}
			return 1
		}
		return 0
	}
	host, port := startMockSSH(t, beh, "root", "pw")

	credSvc, conn, _, wh := setupRouterTestEnv(t, DefaultConnectorConfig(60))
	routerHandler := NewHandler(conn, wh)

	authMgr, err := auth.NewManager(nil, nil, "", true, false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := server.New(server.Handlers{
		Auth: authMgr,
		RegisterAPI: func(apiMux *http.ServeMux) {
			routerHandler.Register(apiMux)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Live HTTP server serving the real dashboard /healthz endpoint for router-side SSH curl checks.
	liveDashSrv := httptest.NewServer(mux)
	t.Cleanup(liveDashSrv.Close)

	// Subpath reverse-proxy test server serving /mudi/healthz.
	subpathSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mudi/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(subpathSrv.Close)

	// Non-dashboard HTTP server returning 200 HTML on /healthz (must NOT pass healthz validation).
	wrongBodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body>Not Dashboard</body></html>`))
	}))
	t.Cleanup(wrongBodySrv.Close)

	// Closed local port for fast, deterministic unreachable callback URL testing.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	unreachableCallbackURL := "http://" + closedAddr + "/api/webhooks/router/sms"
	reachableCallbackURL := liveDashSrv.URL + "/api/webhooks/router/sms"
	subpathCallbackURL := subpathSrv.URL + "/mudi/api/webhooks/router/sms"
	wrongBodyCallbackURL := wrongBodySrv.URL + "/api/webhooks/router/sms"

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, target, rBody)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Disconnected router -> 502 Bad Gateway
	if rec := doReq(http.MethodGet, "/api/router/webhook/status", ""); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when no router endpoint connected, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/router/webhook/check", fmt.Sprintf(`{"urls":[%q]}`, reachableCallbackURL)); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on check when no router endpoint connected, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Connect mock SSH router
	c1, err := credSvc.Create(credentials.SaveRequest{
		Name:       "MockRouter",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: c1.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name             string
		content          string
		origHex          string
		expectedBaseline string
	}{
		{"stock", stockScript, stockHex, HookBaselineStock},
		{"patched", patchedScript, patchedHex, HookBaselinePatched},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fDir := t.TempDir()
			romFwd := filepath.Join(fDir, "rom.forward")
			fwd := filepath.Join(fDir, "forward")
			backup := filepath.Join(fDir, "forward.pre-mudi-dashboard")
			hookFile := filepath.Join(fDir, "mudi7-dashboard-hook.sh")
			glVer := filepath.Join(fDir, "glversion")

			routerHandler.hooks.target = hookTargetConfig{
				romForwardPath: romFwd,
				forwardPath:    fwd,
				backupPath:     backup,
				hookScriptPath: hookFile,
				glVersionPath:  glVer,
				stockSHA256:    stockHex,
				patchedSHA256:  patchedHex,
			}

			if err := os.WriteFile(glVer, []byte("4.10.4\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(romFwd, []byte(stockScript), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fwd, []byte(tc.content), 0o755); err != nil {
				t.Fatal(err)
			}

			// 1. Inspect -> stock
			rec := doReq(http.MethodGet, "/api/router/webhook/status", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("inspect status=%d body=%s", rec.Code, rec.Body.String())
			}
			var st HookStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if st.State != HookStateStock || st.Baseline != tc.expectedBaseline || st.FirmwareVersion != "4.10.4" {
				t.Fatalf("expected stock/%s/4.10.4, got %+v", tc.expectedBaseline, st)
			}

			// Restore while stock -> 409 Conflict
			if rec := doReq(http.MethodPost, "/api/router/webhook/restore", `{}`); rec.Code != http.StatusConflict {
				t.Fatalf("expected 409 restoring stock state, got %d (%s)", rec.Code, rec.Body.String())
			}

			// Deploy & Check with invalid URLs -> 400 Bad Request
			if rec := doReq(http.MethodPost, "/api/router/webhook/deploy", `{"urls":["ftp://bad.example/hook"]}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 on invalid URL scheme, got %d (%s)", rec.Code, rec.Body.String())
			}
			if rec := doReq(http.MethodPost, "/api/router/webhook/deploy", `{"urls":[]}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 on empty URLs, got %d (%s)", rec.Code, rec.Body.String())
			}
			if rec := doReq(http.MethodPost, "/api/router/webhook/check", `{"urls":[]}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 on check with empty URLs, got %d (%s)", rec.Code, rec.Body.String())
			}

			// Pre-deploy reachability check: unreachable URL and non-dashboard 200 HTML both fail;
			// Deploy refuses with 422 and leaves router files untouched.
			checkUnreachRec := doReq(http.MethodPost, "/api/router/webhook/check", fmt.Sprintf(`{"urls":[%q,%q]}`, unreachableCallbackURL, wrongBodyCallbackURL))
			if checkUnreachRec.Code != http.StatusOK {
				t.Fatalf("check unreachable failed: %d (%s)", checkUnreachRec.Code, checkUnreachRec.Body.String())
			}
			var checkRep HookReachabilityReport
			if err := json.Unmarshal(checkUnreachRec.Body.Bytes(), &checkRep); err != nil {
				t.Fatal(err)
			}
			if checkRep.Reachable || checkRep.ReachableCount != 0 || checkRep.TotalCount != 2 || len(checkRep.Results) != 2 {
				t.Fatalf("expected 0/2 reachable report, got %+v", checkRep)
			}
			if checkRep.Results[1].StatusCode != http.StatusOK || checkRep.Results[1].Reachable {
				t.Fatalf("expected non-dashboard 200 HTML to fail healthz JSON validation, got %+v", checkRep.Results[1])
			}

			blockedRec := doReq(http.MethodPost, "/api/router/webhook/deploy", fmt.Sprintf(`{"urls":[%q]}`, unreachableCallbackURL))
			if blockedRec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422 when callback /healthz is unreachable, got %d (%s)", blockedRec.Code, blockedRec.Body.String())
			}
			var blockedPayload struct {
				Error        string                 `json:"error"`
				Reachability HookReachabilityReport `json:"reachability"`
				Status       HookStatus             `json:"status"`
			}
			if err := json.Unmarshal(blockedRec.Body.Bytes(), &blockedPayload); err != nil {
				t.Fatal(err)
			}
			if blockedPayload.Reachability.Reachable || len(blockedPayload.Reachability.Results) != 1 || blockedPayload.Status.State != HookStateStock {
				t.Fatalf("unexpected 422 blocked deploy payload: %+v", blockedPayload)
			}
			if _, err := os.Stat(hookFile); !os.IsNotExist(err) {
				t.Fatalf("expected no hook script created when pre-deploy healthz check failed")
			}
			if _, err := os.Stat(backup); !os.IsNotExist(err) {
				t.Fatalf("expected no backup created when pre-deploy healthz check failed")
			}
			if curBytes, err := os.ReadFile(fwd); err != nil || sha256Hex(curBytes) != tc.origHex {
				t.Fatalf("expected /etc/forward untouched when pre-deploy healthz check failed")
			}

			// 2. Deploy -> modified when at least one callback /healthz URL is reachable
			// (URL 1 unreachable + URL 2 reachable; bearer secret and URLs stay off SSH command line)
			seenCmds = nil
			curSecret := wh.Secret()
			deployBody := fmt.Sprintf(`{"urls":[%q,%q]}`, unreachableCallbackURL, reachableCallbackURL)
			rec = doReq(http.MethodPost, "/api/router/webhook/deploy", deployBody)
			if rec.Code != http.StatusOK {
				t.Fatalf("deploy failed status=%d body=%s", rec.Code, rec.Body.String())
			}
			for _, cmd := range seenCmds {
				if strings.Contains(cmd, curSecret) {
					t.Fatalf("webhook bearer secret leaked in SSH command line")
				}
				if strings.Contains(cmd, liveDashSrv.URL) {
					t.Fatalf("healthz URL leaked in SSH command line")
				}
			}
			st = HookStatus{}
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if st.State != HookStateModified || st.Baseline != tc.expectedBaseline || !st.HookScriptPresent || !st.BackupPresent {
				t.Fatalf("unexpected post-deploy status: %+v", st)
			}
			if st.TokenInSync == nil || !*st.TokenInSync {
				t.Fatalf("expected token_in_sync=true after deploy, got %+v", st)
			}
			if st.Reachability == nil || !st.Reachability.Reachable || st.Reachability.ReachableCount != 1 || st.Reachability.TotalCount != 2 {
				t.Fatalf("expected partial 1/2 reachability report on deploy, got %+v", st.Reachability)
			}
			if len(st.DeployedURLs) != 2 || st.DeployedURLs[0] != unreachableCallbackURL || st.DeployedURLs[1] != reachableCallbackURL {
				t.Fatalf("unexpected deployed_urls: %+v", st.DeployedURLs)
			}
			if info, err := os.Stat(hookFile); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("expected 0700 hook script permissions, got err=%v mode=%v", err, info)
			}

			// Saved URLs persisted in GET /api/router/webhook
			whRec := doReq(http.MethodGet, "/api/router/webhook", "")
			if whRec.Code != http.StatusOK {
				t.Fatalf("GET /api/router/webhook failed: %d", whRec.Code)
			}
			var whPayload struct {
				Secret string   `json:"secret"`
				URLs   []string `json:"urls"`
			}
			if err := json.Unmarshal(whRec.Body.Bytes(), &whPayload); err != nil {
				t.Fatal(err)
			}
			if len(whPayload.URLs) != 2 {
				t.Fatalf("expected 2 saved URLs, got %+v", whPayload.URLs)
			}

			// 3. Rotate secret -> Inspect reports modified with token_in_sync=false;
			// Update Hook refuses unreachable URLs (422) without overwriting the hook, and succeeds with subpath /healthz URL.
			if rec := doReq(http.MethodPost, "/api/router/webhook/rotate", `{}`); rec.Code != http.StatusOK {
				t.Fatalf("rotate failed: %d", rec.Code)
			}
			rec = doReq(http.MethodGet, "/api/router/webhook/status", "")
			st = HookStatus{}
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			if st.State != HookStateModified || st.TokenInSync == nil || *st.TokenInSync {
				t.Fatalf("expected modified with token_in_sync=false after rotate, got %+v", st)
			}

			if rec := doReq(http.MethodPost, "/api/router/webhook/deploy", fmt.Sprintf(`{"urls":[%q]}`, unreachableCallbackURL)); rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422 updating modified hook with unreachable URL, got %d (%s)", rec.Code, rec.Body.String())
			}

			rec = doReq(http.MethodPost, "/api/router/webhook/deploy", fmt.Sprintf(`{"urls":[%q]}`, subpathCallbackURL))
			if rec.Code != http.StatusOK {
				t.Fatalf("update hook failed: %d (%s)", rec.Code, rec.Body.String())
			}
			st = HookStatus{}
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			if st.State != HookStateModified || st.TokenInSync == nil || !*st.TokenInSync || len(st.DeployedURLs) != 1 || st.DeployedURLs[0] != subpathCallbackURL {
				t.Fatalf("unexpected status after update hook: %+v", st)
			}
			if st.Reachability == nil || !st.Reachability.Reachable || st.Reachability.Results[0].HealthzURL != subpathSrv.URL+"/mudi/healthz" {
				t.Fatalf("expected subpath healthz check result, got %+v", st.Reachability)
			}

			// 4. Restore -> stock with exact original SHA256 and hook/backup removed
			rec = doReq(http.MethodPost, "/api/router/webhook/restore", `{}`)
			if rec.Code != http.StatusOK {
				t.Fatalf("restore failed status=%d body=%s", rec.Code, rec.Body.String())
			}
			st = HookStatus{}
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			if st.State != HookStateStock || st.Baseline != tc.expectedBaseline || st.HookScriptPresent || st.BackupPresent {
				t.Fatalf("unexpected post-restore status: %+v", st)
			}
			afterBytes, err := os.ReadFile(fwd)
			if err != nil {
				t.Fatal(err)
			}
			if gotHex := sha256Hex(afterBytes); gotHex != tc.origHex {
				t.Fatalf("restored /etc/forward SHA mismatch: got %s want %s", gotHex, tc.origHex)
			}
			if _, err := os.Stat(hookFile); !os.IsNotExist(err) {
				t.Fatalf("expected hook script deleted after restore")
			}
			if _, err := os.Stat(backup); !os.IsNotExist(err) {
				t.Fatalf("expected backup deleted after restore")
			}

			// 5. Ineligible states refuse both deploy and restore with 409 and never mutate files
			assertIneligible := func(label string, setupFn func()) {
				t.Helper()
				setupFn()
				r := doReq(http.MethodGet, "/api/router/webhook/status", "")
				if r.Code != http.StatusOK {
					t.Fatalf("[%s] inspect failed: %d (%s)", label, r.Code, r.Body.String())
				}
				var s HookStatus
				_ = json.Unmarshal(r.Body.Bytes(), &s)
				if s.State != HookStateIneligible {
					t.Fatalf("[%s] expected ineligible, got %+v", label, s)
				}
				if dep := doReq(http.MethodPost, "/api/router/webhook/deploy", fmt.Sprintf(`{"urls":[%q]}`, reachableCallbackURL)); dep.Code != http.StatusConflict {
					t.Fatalf("[%s] expected 409 on deploy, got %d (%s)", label, dep.Code, dep.Body.String())
				}
				if res := doReq(http.MethodPost, "/api/router/webhook/restore", `{}`); res.Code != http.StatusConflict {
					t.Fatalf("[%s] expected 409 on restore, got %d (%s)", label, res.Code, res.Body.String())
				}
			}

			// 5a: Unknown custom edit in /etc/forward
			assertIneligible("custom_forward_edit", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript), 0o755)
				_ = os.WriteFile(fwd, []byte(tc.content+"# local customization\n"), 0o755)
			})

			// 5b: Firmware update changing /rom/etc/forward
			assertIneligible("rom_firmware_update", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript+"# 4.11.0 firmware\n"), 0o755)
				_ = os.WriteFile(fwd, []byte(tc.content), 0o755)
			})

			// 5c: Missing /rom/etc/forward (different device)
			assertIneligible("missing_rom_forward", func() {
				_ = os.Remove(romFwd)
				_ = os.WriteFile(fwd, []byte(tc.content), 0o755)
			})

			// 5d: Missing /etc/forward
			assertIneligible("missing_forward", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript), 0o755)
				_ = os.Remove(fwd)
			})

			// 5e: Tagged /etc/forward with independent edit outside hook line
			assertIneligible("tagged_independent_edit", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript), 0o755)
				_ = os.WriteFile(fwd, []byte(tc.content), 0o755)
				_ = os.Remove(backup)
				_ = os.Remove(hookFile)
				dep := doReq(http.MethodPost, "/api/router/webhook/deploy", fmt.Sprintf(`{"urls":[%q]}`, reachableCallbackURL))
				if dep.Code != http.StatusOK {
					t.Fatalf("setup deploy failed: %d", dep.Code)
				}
				cur, _ := os.ReadFile(fwd)
				_ = os.WriteFile(fwd, append(cur, []byte("echo concurrent_edit\n")...), 0o755)
			})
			// Ensure hook script was not removed when restore refused ineligible state
			if _, err := os.Stat(hookFile); err != nil {
				t.Fatalf("expected hook file intact when restore refused ineligible state: %v", err)
			}

			// 5f: Tagged /etc/forward with missing backup
			assertIneligible("tagged_missing_backup", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript), 0o755)
				_ = os.WriteFile(fwd, buildModifiedForward([]byte(tc.content), expectedHookLine(hookFile)), 0o755)
				_ = os.Remove(backup)
			})

			// 5g: Tagged /etc/forward after /rom/etc/forward firmware bump
			assertIneligible("tagged_rom_mismatch", func() {
				_ = os.WriteFile(romFwd, []byte(stockScript+"# ota bump\n"), 0o755)
				_ = os.WriteFile(backup, []byte(tc.content), 0o755)
				_ = os.WriteFile(fwd, buildModifiedForward([]byte(tc.content), expectedHookLine(hookFile)), 0o755)
			})
		})
	}
}

func TestDeriveHealthzURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"http://100.64.0.2:8080/api/webhooks/router/sms", "http://100.64.0.2:8080/healthz"},
		{"http://100.64.0.2:8080/api/webhooks/router/sms/", "http://100.64.0.2:8080/healthz"},
		{"https://dash.example/mudi/api/webhooks/router/sms?foo=1#frag", "https://dash.example/mudi/healthz"},
		{"https://dash.example/mudi/api/webhooks/router/sms/", "https://dash.example/mudi/healthz"},
		{"http://[fd7a:115c:a1e0::1]:8080/api/webhooks/router/sms", "http://[fd7a:115c:a1e0::1]:8080/healthz"},
		{"https://dash.example/custom-hook", "https://dash.example/healthz"},
		{"http://192.168.8.20:8080", "http://192.168.8.20:8080/healthz"},
	}
	for _, tc := range cases {
		got, err := DeriveHealthzURL(tc.in)
		if err != nil {
			t.Fatalf("DeriveHealthzURL(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("DeriveHealthzURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := DeriveHealthzURL("ftp://bad.example/api/webhooks/router/sms"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func errorsAsExit(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func TestConnectorPreservesEndpointIDsAndSwitchSeq(t *testing.T) {
	b1 := &mockSSHBehavior{}
	b1.accepting.Store(true)
	b1.execHandler = func(cmd string) (string, uint32) { return "ok", 0 }
	h1, p1 := startMockSSH(t, b1, "root", "pw")

	credSvc, conn, _, _ := setupRouterTestEnv(t, ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    200 * time.Millisecond,
		SwitchPollInterval:   30 * time.Millisecond,
	})
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Path1",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h1, Port: p1, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	st1, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	if err != nil || len(st1.Endpoints) != 1 {
		t.Fatal(err)
	}
	origID := st1.Endpoints[0].ID

	// Second SetEndpoints keeps the same endpoint ID and active connection
	st2, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	if err != nil || len(st2.Endpoints) != 1 || st2.Endpoints[0].ID != origID {
		t.Fatalf("expected SetEndpoints to preserve endpoint ID %q, got %+v err=%v", origID, st2, err)
	}

	// Overlapping EnterSwitchWindow: superseded first window must NOT overwrite second window's completed state
	supCh := make(chan string, 1)
	win2Done := make(chan bool, 1)
	conn.EnterSwitchWindow(context.Background(), SwitchKindManual, 1, 0, false, func(_ context.Context) (bool, error) {
		return false, nil
	}, func(_ bool, errMsg string) {
		supCh <- errMsg
	})
	conn.EnterSwitchWindow(context.Background(), SwitchKindManual, 2, 0, false, func(_ context.Context) (bool, error) {
		return true, nil
	}, func(ok bool, _ string) {
		win2Done <- ok
	})
	if ok := <-win2Done; !ok {
		t.Fatal("expected second switch window to complete")
	}
	if got := <-supCh; got != "switch_superseded" {
		t.Fatalf("expected first switch window to report switch_superseded, got %q", got)
	}
	if st := conn.Status(); st.SwitchStatus.State != SwitchCompleted || st.SwitchStatus.TargetSlot != 2 {
		t.Fatalf("expected SwitchCompleted on slot 2 without corruption, got %+v", st.SwitchStatus)
	}
}

func TestStalledSessionOpenBoundedByDeadline(t *testing.T) {
	b1 := &mockSSHBehavior{}
	b1.accepting.Store(true)
	b1.keepaliveOK.Store(true)
	b1.stallNewSession.Store(true)
	h1, p1 := startMockSSH(t, b1, "root", "pw")

	credSvc, conn, _, _ := setupRouterTestEnv(t, ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    time.Second,
		SwitchPollInterval:   50 * time.Millisecond,
		FailbackThreshold:    2,
	})
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "StallSession",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: h1, Port: p1, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: c1.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel1()
	start1 := time.Now()
	if _, _, err := conn.RunCommand(ctx1, "echo hi", nil); err == nil {
		t.Fatal("expected stalled NewSession RunCommand to fail on deadline")
	}
	if elapsed := time.Since(start1); elapsed > 750*time.Millisecond {
		t.Fatalf("stalled NewSession RunCommand exceeded deadline bound: elapsed=%v", elapsed)
	}

	// Reconnect so OpenShellSession also exercises stalled session open
	_ = conn.ConnectBest(context.Background())
	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	start2 := time.Now()
	if _, _, _, _, _, err := conn.OpenShellSession(ctx2, "sh -s", strings.NewReader("echo hi\n"), 4096); err == nil {
		t.Fatal("expected stalled NewSession OpenShellSession to fail on deadline")
	}
	if elapsed := time.Since(start2); elapsed > 750*time.Millisecond {
		t.Fatalf("stalled NewSession OpenShellSession exceeded deadline bound: elapsed=%v", elapsed)
	}
}
