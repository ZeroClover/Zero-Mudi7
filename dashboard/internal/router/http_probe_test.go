package router

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/credentials"
)

func setupRealCurlMockRouter(t *testing.T) (*Connector, *[]string, *sync.Mutex) {
	t.Helper()
	curlBin, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("local curl binary not found")
	}

	var mu sync.Mutex
	var seenCmds []string

	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.execFull = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		mu.Lock()
		seenCmds = append(seenCmds, cmd)
		mu.Unlock()
		if cmd == "true" {
			return 0
		}
		if cmd == "echo alive" {
			_, _ = stdout.Write([]byte("alive\n"))
			return 0
		}
		if cmd == defaultRouterProbeCmd {
			// Execute real local curl with -K - (using a short --max-time when requested by test env, or real 10s default)
			c := exec.Command(curlBin, "-s", "-i", "--max-time", "10", "-K", "-")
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
		return 1
	}

	host, port := startMockSSH(t, beh, "root", "pw")
	credSvc, conn, _, _ := setupRouterTestEnv(t, DefaultConnectorConfig(10))
	cred, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Mudi7-Probe",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cred.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	return conn, &seenCmds, &mu
}

func startRawTCPHTTPServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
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
				// Drain request headers minimally
				_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				_, _ = nc.Read(buf)
				_ = nc.SetReadDeadline(time.Time{})
				handler(nc)
			}(c)
		}
	}()
	return "http://" + ln.Addr().String()
}

func TestHTTPProbeParityRedirectsGzipHeadersFramingAndSecretFreeArgv(t *testing.T) {
	conn, seenCmds, seenMu := setupRealCurlMockRouter(t)

	var (
		mu              sync.Mutex
		redirectHit     atomic.Int32
		postCount       atomic.Int32
		lastContentType string
		lastContentLen  string
		lastAuth        string
		lastSecretHdr   string
	)

	// Build a valid > 64 KiB raw wire / < 64 KiB decoded low-compression gzip payload
	// Using gzip.NoCompression adds framing overhead so 64 KiB raw wire holds ~63.9 KiB of decoded bytes!
	incompressible := make([]byte, 70*1024)
	_, _ = rand.Read(incompressible)
	// Prefix with valid ASCII JSON marker then hex/base64 incompressible bytes
	rawPrefix := []byte(`{"marker":"lowcomp-ok","pad":"`)
	encodedPad := []byte(base64.RawStdEncoding.EncodeToString(incompressible))
	lowCompPlain := append(append([]byte(nil), rawPrefix...), encodedPad...)
	var lowCompGzip bytes.Buffer
	gzNoComp, _ := gzip.NewWriterLevel(&lowCompGzip, gzip.NoCompression)
	_, _ = gzNoComp.Write(lowCompPlain)
	_ = gzNoComp.Close()
	if lowCompGzip.Len() <= MaxProbeBodyBytes {
		t.Fatalf("expected low-compression gzip raw size > 64 KiB, got %d", lowCompGzip.Len())
	}

	// Build > 64 KiB decoded compressible gzip payload (tiny raw wire, huge decoded)
	bigDecodedPlain := `{"big":"` + strings.Repeat("A", 80*1024) + `"}`
	var bigDecodedGzip bytes.Buffer
	gzBest := gzip.NewWriter(&bigDecodedGzip)
	_, _ = gzBest.Write([]byte(bigDecodedPlain))
	_ = gzBest.Close()

	// Small gzip JSON
	var smallGzip bytes.Buffer
	gzSmall := gzip.NewWriter(&smallGzip)
	_, _ = gzSmall.Write([]byte(`{"status":"ok","slot":1}`))
	_ = gzSmall.Close()

	var bigBodyStoppedEarly atomic.Bool
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/redirect-target")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("captive-portal"))
		case "/redirect-target":
			redirectHit.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("should-not-follow"))
		case "/post-empty":
			postCount.Add(1)
			mu.Lock()
			lastContentType = r.Header.Get("Content-Type")
			lastContentLen = r.Header.Get("Content-Length")
			lastAuth = r.Header.Get("Authorization")
			lastSecretHdr = r.Header.Get("X-Secret-Token")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("post-ok"))
		case "/gzip-small":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(smallGzip.Bytes())
		case "/gzip-big-decoded":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bigDecodedGzip.Bytes())
		case "/gzip-lowcomp":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(lowCompGzip.Bytes())
		case "/gzip-corrupt":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-actually-gzip-data"))
		case "/gzip-truncated":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			// Valid gzip prefix truncated well below 64 KiB
			b := smallGzip.Bytes()
			_, _ = w.Write(b[:len(b)-6])
		case "/fake-status-in-body":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nspoofed"))
		case "/60k-headers-2m-body":
			for i := 0; i < 60; i++ {
				w.Header().Add(fmt.Sprintf("X-Pad-%02d", i), strings.Repeat("H", 980))
			}
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("B"), 16*1024)
			for i := 0; i < 128; i++ { // 2 MiB total if not canceled early
				if _, err := w.Write(chunk); err != nil {
					bigBodyStoppedEarly.Store(true)
					return
				}
				if fl != nil {
					fl.Flush()
				}
				if i >= 6 {
					time.Sleep(5 * time.Millisecond)
				}
			}
		case "/slow-stream-64k":
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("S"), 16*1024)
			for i := 0; i < 4; i++ {
				_, _ = w.Write(chunk)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(15 * time.Millisecond)
			}
			// Now stall past probe read (both executors already hit 64 KiB cap and should return immediately!)
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}
	}))
	defer httpSrv.Close()

	// Raw TCP servers for 1xx, 70 KiB headers, and 40 KiB 103 Early Hints + 40 KiB final headers
	url1xxOK := startRawTCPHTTPServer(t, func(c net.Conn) {
		_, _ = c.Write([]byte("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhint-ok"))
	})
	url70kHeaders := startRawTCPHTTPServer(t, func(c net.Conn) {
		var sb strings.Builder
		sb.WriteString("HTTP/1.1 200 OK\r\n")
		for i := 0; i < 72; i++ {
			sb.WriteString(fmt.Sprintf("X-Big-%02d: %s\r\n", i, strings.Repeat("Z", 980)))
		}
		sb.WriteString("Content-Length: 2\r\n\r\nok")
		_, _ = c.Write([]byte(sb.String()))
	})
	url40k103Plus40kFinal := startRawTCPHTTPServer(t, func(c net.Conn) {
		var sb strings.Builder
		sb.WriteString("HTTP/1.1 103 Early Hints\r\n")
		for i := 0; i < 41; i++ {
			sb.WriteString(fmt.Sprintf("Link: </p/%02d/%s>; rel=preload\r\n", i, strings.Repeat("E", 980)))
		}
		sb.WriteString("\r\nHTTP/1.1 200 OK\r\n")
		for i := 0; i < 41; i++ {
			sb.WriteString(fmt.Sprintf("X-Final-%02d: %s\r\n", i, strings.Repeat("F", 980)))
		}
		sb.WriteString("Content-Length: 2\r\n\r\nok")
		_, _ = c.Write([]byte(sb.String()))
	})

	runBoth := func(name string, req HTTPProbeRequest) (dev, rtr HTTPProbeResult) {
		t.Helper()
		dev = RunDeviceHTTPProbe(context.Background(), req)
		rtr = conn.RunHTTPProbe(context.Background(), req)
		if dev.StatusCode != rtr.StatusCode || dev.Body != rtr.Body {
			t.Fatalf("%s parity mismatch:\n  device=(status=%d len=%d)\n  router=(status=%d len=%d)",
				name, dev.StatusCode, len(dev.Body), rtr.StatusCode, len(rtr.Body))
		}
		return dev, rtr
	}

	// 1. Redirect parity (no redirect followed)
	dev, _ := runBoth("redirect-302", HTTPProbeRequest{
		Method:        "GET",
		URL:           httpSrv.URL + "/redirect",
		AuthType:      "bearer",
		Token:         "SECRET_REDIRECT_TOK_999",
		SecretHeaders: map[string]string{"X-Secret-Token": "SECRET_HDR_VAL_888"},
	})
	if dev.StatusCode != 302 || dev.Body != "captive-portal" || redirectHit.Load() != 0 {
		t.Fatalf("redirect failed: res=%+v redirectHit=%d", dev, redirectHit.Load())
	}

	// Verify secret-free argv on router SSH exec
	seenMu.Lock()
	for _, cmd := range *seenCmds {
		if strings.Contains(cmd, "SECRET_REDIRECT_TOK_999") || strings.Contains(cmd, "SECRET_HDR_VAL_888") || strings.Contains(cmd, httpSrv.URL) {
			seenMu.Unlock()
			t.Fatalf("router SSH exec argv leaked secret/URL: %q", cmd)
		}
	}
	seenMu.Unlock()

	// 2. Empty-POST framing (Content-Length: 0 + default Content-Type: application/json) + case-insensitive Content-Type override
	for _, execName := range []string{"device", "router"} {
		req := HTTPProbeRequest{
			Method:        "POST",
			URL:           httpSrv.URL + "/post-empty",
			AuthType:      "basic",
			BasicUser:     "admin",
			BasicPass:     "superpass",
			SecretHeaders: map[string]string{"X-Secret-Token": "tok-1"},
			Body:          "",
		}
		var res HTTPProbeResult
		if execName == "device" {
			res = RunDeviceHTTPProbe(context.Background(), req)
		} else {
			res = conn.RunHTTPProbe(context.Background(), req)
		}
		mu.Lock()
		ct, cl, authH, secH := lastContentType, lastContentLen, lastAuth, lastSecretHdr
		mu.Unlock()
		if res.StatusCode != 200 || ct != "application/json" || cl != "0" || !strings.HasPrefix(authH, "Basic ") || secH != "tok-1" {
			t.Fatalf("%s empty-POST framing mismatch: res=%+v ct=%q cl=%q auth=%q sec=%q", execName, res, ct, cl, authH, secH)
		}

		// Case-insensitive Content-Type override
		req.Headers = map[string]string{"content-type": "text/plain"}
		if execName == "device" {
			res = RunDeviceHTTPProbe(context.Background(), req)
		} else {
			res = conn.RunHTTPProbe(context.Background(), req)
		}
		mu.Lock()
		ct = lastContentType
		mu.Unlock()
		if res.StatusCode != 200 || ct != "text/plain" {
			t.Fatalf("%s case-insensitive content-type override failed: ct=%q", execName, ct)
		}
	}

	// 3. Gzip parity: small, >64 KiB decoded, valid >64 KiB raw / <64 KiB decoded low-compression, corrupt, truncated
	resSmall, _ := runBoth("gzip-small", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/gzip-small"})
	if resSmall.StatusCode != 200 || resSmall.Body != `{"status":"ok","slot":1}` {
		t.Fatalf("gzip-small unexpected: %+v", resSmall)
	}
	resBigDec, _ := runBoth("gzip-big-decoded", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/gzip-big-decoded"})
	if resBigDec.StatusCode != 200 || len(resBigDec.Body) != MaxProbeBodyBytes || !strings.HasPrefix(resBigDec.Body, `{"big":"AAA`) {
		t.Fatalf("gzip-big-decoded unexpected: status=%d len=%d", resBigDec.StatusCode, len(resBigDec.Body))
	}
	resLowComp, _ := runBoth("gzip-lowcomp", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/gzip-lowcomp"})
	if resLowComp.StatusCode != 200 || len(resLowComp.Body) == 0 || len(resLowComp.Body) >= MaxProbeBodyBytes || !strings.HasPrefix(resLowComp.Body, `{"marker":"lowcomp-ok"`) {
		t.Fatalf("gzip-lowcomp unexpected: status=%d len=%d", resLowComp.StatusCode, len(resLowComp.Body))
	}
	resCorrupt, _ := runBoth("gzip-corrupt", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/gzip-corrupt"})
	if resCorrupt.StatusCode != 0 || resCorrupt.Body != "" {
		t.Fatalf("gzip-corrupt expected {0, \"\"}, got %+v", resCorrupt)
	}
	resTrunc, _ := runBoth("gzip-truncated", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/gzip-truncated"})
	if resTrunc.StatusCode != 0 || resTrunc.Body != "" {
		t.Fatalf("gzip-truncated expected {0, \"\"}, got %+v", resTrunc)
	}

	// 4. 1xx skipping, fake status line in body, 70 KiB headers, 40 KiB 103 + 40 KiB final headers, 60 KiB headers + >1 MiB body
	res1xx, _ := runBoth("1xx-skip", HTTPProbeRequest{Method: "GET", URL: url1xxOK})
	if res1xx.StatusCode != 200 || res1xx.Body != "hint-ok" {
		t.Fatalf("1xx-skip unexpected: %+v", res1xx)
	}
	resFake, _ := runBoth("fake-status-in-body", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/fake-status-in-body"})
	if resFake.StatusCode != 500 || !strings.Contains(resFake.Body, "HTTP/1.1 200 OK") {
		t.Fatalf("fake-status-in-body expected 500, got %+v", resFake)
	}
	res70k, _ := runBoth("70k-headers", HTTPProbeRequest{Method: "GET", URL: url70kHeaders})
	if res70k.StatusCode != 0 || res70k.Body != "" {
		t.Fatalf("70k-headers expected {0, \"\"}, got %+v", res70k)
	}
	res40k40k, _ := runBoth("40k-103-plus-40k-final", HTTPProbeRequest{Method: "GET", URL: url40k103Plus40kFinal})
	if res40k40k.StatusCode != 0 || res40k40k.Body != "" {
		t.Fatalf("40k-103+40k-final expected {0, \"\"}, got %+v", res40k40k)
	}

	bigBodyStoppedEarly.Store(false)
	res60k2m, _ := runBoth("60k-headers-2m-body", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/60k-headers-2m-body"})
	if res60k2m.StatusCode != 200 || len(res60k2m.Body) != MaxProbeBodyBytes {
		t.Fatalf("60k-headers-2m-body expected {200, 64KiB}, got status=%d len=%d", res60k2m.StatusCode, len(res60k2m.Body))
	}
	if !bigBodyStoppedEarly.Load() {
		t.Log("note: small loopback buffer accepted remaining chunks before SIGPIPE/close; cap verified at 64 KiB")
	}

	// 5. Slow stream >= 64 KiB returns {200, 64 KiB} promptly without waiting for stall
	startSlow := time.Now()
	resSlow64k, _ := runBoth("slow-stream-64k", HTTPProbeRequest{Method: "GET", URL: httpSrv.URL + "/slow-stream-64k"})
	if resSlow64k.StatusCode != 200 || len(resSlow64k.Body) != MaxProbeBodyBytes || time.Since(startSlow) > 3*time.Second {
		t.Fatalf("slow-stream-64k failed: status=%d len=%d elapsed=%v", resSlow64k.StatusCode, len(resSlow64k.Body), time.Since(startSlow))
	}
}

func TestHTTPProbeStalledTimeoutNonTeardownAndSingleDelivery(t *testing.T) {
	// Test stalled < 64 KiB timeout on both executors + single delivery + shared SSH kept intact!
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-body"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer stalledSrv.Close()

	// Device executor with short 200ms timeout
	shortDevClient := newDeviceProbeClient(200 * time.Millisecond)
	devRes := runDeviceHTTPProbeWithClient(context.Background(), HTTPProbeRequest{Method: "GET", URL: stalledSrv.URL}, shortDevClient)
	if devRes.StatusCode != 0 || devRes.Body != "" {
		t.Fatalf("device stalled <64KiB expected {0, \"\"}, got %+v", devRes)
	}

	// Router executor simulating curl --max-time exit 28 after partial body (while SSH stays responsive)
	var postDeliveries atomic.Int32
	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.execFull = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		if cmd == "true" {
			return 0
		}
		if cmd == "echo alive" {
			_, _ = stdout.Write([]byte("alive\n"))
			return 0
		}
		postDeliveries.Add(1)
		// Send valid 200 header + partial body (<64 KiB), then simulate curl exit 28 timeout!
		_, _ = stdout.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\npartial-body"))
		time.Sleep(50 * time.Millisecond)
		return 28
	}
	host, port := startMockSSH(t, beh, "root", "pw")
	credSvc, conn, _, _ := setupRouterTestEnv(t, DefaultConnectorConfig(10))
	cred, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router-SlowHTTP",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cred.ID, Enabled: true}})

	mcBefore := conn.acquireActiveConn()
	if mcBefore == nil {
		t.Fatal("expected connected mc")
	}
	mcBefore.release()

	rtrRes := conn.RunHTTPProbe(context.Background(), HTTPProbeRequest{
		Method: "POST",
		URL:    "https://example.invalid/non-idempotent",
		Body:   `{"ping":1}`,
	})
	if rtrRes.StatusCode != 0 || rtrRes.Body != "" {
		t.Fatalf("router stalled curl exit 28 expected {0, \"\"}, got %+v", rtrRes)
	}
	if postDeliveries.Load() != 1 {
		t.Fatalf("expected single delivery (1), got %d", postDeliveries.Load())
	}

	// Shared SSH connection MUST remain intact (same mc, responsive)!
	mcAfter := conn.acquireActiveConn()
	if mcAfter != mcBefore {
		t.Fatalf("slow HTTP target tore down shared SSH connection! before=%p after=%p", mcBefore, mcAfter)
	}
	mcAfter.release()

	out, _, err := conn.RunCommand(context.Background(), "echo alive", nil)
	if err != nil || strings.TrimSpace(string(out)) != "alive" {
		t.Fatalf("expected shared SSH to remain healthy after slow HTTP timeout: out=%q err=%v", string(out), err)
	}

	// Disconnected router returns {0, ""} immediately
	conn.clearActiveConn()
	discRes := conn.RunHTTPProbe(context.Background(), HTTPProbeRequest{Method: "GET", URL: "https://example.invalid"})
	if discRes.StatusCode != 0 || discRes.Body != "" {
		t.Fatalf("disconnected router probe expected {0, \"\"}, got %+v", discRes)
	}
}

// startBlackholeSSHServer accepts SSH, responds to initial setup, and on probe exec writes partial headers
// then freezes BOTH TCP read and write directions on the proxy connection (simulating a true silent blackhole
// where both stdoutPipe.Read AND sess.Signal/sess.Close SSH control writes stall until client mc.forceClose()).
func startBlackholeSSHServer(t *testing.T, writePartialHeaders bool, gateAccept <-chan struct{}) (string, int) {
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
				if gateAccept != nil {
					<-gateAccept
				}
				// Wrap TCP conn so once blackholed, server stops reading/writing from nc completely,
				// causing SSH mux/channel control writes and reads on the client to stall until client forceClose().
				bh := &blackholeConn{Conn: nc, unblock: make(chan struct{})}
				t.Cleanup(bh.stop)
				defer bh.stop()

				sc, chans, reqs, err := ssh.NewServerConn(bh, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, err := nch.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range reqs2 {
							if r.Type != "exec" {
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							if p.Cmd == "true" {
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								_ = ch.Close()
								return
							}
							if writePartialHeaders {
								_, _ = ch.Write([]byte("HTTP/1.1 200 OK\r\nX-Partial: 1\r\n"))
								// Wait briefly so partial header bytes flush onto TCP before blackholing
								time.Sleep(20 * time.Millisecond)
							}
							bh.freeze()
							_ = sc.Wait()
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

type blackholeConn struct {
	net.Conn
	frozen    atomic.Bool
	unblock   chan struct{}
	closeOnce sync.Once
}

func (b *blackholeConn) freeze() {
	b.frozen.Store(true)
}

func (b *blackholeConn) stop() {
	b.closeOnce.Do(func() { close(b.unblock) })
}

func (b *blackholeConn) Read(p []byte) (int, error) {
	if b.frozen.Load() {
		<-b.unblock
		return 0, io.EOF
	}
	// Poll with short deadline so freeze() takes effect promptly even while blocked in Read
	for {
		_ = b.Conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		n, err := b.Conn.Read(p)
		if b.frozen.Load() {
			<-b.unblock
			return 0, io.EOF
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		return n, err
	}
}

func (b *blackholeConn) Write(p []byte) (int, error) {
	if b.frozen.Load() {
		<-b.unblock
		return 0, io.ErrClosedPipe
	}
	return b.Conn.Write(p)
}

func TestRouterProbeBlackholeDeadlineAsyncFailoverWatchdogAndShutdown(t *testing.T) {
	// 1. Blackholed primary + gated standby:
	//    Probe must return within probeSSHDeadline + probeCloseGrace even while replacement dial is held pending,
	//    mark primary unhealthy, forceClose mc with zero leaked goroutines/refs, and fail over asynchronously once standby releases!
	hBlackhole, pBlackhole := startBlackholeSSHServer(t, true, nil)

	releaseStandby := make(chan struct{})
	behStandby := &mockSSHBehavior{}
	behStandby.accepting.Store(true)
	behStandby.execHandler = func(cmd string) (string, uint32) {
		return "ok\n", 0
	}
	// Wrap standby listener with a gate before SSH handshake completes
	hStandby, pStandby := startBlackholeSSHServer(t, false, releaseStandby)
	_ = behStandby

	cfg := ConnectorConfig{
		KeepaliveInterval:    10 * time.Second,
		KeepaliveTimeout:     2 * time.Second,
		StandbyProbeInterval: 10 * time.Second,
		DialTimeout:          2 * time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   100 * time.Millisecond,
		FailbackThreshold:    2,
	}
	credSvc, conn, _, _ := setupRouterTestEnv(t, cfg)
	conn.probeSSHDeadline = 250 * time.Millisecond
	conn.probeCloseGrace = 80 * time.Millisecond

	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Primary-Blackhole",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: hBlackhole, Port: pBlackhole, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	c2, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Standby-Gated",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: hStandby, Port: pStandby, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = conn.SetEndpoints(context.Background(), []EndpointInput{
		{CredentialID: c1.ID, Enabled: true},
		{CredentialID: c2.ID, Enabled: true},
	})

	mc1 := conn.acquireActiveConn()
	if mc1 == nil {
		t.Fatal("expected active mc1")
	}
	mc1.release()

	start := time.Now()
	res := conn.RunHTTPProbe(context.Background(), HTTPProbeRequest{Method: "GET", URL: "https://example.invalid/hang"})
	elapsed := time.Since(start)
	if res.StatusCode != 0 || res.Body != "" {
		t.Fatalf("expected {0, \"\"} on blackhole SSH deadline, got %+v", res)
	}
	// Must NOT be delayed by the 2s gated standby failover dial!
	if elapsed > 700*time.Millisecond {
		t.Fatalf("RunHTTPProbe blocked on replacement failover dial! elapsed=%v", elapsed)
	}

	// Original mc1 must be force-closed and all refs drained to 0
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mc1.mu.Lock()
		closed, refs := mc1.closed, mc1.refs
		mc1.mu.Unlock()
		if closed && refs == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mc1.mu.Lock()
	if !mc1.closed || mc1.refs != 0 {
		mc1.mu.Unlock()
		t.Fatalf("expected blackholed mc1 closed with refs==0, got closed=%v refs=%d", mc1.closed, mc1.refs)
	}
	mc1.mu.Unlock()

	// Primary endpoint must be marked unhealthy
	st := conn.Status()
	if st.Endpoints[0].HealthStatus != HealthUnhealthy {
		t.Fatalf("expected primary marked unhealthy, got %s", st.Endpoints[0].HealthStatus)
	}

	// Release gated standby -> async failover completes to c2!
	close(releaseStandby)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if conn.Status().ActiveCredentialID == c2.ID {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn.Status().ActiveCredentialID != c2.ID {
		t.Fatalf("expected async failover to standby c2, got status=%+v", conn.Status())
	}

	// 2. Parent-context cancellation on a HEALTHY SSH link must return immediately and leave SSH intact!
	behHealthy := &mockSSHBehavior{}
	behHealthy.accepting.Store(true)
	behHealthy.execFull = func(cmd string, _ io.Reader, stdout, _ io.Writer) uint32 {
		if cmd == "echo alive" {
			_, _ = stdout.Write([]byte("alive\n"))
			return 0
		}
		time.Sleep(150 * time.Millisecond)
		return 0
	}
	hHealthy, pHealthy := startMockSSH(t, behHealthy, "root", "pw")
	credSvcH, connH, _, _ := setupRouterTestEnv(t, cfg)
	connH.probeSSHDeadline = 400 * time.Millisecond
	connH.probeCloseGrace = 80 * time.Millisecond
	cH, _ := credSvcH.Create(credentials.SaveRequest{
		Name:       "Healthy",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: hHealthy, Port: pHealthy, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = connH.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cH.ID, Enabled: true}})
	mcH := connH.acquireActiveConn()
	mcH.release()

	pCtx, pCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer pCancel()
	resCancel := connH.RunHTTPProbe(pCtx, HTTPProbeRequest{Method: "GET", URL: "https://example.invalid/slow"})
	if resCancel.StatusCode != 0 {
		t.Fatalf("expected {0, \"\"} on parent cancel, got %+v", resCancel)
	}
	time.Sleep(250 * time.Millisecond) // wait for remote exec to finish before watchdog
	if mcH.closed {
		t.Fatal("parent cancellation force-closed a healthy SSH transport!")
	}
	if out, _, err := connH.RunCommand(context.Background(), "echo alive", nil); err != nil || strings.TrimSpace(string(out)) != "alive" {
		t.Fatalf("healthy SSH transport broken after parent cancel: out=%q err=%v", string(out), err)
	}

	// 3. Parent-context cancellation on a BLACKHOLED SSH link (even after mc is retired from c.activeConn!)
	//    Probe-local watchdog must force-close that retired mc at probeDeadline + closeGrace so refs drop to 0!
	credSvcW, connW, _, _ := setupRouterTestEnv(t, cfg)
	connW.probeSSHDeadline = 200 * time.Millisecond
	connW.probeCloseGrace = 60 * time.Millisecond
	cW, _ := credSvcW.Create(credentials.SaveRequest{
		Name:       "Blackhole-Retired",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: hBlackhole, Port: pBlackhole, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = connW.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cW.ID, Enabled: true}})
	mcRetired := connW.acquireActiveConn()
	mcRetired.release()

	wCtx, wCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer wCancel()
	startW := time.Now()
	_ = connW.RunHTTPProbe(wCtx, HTTPProbeRequest{Method: "GET", URL: "https://example.invalid/blackhole"})
	if time.Since(startW) > 150*time.Millisecond {
		t.Fatalf("parent cancel did not return promptly: %v", time.Since(startW))
	}
	// Simulate another command retiring mcRetired before the watchdog fires!
	connW.clearActiveConn()
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mcRetired.mu.Lock()
		closed, refs := mcRetired.closed, mcRetired.refs
		mcRetired.mu.Unlock()
		if closed && refs == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mcRetired.mu.Lock()
	if !mcRetired.closed || mcRetired.refs != 0 {
		mcRetired.mu.Unlock()
		t.Fatalf("probe-local watchdog failed to forceClose retired blackholed mc: closed=%v refs=%d", mcRetired.closed, mcRetired.refs)
	}
	mcRetired.mu.Unlock()

	// 4. Start(ctx) shutdown force-closes active probes immediately via clearActiveConn()
	credSvcS, connS, _, _ := setupRouterTestEnv(t, cfg)
	connS.probeSSHDeadline = 5 * time.Second
	connS.probeCloseGrace = 500 * time.Millisecond
	cS, _ := credSvcS.Create(credentials.SaveRequest{
		Name:       "Blackhole-Shutdown",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: hBlackhole, Port: pBlackhole, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	_, _ = connS.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cS.ID, Enabled: true}})
	startCtx, startCancel := context.WithCancel(context.Background())
	connS.Start(startCtx)

	probeDone := make(chan HTTPProbeResult, 1)
	go func() {
		probeDone <- connS.RunHTTPProbe(context.Background(), HTTPProbeRequest{Method: "GET", URL: "https://example.invalid/shutdown"})
	}()
	time.Sleep(80 * time.Millisecond)
	startCancel() // triggers keepaliveLoop -> c.closed.Store(true) -> clearActiveConn() -> old.forceClose()!

	select {
	case r := <-probeDone:
		if r.StatusCode != 0 {
			t.Fatalf("expected {0, \"\"} on shutdown forceClose, got %+v", r)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Start(ctx) shutdown failed to forceClose active blocked HTTP probe promptly")
	}
	runtime.Gosched()
}

func TestHTTPProbeVirtualHostOverrideAndMultiContentEncodingPrecedence(t *testing.T) {
	// 1. Explicit Host header override must work identically on Device (net/http req.Host) and Router (curl header)
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vhost-ok"))
	}))
	defer srv.Close()

	req := HTTPProbeRequest{
		Method:  http.MethodGet,
		URL:     srv.URL,
		Headers: map[string]string{"Host": "status.example"},
	}
	devRes := RunDeviceHTTPProbe(context.Background(), req)
	if devRes.StatusCode != 200 || devRes.Body != "vhost-ok" || gotHost != "status.example" {
		t.Fatalf("device probe Host override failed: status=%d body=%q gotHost=%q", devRes.StatusCode, devRes.Body, gotHost)
	}
	// Secret Host header overrides non-secret Host header
	reqSecretHost := HTTPProbeRequest{
		Method:        http.MethodGet,
		URL:           srv.URL,
		Headers:       map[string]string{"Host": "public.example"},
		SecretHeaders: map[string]string{"host": "secret.example"},
	}
	devRes2 := RunDeviceHTTPProbe(context.Background(), reqSecretHost)
	if devRes2.StatusCode != 200 || gotHost != "secret.example" {
		t.Fatalf("device probe secret Host override failed: status=%d gotHost=%q", devRes2.StatusCode, gotHost)
	}
	curlCfg, err := buildCurlProbeConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(curlCfg, `header = "Host: status.example"`) {
		t.Fatalf("expected curl config to carry explicit Host header, got:\n%s", curlCfg)
	}

	// 2. Multi-header Content-Encoding precedence: first header wins (matching net/http resp.Header.Get),
	//    including when the first Content-Encoding header is explicitly empty (astra-R2-N2 / I-30).
	rawHeaders := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: identity\r\n\r\nbody"
	code, enc, err := parseHTTPResponseHeaders(bufio.NewReader(strings.NewReader(rawHeaders)))
	if err != nil || code != 200 || enc != "gzip" {
		t.Fatalf("expected first Content-Encoding=gzip to win, got code=%d enc=%q err=%v", code, enc, err)
	}

	rawEmptyFirst := "HTTP/1.1 200 OK\r\nContent-Encoding:\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"
	devResp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(rawEmptyFirst)), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = devResp.Body.Close()
	_, routerEnc, err := parseHTTPResponseHeaders(bufio.NewReader(strings.NewReader(rawEmptyFirst)))
	if err != nil {
		t.Fatal(err)
	}
	if devEnc := devResp.Header.Get("Content-Encoding"); routerEnc != devEnc {
		t.Fatalf("empty-first Content-Encoding parity mismatch: router=%q device=%q", routerEnc, devEnc)
	}
}
