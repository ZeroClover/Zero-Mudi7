package credentials

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/redact"
)

func genEd25519KeyPEM(t *testing.T) (string, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pemBytes), signer
}

func startTestSSHServer(t *testing.T, hostSigner ssh.Signer, expectedUser, expectedPass string, expectedPub ssh.PublicKey) (string, int) {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if expectedPub != nil && c.User() == expectedUser && bytes.Equal(pub.Marshal(), expectedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, ssh.ErrNoAuth
		},
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if expectedPass != "" && c.User() == expectedUser && string(pass) == expectedPass {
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
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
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
							if req.Type == "exec" {
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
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

func setupVaultTestEnv(t *testing.T) (*Service, *Handler, *redact.Redactor) {
	t.Helper()
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "cred-test-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	red := redact.NewRedactor()
	svc := NewService(sqlDB, vault, red)
	h := NewHandler(svc, red)
	return svc, h, red
}

func TestCredentialVaultCreateDuplicateAndRedaction(t *testing.T) {
	svc, h, _ := setupVaultTestEnv(t)
	mux := http.NewServeMux()
	h.Register(mux)

	keyPEM, _ := genEd25519KeyPEM(t)

	// Reject SSH without password or private_key
	if _, err := svc.Create(SaveRequest{
		Name:      "invalid-ssh",
		Type:      TypeSSH,
		SSHConfig: &SSHConfig{Host: "192.168.42.1"},
	}); err == nil {
		t.Fatal("expected validation error when neither password nor private_key is given")
	}

	// Create SSH with defaults (port=22, username=root, shell=sh)
	sshCreated, err := svc.Create(SaveRequest{
		Name:       "Mudi 7 - LAN",
		Type:       TypeSSH,
		SSHConfig:  &SSHConfig{Host: "192.168.42.1", KnownHostKey: ""},
		SSHSecrets: &SSHSecretsInput{PrivateKey: &SecretInput{Mode: ModeReplace, Value: keyPEM}},
	})
	if err != nil {
		t.Fatalf("create ssh: %v", err)
	}
	var cfg SSHConfig
	if err := json.Unmarshal(sshCreated.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 22 || cfg.Username != "root" || cfg.Shell != "sh" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if !sshCreated.SecretMeta.HasPrivateKey || sshCreated.SecretMeta.PublicKeyFingerprint == "" {
		t.Fatalf("expected private key meta & fingerprint, got %+v", sshCreated.SecretMeta)
	}

	// Pin a fake host key on source, then Duplicate with new host -> known_host_key cleared!
	_, hostSigner := genEd25519KeyPEM(t)
	if err := svc.SavePinnedHostKey(sshCreated.ID, hostSigner.PublicKey()); err != nil {
		t.Fatal(err)
	}
	dupSSH, err := svc.Create(SaveRequest{
		Name:               "Mudi 7 - Tailscale",
		SourceCredentialID: sshCreated.ID,
		SSHConfig:          &SSHConfig{Host: "100.64.0.1"},
		SSHSecrets:         &SSHSecretsInput{PrivateKey: &SecretInput{Mode: ModeInherit}},
	})
	if err != nil {
		t.Fatalf("duplicate ssh: %v", err)
	}
	if dupSSH.SecretMeta.KnownHostKeyFingerprint != "" {
		t.Fatalf("expected known_host_key cleared on host change, got %s", dupSSH.SecretMeta.KnownHostKeyFingerprint)
	}
	dupDec, err := svc.GetDecrypted(dupSSH.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dupDec.SSHSecret.PrivateKey != keyPEM {
		t.Fatal("expected private key to be inherited server-side")
	}

	// Webhook with opaque token-bearing URL and placeholder URL
	wh1, err := svc.Create(SaveRequest{
		Name: "Telegram Op",
		Type: TypeWebhook,
		WebhookSecrets: &WebhookSecretsInput{
			URL: &SecretInput{Mode: ModeReplace, Value: "https://api.telegram.org/botSYNTHETIC_TOKEN/sendMessage"},
		},
	})
	if err != nil {
		t.Fatalf("create webhook 1: %v", err)
	}
	if wh1.SecretMeta.URLPreview != "https://api.telegram.org/•••" {
		t.Fatalf("unexpected url_preview: %q", wh1.SecretMeta.URLPreview)
	}

	whDup, err := svc.Create(SaveRequest{
		Name:               "Telegram Copy",
		SourceCredentialID: wh1.ID,
		WebhookSecrets: &WebhookSecretsInput{
			URL: &SecretInput{Mode: ModeInherit},
		},
	})
	if err != nil {
		t.Fatalf("duplicate webhook: %v", err)
	}
	// API response must never expose plaintext URL or token
	rawJSON, _ := json.Marshal([]*CredentialView{wh1, whDup})
	if strings.Contains(string(rawJSON), "SYNTHETIC_TOKEN") || strings.Contains(string(rawJSON), "sendMessage") {
		t.Fatalf("API response leaked webhook URL secret: %s", string(rawJSON))
	}

	// Malformed webhook URL with opaque token must return HTTP 400 without echoing the URL/token
	badPayload := `{"name":"BadWH","type":"webhook","webhook_secrets":{"url":{"mode":"replace","value":"https://api.example.invalid/botSECRET_OPAQUE_999/%ZZ"}}}`
	badReq := httptest.NewRequest(http.MethodPost, "/api/credentials", bytes.NewBufferString(badPayload))
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on malformed webhook URL, got %d: %s", badRec.Code, badRec.Body.String())
	}
	if strings.Contains(badRec.Body.String(), "SECRET_OPAQUE_999") || strings.Contains(badRec.Body.String(), "%ZZ") {
		t.Fatalf("malformed webhook URL error echoed secret URL in 400 response: %s", badRec.Body.String())
	}

	// Verify update notification fires and 409 Conflict blocks delete when referenced
	var updatedID string
	svc.OnUpdate(func(id string) { updatedID = id })
	if _, err := svc.Update(wh1.ID, SaveRequest{Name: "Telegram Op Renamed"}); err != nil {
		t.Fatal(err)
	}
	if updatedID != wh1.ID {
		t.Fatalf("expected update callback for %s, got %s", wh1.ID, updatedID)
	}

	// Insert router_endpoint referencing dupSSH -> DELETE returns 409 Conflict
	if _, err := svc.db.Exec(`INSERT INTO router_endpoints (id, credential_id, priority, enabled, created_at, updated_at) VALUES ('ep1', ?, 1, 1, 'now', 'now')`, dupSSH.ID); err != nil {
		t.Fatal(err)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/credentials/"+dupSSH.ID, nil)
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on referenced delete, got %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestCredentialSSHTOFUHostPinningAndWebhookTestRedaction(t *testing.T) {
	svc, _, red := setupVaultTestEnv(t)

	clientKeyPEM, clientSigner := genEd25519KeyPEM(t)
	_, hostSigner1 := genEd25519KeyPEM(t)
	_, hostSigner2 := genEd25519KeyPEM(t)

	host1, port1 := startTestSSHServer(t, hostSigner1, "root", "", clientSigner.PublicKey())

	sshCred, err := svc.Create(SaveRequest{
		Name:       "Live Test SSH",
		Type:       TypeSSH,
		SSHConfig:  &SSHConfig{Host: host1, Port: port1, Username: "root", Shell: "sh"},
		SSHSecrets: &SSHSecretsInput{PrivateKey: &SecretInput{Mode: ModeReplace, Value: clientKeyPEM}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// First Test pins host key (TOFU)
	res1, err := TestCredential(context.Background(), svc, red, sshCred.ID)
	if err != nil || !res1.OK || !res1.HostKeyPinned {
		t.Fatalf("expected first TOFU SSH test to pass & pin, got res=%+v err=%v", res1, err)
	}

	// Point another server with different host key at a second port, update host key manually or test mismatch
	host2, port2 := startTestSSHServer(t, hostSigner2, "root", "", clientSigner.PublicKey())
	pinnedAuthorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner1.PublicKey())))
	if _, err := svc.Update(sshCred.ID, SaveRequest{
		Name:      "Live Test SSH",
		SSHConfig: &SSHConfig{Host: host2, Port: port2, Username: "root", Shell: "sh", KnownHostKey: pinnedAuthorized},
	}); err != nil {
		t.Fatal(err)
	}
	resMismatch, err := TestCredential(context.Background(), svc, red, sshCred.ID)
	if err != nil || resMismatch.OK || !strings.Contains(resMismatch.Message, "mismatch") {
		t.Fatalf("expected host key mismatch failure, got %+v err=%v", resMismatch, err)
	}

	// Reset host key allows connecting to hostSigner2 cleanly
	if _, err := svc.ResetHostKey(sshCred.ID); err != nil {
		t.Fatal(err)
	}
	resAfterReset, err := TestCredential(context.Background(), svc, red, sshCred.ID)
	if err != nil || !resAfterReset.OK {
		t.Fatalf("expected test after host key reset to succeed, got %+v err=%v", resAfterReset, err)
	}

	// Webhook test success + error redaction
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botSECRET_WEBHOOK_TOKEN/sendMessage" {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	whCred, err := svc.Create(SaveRequest{
		Name: "Live Webhook",
		Type: TypeWebhook,
		WebhookSecrets: &WebhookSecretsInput{
			URL:   &SecretInput{Mode: ModeReplace, Value: httpSrv.URL + "/bot{{secret.token}}/sendMessage"},
			Token: &SecretInput{Mode: ModeReplace, Value: "SECRET_WEBHOOK_TOKEN"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	whRes, err := TestCredential(context.Background(), svc, red, whCred.ID)
	if err != nil || !whRes.OK || whRes.StatusCode != 200 {
		t.Fatalf("expected webhook test 200, got %+v err=%v", whRes, err)
	}

	// Closed server error must never leak secret token
	httpSrv.Close()
	whFail, err := TestCredential(context.Background(), svc, red, whCred.ID)
	if err != nil || whFail.OK {
		t.Fatalf("expected webhook test failure on closed server, got %+v err=%v", whFail, err)
	}
	if strings.Contains(whFail.Message, "SECRET_WEBHOOK_TOKEN") {
		t.Fatalf("webhook failure message leaked secret token: %s", whFail.Message)
	}

	// Changing shell to zsh/fish must be rejected while credential is in router_endpoints
	if _, err := svc.db.Exec(`INSERT INTO router_endpoints (id, credential_id, priority, enabled, created_at, updated_at) VALUES ('ep-shell-check', ?, 1, 1, 'now', 'now')`, sshCred.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Update(sshCred.ID, SaveRequest{
		Name:      "Live Test SSH",
		SSHConfig: &SSHConfig{Host: host2, Port: port2, Username: "root", Shell: "fish"},
	}); err == nil || !strings.Contains(err.Error(), "router") {
		t.Fatalf("expected Update to reject non-sh/bash shell for pooled router credential, got err=%v", err)
	}

	// SavePinnedHostKey error must prevent DialSSH from succeeding unpinned
	dcUnpinned := &DecryptedCredential{
		ID:        "non-existent-id",
		Type:      TypeSSH,
		SSHConfig: &SSHConfig{Host: host2, Port: port2, Username: "root", Shell: "sh"},
		SSHSecret: &SSHSecret{PrivateKey: clientKeyPEM},
	}
	if client, _, _, err := DialSSH(context.Background(), svc, dcUnpinned, 3*time.Second); err == nil {
		_ = client.Close()
		t.Fatal("expected DialSSH to fail when SavePinnedHostKey fails")
	}
}
