package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/redact"
)

// HostKeyMismatchError indicates the remote SSH server presented a host key differing from known_host_key.
type HostKeyMismatchError struct {
	ExpectedFingerprint string
	ActualFingerprint   string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("ssh host key mismatch (expected %s, got %s): reset or update host key to trust", e.ExpectedFingerprint, e.ActualFingerprint)
}

// DialSSH connects to an SSH target using public-key-first then password fallback, enforcing TOFU or pinned host keys.
func DialSSH(ctx context.Context, svc *Service, dc *DecryptedCredential, timeout time.Duration) (client *ssh.Client, hostFP string, pinnedNow bool, err error) {
	if dc == nil || dc.SSHConfig == nil || dc.SSHSecret == nil {
		return nil, "", false, errors.New("not an ssh credential")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var authMethods []ssh.AuthMethod
	if strings.TrimSpace(dc.SSHSecret.PrivateKey) != "" {
		var signer ssh.Signer
		if dc.SSHSecret.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(dc.SSHSecret.PrivateKey), []byte(dc.SSHSecret.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(dc.SSHSecret.PrivateKey))
		}
		if err != nil {
			return nil, "", false, fmt.Errorf("parse private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if dc.SSHSecret.Password != "" {
		authMethods = append(authMethods, ssh.Password(dc.SSHSecret.Password))
	}
	if len(authMethods) == 0 {
		return nil, "", false, errors.New("no ssh authentication method configured")
	}

	var pinnedKey ssh.PublicKey
	if strings.TrimSpace(dc.SSHConfig.KnownHostKey) != "" {
		var parseErr error
		pinnedKey, _, _, _, parseErr = ssh.ParseAuthorizedKey([]byte(dc.SSHConfig.KnownHostKey))
		if parseErr != nil {
			return nil, "", false, fmt.Errorf("parse pinned known_host_key: %w", parseErr)
		}
	}

	var presentedKey ssh.PublicKey
	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		presentedKey = key
		if pinnedKey != nil {
			if !bytes.Equal(key.Marshal(), pinnedKey.Marshal()) {
				return &HostKeyMismatchError{
					ExpectedFingerprint: ssh.FingerprintSHA256(pinnedKey),
					ActualFingerprint:   ssh.FingerprintSHA256(key),
				}
			}
			return nil
		}
		return nil
	}

	cfg := &ssh.ClientConfig{
		User:            dc.SSHConfig.Username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(dc.SSHConfig.Host, fmt.Sprintf("%d", dc.SSHConfig.Port))
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", false, err
	}

	// Ensure cancellation during SSH handshake closes the TCP connection promptly.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-done:
		}
	}()

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	close(done)
	if err != nil {
		_ = rawConn.Close()
		return nil, "", false, err
	}
	client = ssh.NewClient(sshConn, chans, reqs)

	if presentedKey != nil {
		hostFP = ssh.FingerprintSHA256(presentedKey)
		if pinnedKey == nil && svc != nil {
			if saveErr := svc.SavePinnedHostKey(dc.ID, presentedKey); saveErr != nil {
				_ = client.Close()
				return nil, "", false, fmt.Errorf("persist pinned host key: %w", saveErr)
			}
			pinnedNow = true
		}
	}
	return client, hostFP, pinnedNow, nil
}

// TestCredential performs a live connectivity probe for an ssh or webhook credential.
func TestCredential(ctx context.Context, svc *Service, redactor *redact.Redactor, id string) (*TestResult, error) {
	dc, err := svc.GetDecrypted(id)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	switch dc.Type {
	case TypeSSH:
		testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		client, hostFP, pinnedNow, err := DialSSH(testCtx, svc, dc, 10*time.Second)
		if err != nil {
			return &TestResult{
				OK:      false,
				RTTMS:   time.Since(start).Milliseconds(),
				Message: scrubDiag(redactor, err.Error()),
			}, nil
		}
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-testCtx.Done():
				_ = client.Close()
			case <-done:
			}
		}()
		defer func() { _ = client.Close() }()

		sess, err := client.NewSession()
		if err != nil {
			msg := err.Error()
			if testCtx.Err() != nil {
				msg = testCtx.Err().Error()
			}
			return &TestResult{
				OK:                 false,
				RTTMS:              time.Since(start).Milliseconds(),
				HostKeyFingerprint: hostFP,
				HostKeyPinned:      pinnedNow,
				Message:            scrubDiag(redactor, msg),
			}, nil
		}
		defer func() { _ = sess.Close() }()

		if err := sess.Run("true"); err != nil {
			msg := err.Error()
			if testCtx.Err() != nil {
				msg = testCtx.Err().Error()
			}
			return &TestResult{
				OK:                 false,
				RTTMS:              time.Since(start).Milliseconds(),
				HostKeyFingerprint: hostFP,
				HostKeyPinned:      pinnedNow,
				Message:            scrubDiag(redactor, msg),
			}, nil
		}

		return &TestResult{
			OK:                 true,
			RTTMS:              time.Since(start).Milliseconds(),
			HostKeyFingerprint: hostFP,
			HostKeyPinned:      pinnedNow,
			Message:            "SSH connection and command probe succeeded",
		}, nil

	case TypeWebhook:
		return testWebhook(ctx, redactor, dc, start), nil
	default:
		return nil, fmt.Errorf("unsupported credential type %q", dc.Type)
	}
}

func testWebhook(ctx context.Context, redactor *redact.Redactor, dc *DecryptedCredential, start time.Time) *TestResult {
	targetURL := RenderTestWebhookURL(dc.WebhookSecret.URL, dc.WebhookSecret.Token)
	var bodyReader io.Reader
	if dc.WebhookConfig.Method != http.MethodGet {
		bodyStr := dc.WebhookConfig.BodyTemplate
		if strings.TrimSpace(bodyStr) == "" {
			payload, _ := json.Marshal(map[string]any{
				"event":   "credential_test",
				"message": "Mudi 7 Dashboard webhook connectivity test",
			})
			bodyReader = bytes.NewReader(payload)
		} else {
			rendered := reTemplateToken.ReplaceAllString(bodyStr, "test")
			bodyReader = strings.NewReader(rendered)
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, dc.WebhookConfig.Method, targetURL, bodyReader)
	if err != nil {
		msg := err.Error()
		var uErr *url.Error
		if errors.As(err, &uErr) && uErr.Err != nil {
			msg = uErr.Err.Error()
		}
		return &TestResult{
			OK:      false,
			RTTMS:   time.Since(start).Milliseconds(),
			Message: scrubDiag(redactor, msg),
		}
	}
	if dc.WebhookConfig.Method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
	}
	ApplyWebhookHeaders(req, dc.WebhookConfig, dc.WebhookSecret)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		msg := err.Error()
		var uErr *url.Error
		if errors.As(err, &uErr) && uErr.Err != nil {
			msg = uErr.Err.Error()
		}
		return &TestResult{
			OK:      false,
			RTTMS:   time.Since(start).Milliseconds(),
			Message: scrubDiag(redactor, msg),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	msg := fmt.Sprintf("Webhook responded with HTTP %d", resp.StatusCode)
	return &TestResult{
		OK:         ok,
		RTTMS:      time.Since(start).Milliseconds(),
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}

// RenderTestWebhookURL substitutes {{secret.token}} raw and replaces sample event placeholders with safe test values.
func RenderTestWebhookURL(rawURL, token string) string {
	idx := strings.IndexByte(rawURL, '?')
	pathPart := rawURL
	queryPart := ""
	if idx >= 0 {
		pathPart = rawURL[:idx]
		queryPart = rawURL[idx+1:]
	}
	replacePart := func(part string, escapeFn func(string) string) string {
		return reTemplateToken.ReplaceAllStringFunc(part, func(tok string) string {
			inner := strings.TrimSpace(tok[2 : len(tok)-2])
			if inner == "secret.token" {
				return token
			}
			return escapeFn("test")
		})
	}
	out := replacePart(pathPart, url.PathEscape)
	if idx >= 0 {
		out += "?" + replacePart(queryPart, url.QueryEscape)
	}
	return out
}

// ApplyWebhookHeaders attaches non-secret headers, secret headers, and auth credentials to an HTTP request.
func ApplyWebhookHeaders(req *http.Request, cfg *WebhookConfig, sec *WebhookSecret) {
	for k, v := range cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	for k, v := range sec.SecretHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	switch sec.AuthType {
	case "bearer":
		if sec.Token != "" {
			req.Header.Set("Authorization", "Bearer "+sec.Token)
		}
	case "basic":
		if sec.BasicUser != "" || sec.BasicPass != "" {
			req.SetBasicAuth(sec.BasicUser, sec.BasicPass)
		}
	case "header":
		if sec.Token != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", sec.Token)
		}
	}
}

func scrubDiag(redactor *redact.Redactor, msg string) string {
	if redactor != nil {
		return redactor.ScrubString(msg)
	}
	return msg
}
