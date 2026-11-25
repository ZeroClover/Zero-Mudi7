package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/router"
)

const (
	TargetRouter      = "router"
	TargetContainer   = "container"
	TargetExternalSSH = "external_ssh"

	defaultShellTimeoutSeconds = 15
	maxShellOutputBytes        = 64 * 1024
)

// ShellRunResult holds non-content outcome metrics for exec_shell execution.
type ShellRunResult struct {
	Status      string
	DurationMS  int64
	ExitCode    int
	StdoutBytes int
	StderrBytes int
	ErrorCode   string
}

// ShellRunner executes user scripts across router, container, and external_ssh via stdin only.
type ShellRunner struct {
	connector      *router.Connector
	creds          *credentials.Service
	maxOutputBytes int
}

// NewShellRunner creates a 3-target stdin-driven ShellRunner with the default 64 KiB output cap.
func NewShellRunner(connector *router.Connector, creds *credentials.Service) *ShellRunner {
	return NewShellRunnerWithLimit(connector, creds, maxShellOutputBytes)
}

// NewShellRunnerWithLimit creates a 3-target stdin-driven ShellRunner with a configurable output capture cap.
func NewShellRunnerWithLimit(connector *router.Connector, creds *credentials.Service, maxOutputBytes int) *ShellRunner {
	if maxOutputBytes <= 0 {
		maxOutputBytes = maxShellOutputBytes
	}
	return &ShellRunner{connector: connector, creds: creds, maxOutputBytes: maxOutputBytes}
}

// BuildStdinPayload constructs the dialect-escaped environment prologue plus /dev/null-isolated user script.
func BuildStdinPayload(shell string, ev EventValues, userScript string) (interpCmd string, stdinData string, err error) {
	sh := strings.ToLower(strings.TrimSpace(shell))
	if sh == "" {
		sh = "sh"
	}
	vars := buildEnvMap(ev)

	var sb strings.Builder
	switch sh {
	case "sh", "bash", "zsh":
		interpCmd = sh + " -s"
		for _, kv := range vars {
			sb.WriteString("export ")
			sb.WriteString(kv[0])
			sb.WriteByte('=')
			sb.WriteString(quotePOSIX(kv[1]))
			sb.WriteByte('\n')
		}
		sb.WriteString("{\n:\n")
		sb.WriteString(userScript)
		if !strings.HasSuffix(userScript, "\n") {
			sb.WriteByte('\n')
		}
		sb.WriteString("} </dev/null\n")
		return interpCmd, sb.String(), nil

	case "fish":
		interpCmd = "fish"
		for _, kv := range vars {
			sb.WriteString("set -gx ")
			sb.WriteString(kv[0])
			sb.WriteByte(' ')
			sb.WriteString(quoteFish(kv[1]))
			sb.WriteByte('\n')
		}
		sb.WriteString("begin\ntrue\n")
		sb.WriteString(userScript)
		if !strings.HasSuffix(userScript, "\n") {
			sb.WriteByte('\n')
		}
		sb.WriteString("end </dev/null\n")
		return interpCmd, sb.String(), nil

	default:
		return "", "", fmt.Errorf("unsupported shell %q", shell)
	}
}

func buildEnvMap(ev EventValues) [][2]string {
	eventJSON, _ := json.Marshal(map[string]any{
		"sms_id":               ev.SMSID,
		"sms_slot":             ev.SMSSlot,
		"sms_sim_name":         ev.SMSSimName,
		"sms_sender":           ev.SMSSender,
		"sms_sender_toa":       ev.SMSSenderTOA,
		"sms_body":             ev.SMSBody,
		"sms_timestamp":        ev.SMSTimestamp,
		"cellular_active_slot": ev.CellularActiveSlot,
		"cellular_rat":         ev.CellularRAT,
		"matches":              ev.Captures,
	})
	pairs := [][2]string{
		{"SMS_ID", ev.SMSID},
		{"SMS_SLOT", strconv.Itoa(ev.SMSSlot)},
		{"SMS_SIM_NAME", ev.SMSSimName},
		{"SMS_SENDER", ev.SMSSender},
		{"SMS_SENDER_TOA", ev.SMSSenderTOA},
		{"SMS_BODY", ev.SMSBody},
		{"SMS_TIMESTAMP", ev.SMSTimestamp},
		{"CELLULAR_ACTIVE_SLOT", strconv.Itoa(ev.CellularActiveSlot)},
		{"SMS_EVENT_JSON", string(eventJSON)},
	}
	for i := 0; i <= 9; i++ {
		val := ""
		if i < len(ev.Captures) {
			val = ev.Captures[i]
		}
		pairs = append(pairs, [2]string{"SMS_MATCH_" + strconv.Itoa(i), val})
	}
	return pairs
}

func quotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteFish(s string) string {
	// Inside fish single quotes, only backslash and single-quote are special.
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

// Run executes an exec_shell action across router (default), container, or external_ssh.
func (r *ShellRunner) Run(ctx context.Context, target, containerShell, credID, script string, timeoutSec int, ev EventValues) ShellRunResult {
	if target == "" {
		target = TargetRouter
	}
	if timeoutSec <= 0 {
		timeoutSec = defaultShellTimeoutSeconds
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	start := time.Now()

	limit := r.maxOutputBytes
	if limit <= 0 {
		limit = maxShellOutputBytes
	}

	switch target {
	case TargetRouter:
		if r.connector == nil {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "no_router_connection"}
		}
		_, shell, ok := r.connector.ActiveCredentialShell()
		if !ok || shell == "" {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "no_router_connection"}
		}
		interpCmd, stdinPayload, err := BuildStdinPayload(shell, ev, script)
		if err != nil {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_shell"}
		}
		_, _, outTotal, errTotal, code, runErr := r.connector.OpenShellSession(runCtx, interpCmd, strings.NewReader(stdinPayload), limit)
		return classifyRunResult(start, outTotal, errTotal, code, runErr)

	case TargetExternalSSH:
		if r.creds == nil || credID == "" {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "missing_credential"}
		}
		dc, err := r.creds.GetDecrypted(credID)
		if err != nil || dc.Type != credentials.TypeSSH || dc.SSHConfig == nil {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_credential"}
		}
		interpCmd, stdinPayload, err := BuildStdinPayload(dc.SSHConfig.Shell, ev, script)
		if err != nil {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_shell"}
		}
		client, _, _, err := credentials.DialSSH(runCtx, r.creds, dc, 8*time.Second)
		if err != nil {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "ssh_dial_failed"}
		}
		defer func() { _ = client.Close() }()

		_, _, outTotal, errTotal, code, runErr := execSSHStdin(runCtx, client, interpCmd, stdinPayload, limit)
		return classifyRunResult(start, outTotal, errTotal, code, runErr)

	case TargetContainer:
		sh := strings.ToLower(strings.TrimSpace(containerShell))
		if sh == "" {
			sh = "sh"
		}
		if sh != "sh" && sh != "bash" {
			return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_shell"}
		}
		return runContainerShell(runCtx, sh, script, ev, limit, start)

	default:
		return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_target"}
	}
}

func execSSHStdin(ctx context.Context, client *ssh.Client, interpCmd, stdinPayload string, maxBytes int) ([]byte, []byte, int, int, int, error) {
	outBuf := &limitedBuf{limit: maxBytes}
	errBuf := &limitedBuf{limit: maxBytes}

	type startRes struct {
		sess *ssh.Session
		err  error
	}
	startCh := make(chan startRes, 1)
	go func() {
		s, err := client.NewSession()
		if err != nil {
			startCh <- startRes{err: err}
			return
		}
		s.Stdin = strings.NewReader(stdinPayload)
		s.Stdout = outBuf
		s.Stderr = errBuf
		if err := s.Start(interpCmd); err != nil {
			_ = s.Close()
			startCh <- startRes{err: err}
			return
		}
		startCh <- startRes{sess: s}
	}()

	var sess *ssh.Session
	select {
	case res := <-startCh:
		if res.err != nil {
			return nil, nil, 0, 0, -1, res.err
		}
		sess = res.sess
	case <-ctx.Done():
		_ = client.Close()
		go func() {
			if res := <-startCh; res.sess != nil {
				_ = res.sess.Close()
			}
		}()
		return nil, nil, 0, 0, -1, ctx.Err()
	}
	defer func() { _ = sess.Close() }()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- sess.Wait()
	}()
	select {
	case waitErr := <-waitCh:
		outSnap, outTotal := outBuf.Snapshot()
		errSnap, errTotal := errBuf.Snapshot()
		if waitErr == nil {
			return outSnap, errSnap, outTotal, errTotal, 0, nil
		}
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			return outSnap, errSnap, outTotal, errTotal, exitErr.ExitStatus(), waitErr
		}
		return outSnap, errSnap, outTotal, errTotal, -1, waitErr
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		select {
		case <-waitCh:
		case <-time.After(300 * time.Millisecond):
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
			_ = client.Close()
		}
		outSnap, outTotal := outBuf.Snapshot()
		errSnap, errTotal := errBuf.Snapshot()
		return outSnap, errSnap, outTotal, errTotal, -1, ctx.Err()
	}
}

func runContainerShell(ctx context.Context, sh, script string, ev EventValues, limit int, start time.Time) ShellRunResult {
	binPath := "/bin/sh"
	if sh == "bash" {
		if p, err := exec.LookPath("bash"); err == nil {
			binPath = p
		} else {
			binPath = "/bin/bash"
		}
	}

	wrapped := "{\n:\n" + script + "\n} </dev/null\n"
	cmd := exec.Command(binPath, "-s")
	cmd.Stdin = strings.NewReader(wrapped)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Sanitized environment allowlist excluding APP_SECRET_KEY, DASHBOARD_PASSWORD, etc.
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"LANG=C.UTF-8",
		"TZ=UTC",
	}
	for _, kv := range buildEnvMap(ev) {
		env = append(env, kv[0]+"="+kv[1])
	}
	cmd.Env = env

	outBuf := &limitedBuf{limit: limit}
	errBuf := &limitedBuf{limit: limit}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "exec_start_failed"}
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case err := <-waitCh:
		_, outTotal := outBuf.Snapshot()
		_, errTotal := errBuf.Snapshot()
		if err == nil {
			return ShellRunResult{
				Status:      "success",
				DurationMS:  time.Since(start).Milliseconds(),
				ExitCode:    0,
				StdoutBytes: outTotal,
				StderrBytes: errTotal,
			}
		}
		code := -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		}
		return ShellRunResult{
			Status:      "failed",
			DurationMS:  time.Since(start).Milliseconds(),
			ExitCode:    code,
			StdoutBytes: outTotal,
			StderrBytes: errTotal,
			ErrorCode:   "nonzero_exit",
		}
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(300 * time.Millisecond):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		}
		_, outTotal := outBuf.Snapshot()
		_, errTotal := errBuf.Snapshot()
		return ShellRunResult{
			Status:      "failed",
			DurationMS:  time.Since(start).Milliseconds(),
			ExitCode:    -1,
			StdoutBytes: outTotal,
			StderrBytes: errTotal,
			ErrorCode:   "timeout",
		}
	}
}

func classifyRunResult(start time.Time, outLen, errLen, code int, err error) ShellRunResult {
	dur := time.Since(start).Milliseconds()
	if err == nil && code == 0 {
		return ShellRunResult{
			Status:      "success",
			DurationMS:  dur,
			ExitCode:    0,
			StdoutBytes: outLen,
			StderrBytes: errLen,
		}
	}
	errCode := "nonzero_exit"
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		errCode = "timeout"
	} else if code < 0 {
		errCode = "transport_error"
	}
	return ShellRunResult{
		Status:      "failed",
		DurationMS:  dur,
		ExitCode:    code,
		StdoutBytes: outLen,
		StderrBytes: errLen,
		ErrorCode:   errCode,
	}
}

type limitedBuf struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	totalSeen int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.totalSeen += len(p)
	if l.limit <= 0 {
		l.buf.Write(p)
		return len(p), nil
	}
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (l *limitedBuf) Snapshot() ([]byte, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...), l.totalSeen
}

func (l *limitedBuf) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...)
}
