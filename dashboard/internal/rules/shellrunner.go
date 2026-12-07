package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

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

	maxShellVarBodyBytes        = 64 * 1024
	maxShellVarQueryBytes       = 8 * 1024
	maxShellVarContentTypeBytes = 512
	maxShellVarMatchBytes       = 64 * 1024
	maxShellEventJSONBytes      = 96 * 1024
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

func stripNUL(s string) string {
	if !strings.ContainsRune(s, '\x00') {
		return s
	}
	return strings.ReplaceAll(s, "\x00", "")
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	// Walk back to a valid UTF-8 rune boundary so we never emit broken UTF-8 sequences.
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

func buildEnvMap(ev EventValues) [][2]string {
	tt := ev.effectiveTriggerType()
	rat := stripNUL(ev.CellularRAT)

	// Sanitize & cap regex captures (<= 64 KiB each, max 10)
	cappedMatches := make([]string, 0, min(len(ev.Captures), 10))
	for i := 0; i < len(ev.Captures) && i < 10; i++ {
		m, _ := truncateUTF8Bytes(stripNUL(ev.Captures[i]), maxShellVarMatchBytes)
		cappedMatches = append(cappedMatches, m)
	}

	autoJSON := buildBoundedAutomationEventJSON(tt, ev, cappedMatches, maxShellEventJSONBytes)

	pairs := [][2]string{
		{"AUTOMATION_TRIGGER_TYPE", tt},
		{"CELLULAR_ACTIVE_SLOT", strconv.Itoa(ev.CellularActiveSlot)},
		{"CELLULAR_RAT", rat},
		{"AUTOMATION_EVENT_JSON", autoJSON},
	}

	for i := 0; i <= 9; i++ {
		val := ""
		if i < len(cappedMatches) {
			val = cappedMatches[i]
		}
		pairs = append(pairs, [2]string{"MATCH_" + strconv.Itoa(i), val})
	}

	switch tt {
	case TriggerTypeInboundSMS:
		smsBody, _ := truncateUTF8Bytes(stripNUL(ev.SMSBody), maxShellVarBodyBytes)
		smsEventJSON := buildBoundedLegacySMSEventJSON(ev, cappedMatches, maxShellEventJSONBytes)
		pairs = append(pairs,
			[2]string{"SMS_ID", stripNUL(ev.SMSID)},
			[2]string{"SMS_SLOT", strconv.Itoa(ev.SMSSlot)},
			[2]string{"SMS_SIM_NAME", stripNUL(ev.SMSSimName)},
			[2]string{"SMS_SENDER", stripNUL(ev.SMSSender)},
			[2]string{"SMS_SENDER_TOA", stripNUL(ev.SMSSenderTOA)},
			[2]string{"SMS_BODY", smsBody},
			[2]string{"SMS_TIMESTAMP", stripNUL(ev.SMSTimestamp)},
			[2]string{"SMS_EVENT_JSON", smsEventJSON},
		)
		for i := 0; i <= 9; i++ {
			val := ""
			if i < len(cappedMatches) {
				val = cappedMatches[i]
			}
			pairs = append(pairs, [2]string{"SMS_MATCH_" + strconv.Itoa(i), val})
		}

	case TriggerTypeInboundWebhook:
		whBody, _ := truncateUTF8Bytes(stripNUL(ev.WebhookBody), maxShellVarBodyBytes)
		whQuery, _ := truncateUTF8Bytes(stripNUL(ev.WebhookQuery), maxShellVarQueryBytes)
		whCT, _ := truncateUTF8Bytes(stripNUL(ev.WebhookContentType), maxShellVarContentTypeBytes)
		pairs = append(pairs,
			[2]string{"WEBHOOK_RULE_ID", stripNUL(ev.WebhookRuleID)},
			[2]string{"WEBHOOK_NAME", stripNUL(ev.WebhookName)},
			[2]string{"WEBHOOK_METHOD", stripNUL(ev.WebhookMethod)},
			[2]string{"WEBHOOK_BODY", whBody},
			[2]string{"WEBHOOK_QUERY", whQuery},
			[2]string{"WEBHOOK_CONTENT_TYPE", whCT},
		)

	case TriggerTypeSchedule:
		pairs = append(pairs,
			[2]string{"SCHEDULE_CRON", stripNUL(ev.ScheduleCron)},
			[2]string{"SCHEDULE_FIRED_AT", stripNUL(ev.ScheduleFiredAt)},
		)

	case TriggerTypeNetworkMonitor:
		pairs = append(pairs,
			[2]string{"MONITOR_RULE_ID", stripNUL(ev.MonitorRuleID)},
			[2]string{"MONITOR_NAME", stripNUL(ev.MonitorName)},
			[2]string{"MONITOR_STATUS", stripNUL(ev.MonitorStatus)},
			[2]string{"MONITOR_PREV_STATUS", stripNUL(ev.MonitorPrevStatus)},
			[2]string{"MONITOR_REASON", stripNUL(ev.MonitorReason)},
			[2]string{"MONITOR_SLOT", strconv.Itoa(ev.MonitorSlot)},
			[2]string{"MONITOR_INTERFACE", stripNUL(ev.MonitorInterface)},
			[2]string{"MONITOR_CONSECUTIVE_FAILURES", strconv.Itoa(ev.MonitorConsecutiveFailures)},
			[2]string{"MONITOR_FAILED_COUNT", strconv.Itoa(ev.MonitorFailedCount)},
			[2]string{"MONITOR_PASSED_COUNT", strconv.Itoa(ev.MonitorPassedCount)},
			[2]string{"MONITOR_LATENCY_MS", strconv.Itoa(ev.MonitorLatencyMS)},
			[2]string{"MONITOR_PACKET_LOSS_PCT", strconv.Itoa(ev.MonitorPacketLossPct)},
		)
	}

	return pairs
}

func buildBoundedAutomationEventJSON(tt string, ev EventValues, matches []string, maxBytes int) string {
	switch tt {
	case TriggerTypeInboundWebhook:
		body, bodyTrunc := truncateUTF8Bytes(stripNUL(ev.WebhookBody), maxShellVarBodyBytes)
		query, _ := truncateUTF8Bytes(stripNUL(ev.WebhookQuery), maxShellVarQueryBytes)
		ct, _ := truncateUTF8Bytes(stripNUL(ev.WebhookContentType), maxShellVarContentTypeBytes)
		return marshalBoundedEventJSON(maxBytes, body, bodyTrunc, query, matches, func(curBody string, bTrunc bool, curQuery string, curMatches []string, eTrunc bool) any {
			m := map[string]any{
				"trigger_type": TriggerTypeInboundWebhook,
				"webhook": map[string]any{
					"rule_id":        stripNUL(ev.WebhookRuleID),
					"name":           stripNUL(ev.WebhookName),
					"method":         stripNUL(ev.WebhookMethod),
					"content_type":   ct,
					"query":          curQuery,
					"body":           curBody,
					"body_truncated": bTrunc,
				},
				"cellular": map[string]any{
					"active_slot": ev.CellularActiveSlot,
					"rat":         stripNUL(ev.CellularRAT),
				},
				"matches": curMatches,
			}
			if eTrunc {
				m["event_truncated"] = true
			}
			return m
		})

	case TriggerTypeSchedule:
		return marshalBoundedEventJSON(maxBytes, "", false, "", matches, func(_ string, _ bool, _ string, curMatches []string, eTrunc bool) any {
			m := map[string]any{
				"trigger_type": TriggerTypeSchedule,
				"schedule": map[string]any{
					"cron":     stripNUL(ev.ScheduleCron),
					"fired_at": stripNUL(ev.ScheduleFiredAt),
				},
				"cellular": map[string]any{
					"active_slot": ev.CellularActiveSlot,
					"rat":         stripNUL(ev.CellularRAT),
				},
				"matches": curMatches,
			}
			if eTrunc {
				m["event_truncated"] = true
			}
			return m
		})

	case TriggerTypeNetworkMonitor:
		return marshalBoundedEventJSON(maxBytes, "", false, "", matches, func(_ string, _ bool, _ string, curMatches []string, eTrunc bool) any {
			m := map[string]any{
				"trigger_type": TriggerTypeNetworkMonitor,
				"monitor": map[string]any{
					"rule_id":              stripNUL(ev.MonitorRuleID),
					"name":                 stripNUL(ev.MonitorName),
					"status":               stripNUL(ev.MonitorStatus),
					"prev_status":          stripNUL(ev.MonitorPrevStatus),
					"reason":               stripNUL(ev.MonitorReason),
					"slot":                 ev.MonitorSlot,
					"interface":            stripNUL(ev.MonitorInterface),
					"consecutive_failures": ev.MonitorConsecutiveFailures,
					"failed_count":         ev.MonitorFailedCount,
					"passed_count":         ev.MonitorPassedCount,
					"latency_ms":           ev.MonitorLatencyMS,
					"packet_loss_pct":      ev.MonitorPacketLossPct,
				},
				"cellular": map[string]any{
					"active_slot": ev.CellularActiveSlot,
					"rat":         stripNUL(ev.CellularRAT),
				},
				"matches": curMatches,
			}
			if eTrunc {
				m["event_truncated"] = true
			}
			return m
		})

	default: // inbound_sms
		body, bodyTrunc := truncateUTF8Bytes(stripNUL(ev.SMSBody), maxShellVarBodyBytes)
		return marshalBoundedEventJSON(maxBytes, body, bodyTrunc, "", matches, func(curBody string, bTrunc bool, _ string, curMatches []string, eTrunc bool) any {
			smsObj := map[string]any{
				"id":         stripNUL(ev.SMSID),
				"slot":       ev.SMSSlot,
				"sim_name":   stripNUL(ev.SMSSimName),
				"sender":     stripNUL(ev.SMSSender),
				"sender_toa": stripNUL(ev.SMSSenderTOA),
				"body":       curBody,
				"timestamp":  stripNUL(ev.SMSTimestamp),
			}
			if bTrunc {
				smsObj["body_truncated"] = true
			}
			m := map[string]any{
				"trigger_type": TriggerTypeInboundSMS,
				"sms":          smsObj,
				"cellular": map[string]any{
					"active_slot": ev.CellularActiveSlot,
					"rat":         stripNUL(ev.CellularRAT),
				},
				"matches": curMatches,
			}
			if eTrunc {
				m["event_truncated"] = true
			}
			return m
		})
	}
}

func buildBoundedLegacySMSEventJSON(ev EventValues, matches []string, maxBytes int) string {
	body, bodyTrunc := truncateUTF8Bytes(stripNUL(ev.SMSBody), maxShellVarBodyBytes)
	return marshalBoundedEventJSON(maxBytes, body, bodyTrunc, "", matches, func(curBody string, bTrunc bool, _ string, curMatches []string, eTrunc bool) any {
		m := map[string]any{
			"sms_id":               stripNUL(ev.SMSID),
			"sms_slot":             ev.SMSSlot,
			"sms_sim_name":         stripNUL(ev.SMSSimName),
			"sms_sender":           stripNUL(ev.SMSSender),
			"sms_sender_toa":       stripNUL(ev.SMSSenderTOA),
			"sms_body":             curBody,
			"sms_timestamp":        stripNUL(ev.SMSTimestamp),
			"cellular_active_slot": ev.CellularActiveSlot,
			"cellular_rat":         stripNUL(ev.CellularRAT),
			"matches":              curMatches,
		}
		if bTrunc {
			m["body_truncated"] = true
		}
		if eTrunc {
			m["event_truncated"] = true
		}
		return m
	})
}

// marshalBoundedEventJSON guarantees the resulting JSON strictly satisfies len(out) <= maxBytes (96 KiB)
// by first truncating embedded body (setting body_truncated), then if still > maxBytes,
// trimming embedded query and matches (setting event_truncated).
func marshalBoundedEventJSON(
	maxBytes int,
	body string,
	bodyTrunc bool,
	query string,
	matches []string,
	build func(curBody string, bTrunc bool, curQuery string, curMatches []string, eTrunc bool) any,
) string {
	curMatches := append([]string(nil), matches...)
	if curMatches == nil {
		curMatches = []string{}
	}
	curBody := body
	curQuery := query
	bTrunc := bodyTrunc
	eTrunc := false

	b, _ := json.Marshal(build(curBody, bTrunc, curQuery, curMatches, eTrunc))
	if len(b) <= maxBytes {
		return string(b)
	}

	// Phase 1: binary-search shrink embedded body first
	if len(curBody) > 0 {
		lo, hi := 0, len(curBody)
		best := ""
		for lo <= hi {
			mid := (lo + hi) / 2
			cand, _ := truncateUTF8Bytes(curBody, mid)
			enc, _ := json.Marshal(build(cand, true, curQuery, curMatches, false))
			if len(enc) <= maxBytes {
				best = cand
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		curBody = best
		bTrunc = true
		b, _ = json.Marshal(build(curBody, bTrunc, curQuery, curMatches, false))
		if len(b) <= maxBytes {
			return string(b)
		}
	}

	// Phase 2: still > maxBytes (e.g., large regex captures or heavily escaped query) -> trim matches & query with event_truncated: true
	eTrunc = true
	if len(curQuery) > 1024 {
		curQuery, _ = truncateUTF8Bytes(curQuery, 1024)
		b, _ = json.Marshal(build(curBody, bTrunc, curQuery, curMatches, eTrunc))
		if len(b) <= maxBytes {
			return string(b)
		}
	}

	// Binary search max per-match cap across matches
	if len(curMatches) > 0 {
		maxLen := 0
		for _, m := range curMatches {
			if len(m) > maxLen {
				maxLen = len(m)
			}
		}
		lo, hi := 0, maxLen
		bestMatches := make([]string, len(curMatches))
		for lo <= hi {
			mid := (lo + hi) / 2
			cand := make([]string, len(curMatches))
			for i, m := range curMatches {
				cand[i], _ = truncateUTF8Bytes(m, mid)
			}
			enc, _ := json.Marshal(build(curBody, bTrunc, curQuery, cand, eTrunc))
			if len(enc) <= maxBytes {
				bestMatches = cand
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		curMatches = bestMatches
		b, _ = json.Marshal(build(curBody, bTrunc, curQuery, curMatches, eTrunc))
		if len(b) <= maxBytes {
			return string(b)
		}
	}

	// Final fallback: drop matches and query completely so maxBytes is unconditionally respected
	curMatches = []string{}
	curQuery = ""
	curBody = ""
	b, _ = json.Marshal(build(curBody, bTrunc, curQuery, curMatches, true))
	return string(b)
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

	_, stdinPayload, err := BuildStdinPayload(sh, ev, script)
	if err != nil {
		return ShellRunResult{Status: "failed", DurationMS: time.Since(start).Milliseconds(), ErrorCode: "invalid_shell"}
	}

	cmd := exec.Command(binPath, "-s")
	cmd.Stdin = strings.NewReader(stdinPayload)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	tz := strings.TrimSpace(os.Getenv("TZ"))
	if tz == "" {
		tz = "UTC"
	}
	// Sanitized minimal environment allowlist excluding APP_SECRET_KEY, DASHBOARD_PASSWORD, etc.
	// Event variables stream via the POSIX export prologue over stdin (unified with SSH targets).
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"LANG=C.UTF-8",
		"TZ=" + tz,
	}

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
