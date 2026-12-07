package router

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/redact"
)

const (
	HookTag = "# mudi7-dashboard-hook"

	// Known GL.iNet GL-E5800 4.10.4 checksums from patches/sms-email-forward-format/checksums.sha256.
	KnownStockForwardSHA256   = "da84e7d2d1a4a4589952bb2ad038a13204607adcfe60afed6a4d82f636d8a17f"
	KnownPatchedForwardSHA256 = "24ce602aadeebcb7f14634845bb7addd21e8d0b654f499d375c2d76f6b84d64e"

	HookStateStock      = "stock"
	HookStateModified   = "modified"
	HookStateIneligible = "ineligible"

	HookBaselineStock   = "stock"
	HookBaselinePatched = "sms-email-forward-format"

	maxHookProbeFileBytes     = 1024 * 1024
	healthzProbeMaxBytes      = 64 * 1024
	healthzProbePerURLTimeout = 8 * time.Second
	defaultHealthzProbeCmd    = `if [ -x /usr/bin/timeout ]; then exec /usr/bin/timeout 6 /usr/bin/curl -sS -i --connect-timeout 2 --max-time 4 -K -; else exec /usr/bin/curl -sS -i --connect-timeout 2 --max-time 4 -K -; fi`
)

// HookReachabilityResult describes the router-side /healthz probe result for a single callback URL.
type HookReachabilityResult struct {
	CallbackURL string `json:"callback_url"`
	HealthzURL  string `json:"healthz_url"`
	Reachable   bool   `json:"reachable"`
	StatusCode  int    `json:"status_code,omitempty"`
	LatencyMS   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

// HookReachabilityReport summarizes router-side /healthz reachability across all ordered callback URLs.
type HookReachabilityReport struct {
	Reachable      bool                     `json:"reachable"`
	ReachableCount int                      `json:"reachable_count"`
	TotalCount     int                      `json:"total_count"`
	Results        []HookReachabilityResult `json:"results"`
}

// HookStatus describes the live router file inspection result for the inbound SMS wakeup hook.
type HookStatus struct {
	State             string                  `json:"state"`
	Reason            string                  `json:"reason,omitempty"`
	Baseline          string                  `json:"baseline,omitempty"`
	FirmwareVersion   string                  `json:"firmware_version,omitempty"`
	RomForwardSHA256  string                  `json:"rom_forward_sha256,omitempty"`
	ForwardSHA256     string                  `json:"forward_sha256,omitempty"`
	ExpectedStockSHA  string                  `json:"expected_stock_sha256"`
	ExpectedPatchSHA  string                  `json:"expected_patched_sha256"`
	HookScriptPresent bool                    `json:"hook_script_present"`
	BackupPresent     bool                    `json:"backup_present"`
	DeployedURLs      []string                `json:"deployed_urls,omitempty"`
	TokenInSync       *bool                   `json:"token_in_sync,omitempty"`
	Reachability      *HookReachabilityReport `json:"reachability,omitempty"`
}

// HookValidationError indicates invalid operator input such as malformed callback URLs.
type HookValidationError struct {
	Message string
}

func (e *HookValidationError) Error() string { return e.Message }

// HookStateError indicates that the requested deploy or restore cannot proceed in the router's live file state.
type HookStateError struct {
	Message string
	Status  HookStatus
}

func (e *HookStateError) Error() string { return e.Message }

// HookReachabilityError indicates that the router could not reach any configured callback /healthz URL.
type HookReachabilityError struct {
	Message      string
	Reachability HookReachabilityReport
	Status       HookStatus
}

func (e *HookReachabilityError) Error() string { return e.Message }

type hookTargetConfig struct {
	romForwardPath  string
	forwardPath     string
	backupPath      string
	hookScriptPath  string
	glVersionPath   string
	stockSHA256     string
	patchedSHA256   string
	healthzProbeCmd string
}

func defaultHookTargetConfig() hookTargetConfig {
	return hookTargetConfig{
		romForwardPath:  "/rom/etc/forward",
		forwardPath:     "/etc/forward",
		backupPath:      "/etc/forward.pre-mudi-dashboard",
		hookScriptPath:  "/etc/mudi7-dashboard-hook.sh",
		glVersionPath:   "/etc/glversion",
		stockSHA256:     KnownStockForwardSHA256,
		patchedSHA256:   KnownPatchedForwardSHA256,
		healthzProbeCmd: defaultHealthzProbeCmd,
	}
}

type probedFile struct {
	exists   bool
	tooLarge bool
	content  []byte
}

type routerFileSnapshot struct {
	romForward probedFile
	forward    probedFile
	backup     probedFile
	hookScript probedFile
	glVersion  probedFile
}

// HookManager inspects, deploys, updates, and restores the router inbound SMS wakeup hook over SSH.
type HookManager struct {
	connector *Connector
	webhook   *InboundWebhook
	redactor  *redact.Redactor

	mu     sync.Mutex
	target hookTargetConfig
}

// NewHookManager constructs a HookManager targeting the standard GL-E5800 paths.
func NewHookManager(connector *Connector, webhook *InboundWebhook, redactor *redact.Redactor) *HookManager {
	return &HookManager{
		connector: connector,
		webhook:   webhook,
		redactor:  redactor,
		target:    defaultHookTargetConfig(),
	}
}

// Inspect performs a read-only SSH probe of the router's /rom/etc/forward, /etc/forward,
// backup, and hook script, classifying the target as stock, modified, or ineligible.
func (m *HookManager) Inspect(ctx context.Context) (HookStatus, error) {
	if m.connector == nil {
		return HookStatus{}, ErrNoRouterEndpoint
	}
	snap, err := m.probeFiles(ctx)
	if err != nil {
		return HookStatus{}, err
	}
	secret := ""
	if m.webhook != nil {
		secret = m.webhook.Secret()
	}
	return classifyHookState(snap, secret, m.target), nil
}

// CheckReachability tests over SSH whether the Mudi 7 router can reach the Dashboard /healthz URL
// derived from each configured callback URL.
func (m *HookManager) CheckReachability(ctx context.Context, urls []string) (HookReachabilityReport, error) {
	if m.connector == nil {
		return HookReachabilityReport{}, ErrNoRouterEndpoint
	}
	cleanURLs, err := NormalizeHookURLs(urls)
	if err != nil {
		return HookReachabilityReport{}, err
	}
	return m.checkReachabilityNormalized(ctx, cleanURLs)
}

// Deploy verifies router file eligibility and router-to-dashboard /healthz reachability over SSH,
// then installs the inbound SMS wakeup hook (when stock) or updates the deployed hook script
// (when modified), refusing ineligible or unreachable targets without touching device files.
func (m *HookManager) Deploy(ctx context.Context, urls []string) (HookStatus, error) {
	if m.connector == nil {
		return HookStatus{}, ErrNoRouterEndpoint
	}
	cleanURLs, err := NormalizeHookURLs(urls)
	if err != nil {
		return HookStatus{}, err
	}
	secret := ""
	if m.webhook != nil {
		secret = m.webhook.Secret()
	}
	hookScript, err := BuildHookScript(cleanURLs, secret)
	if err != nil {
		return HookStatus{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snap, err := m.probeFiles(ctx)
	if err != nil {
		return HookStatus{}, err
	}
	st := classifyHookState(snap, secret, m.target)
	if st.State == HookStateIneligible {
		return st, &HookStateError{
			Message: st.Reason,
			Status:  st,
		}
	}

	reachability, err := m.checkReachabilityNormalized(ctx, cleanURLs)
	if err != nil {
		return HookStatus{}, err
	}
	if !reachability.Reachable {
		return st, &HookReachabilityError{
			Message:      fmt.Sprintf("router could not reach any callback /healthz URL (%d/%d reachable); deployment aborted", reachability.ReachableCount, reachability.TotalCount),
			Reachability: reachability,
			Status:       st,
		}
	}

	expectedCurSHA := sha256Hex(snap.forward.content)
	if err := m.writeHookScript(ctx, expectedCurSHA, hookScript); err != nil {
		return m.handleMutationError(ctx, secret, err)
	}

	if st.State == HookStateStock {
		newForward := buildModifiedForward(snap.forward.content, expectedHookLine(m.target.hookScriptPath))
		if err := m.writeBackupAndForward(ctx, expectedCurSHA, newForward); err != nil {
			if !snap.hookScript.exists {
				cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _, _ = m.connector.RunCommand(cleanCtx, "rm -f "+posixSingleQuote(m.target.hookScriptPath), nil)
				cleanCancel()
			}
			return m.handleMutationError(ctx, secret, err)
		}
	}

	if m.webhook != nil {
		_ = m.webhook.SetSavedURLs(cleanURLs)
	}

	postSnap, err := m.probeFiles(ctx)
	if err != nil {
		return HookStatus{}, err
	}
	postSt := classifyHookState(postSnap, secret, m.target)
	postSt.Reachability = &reachability
	return postSt, nil
}

// Restore surgically restores /etc/forward from its verified pre-hook backup and removes
// /etc/mudi7-dashboard-hook.sh and /etc/forward.pre-mudi-dashboard.
func (m *HookManager) Restore(ctx context.Context) (HookStatus, error) {
	if m.connector == nil {
		return HookStatus{}, ErrNoRouterEndpoint
	}
	secret := ""
	if m.webhook != nil {
		secret = m.webhook.Secret()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snap, err := m.probeFiles(ctx)
	if err != nil {
		return HookStatus{}, err
	}
	st := classifyHookState(snap, secret, m.target)
	if st.State != HookStateModified {
		msg := st.Reason
		if st.State == HookStateStock {
			msg = "router /etc/forward is already in stock state; nothing to restore"
		}
		return st, &HookStateError{
			Message: msg,
			Status:  st,
		}
	}

	expectedCurSHA := sha256Hex(snap.forward.content)
	expectedBakSHA := sha256Hex(snap.backup.content)
	if err := m.restoreForward(ctx, expectedCurSHA, expectedBakSHA); err != nil {
		return m.handleMutationError(ctx, secret, err)
	}

	postSnap, err := m.probeFiles(ctx)
	if err != nil {
		return HookStatus{}, err
	}
	return classifyHookState(postSnap, secret, m.target), nil
}

func (m *HookManager) handleMutationError(ctx context.Context, secret string, origErr error) (HookStatus, error) {
	if strings.Contains(origErr.Error(), "ABORT:") {
		if freshSnap, probeErr := m.probeFiles(ctx); probeErr == nil {
			freshSt := classifyHookState(freshSnap, secret, m.target)
			return freshSt, &HookStateError{
				Message: origErr.Error(),
				Status:  freshSt,
			}
		}
	}
	return HookStatus{}, origErr
}

func (m *HookManager) probeFiles(ctx context.Context) (routerFileSnapshot, error) {
	paths := []string{
		m.target.romForwardPath,
		m.target.forwardPath,
		m.target.backupPath,
		m.target.hookScriptPath,
		m.target.glVersionPath,
	}
	var quoted []string
	for _, p := range paths {
		quoted = append(quoted, posixSingleQuote(p))
	}
	cmd := fmt.Sprintf(`set -eu
for p in %s; do
  if [ -f "$p" ]; then
    sz=$(wc -c < "$p")
    set -- $sz
    sz=$1
    if [ "$sz" -gt %d ]; then
      printf 'TOOLARGE %%s %%s\n' "$p" "$sz"
    else
      printf 'FILE %%s %%s\n' "$p" "$sz"
      cat "$p"
      printf '\n'
    fi
  else
    printf 'MISSING %%s\n' "$p"
  fi
done`, strings.Join(quoted, " "), maxHookProbeFileBytes)

	out, errOut, err := m.connector.RunCommand(ctx, cmd, nil)
	if err != nil {
		return routerFileSnapshot{}, m.formatSSHError("inspect router webhook files", errOut, err)
	}
	files, err := parseProbeOutput(out, paths)
	if err != nil {
		return routerFileSnapshot{}, err
	}
	return routerFileSnapshot{
		romForward: files[m.target.romForwardPath],
		forward:    files[m.target.forwardPath],
		backup:     files[m.target.backupPath],
		hookScript: files[m.target.hookScriptPath],
		glVersion:  files[m.target.glVersionPath],
	}, nil
}

func (m *HookManager) writeHookScript(ctx context.Context, expectedForwardSHA, hookScript string) error {
	hookDir := path.Dir(m.target.hookScriptPath)
	cmd := fmt.Sprintf(`set -eu
FWD=%s
HOOK=%s
CUR_EXPECT=%s
%s
CUR_GOT=$(hash_file "$FWD")
if [ "$CUR_GOT" != "$CUR_EXPECT" ]; then
  echo "ABORT: /etc/forward changed concurrently" >&2
  exit 1
fi
umask 077
TMP=%s/.mudi7-dashboard-hook.sh.tmp.$$
trap 'rm -f "$TMP"' EXIT
cat > "$TMP"
sh -n "$TMP"
chmod 0700 "$TMP"
mv "$TMP" "$HOOK"
trap - EXIT`,
		posixSingleQuote(m.target.forwardPath),
		posixSingleQuote(m.target.hookScriptPath),
		posixSingleQuote(expectedForwardSHA),
		shellHashFileFunc,
		posixSingleQuote(hookDir),
	)
	_, errOut, err := m.connector.RunCommandNoRetry(ctx, cmd, strings.NewReader(hookScript))
	if err != nil {
		return m.formatSSHError("write router hook script", errOut, err)
	}
	return nil
}

func (m *HookManager) writeBackupAndForward(ctx context.Context, expectedForwardSHA string, newForward []byte) error {
	fwdDir := path.Dir(m.target.forwardPath)
	bakDir := path.Dir(m.target.backupPath)
	cmd := fmt.Sprintf(`set -eu
FWD=%s
BAK=%s
CUR_EXPECT=%s
%s
CUR_GOT=$(hash_file "$FWD")
if [ "$CUR_GOT" != "$CUR_EXPECT" ]; then
  echo "ABORT: /etc/forward changed concurrently" >&2
  exit 1
fi
TMP_BAK=%s/.forward.pre-mudi-dashboard.tmp.$$
TMP_FWD=%s/.forward.mudi7.tmp.$$
trap 'rm -f "$TMP_BAK" "$TMP_FWD"' EXIT
cat "$FWD" > "$TMP_BAK"
chmod 0755 "$TMP_BAK"
mv "$TMP_BAK" "$BAK"
cat > "$TMP_FWD"
sh -n "$TMP_FWD"
chmod 0755 "$TMP_FWD"
mv "$TMP_FWD" "$FWD"
trap - EXIT`,
		posixSingleQuote(m.target.forwardPath),
		posixSingleQuote(m.target.backupPath),
		posixSingleQuote(expectedForwardSHA),
		shellHashFileFunc,
		posixSingleQuote(bakDir),
		posixSingleQuote(fwdDir),
	)
	_, errOut, err := m.connector.RunCommandNoRetry(ctx, cmd, bytes.NewReader(newForward))
	if err != nil {
		return m.formatSSHError("update /etc/forward", errOut, err)
	}
	return nil
}

func (m *HookManager) restoreForward(ctx context.Context, expectedForwardSHA, expectedBackupSHA string) error {
	fwdDir := path.Dir(m.target.forwardPath)
	cmd := fmt.Sprintf(`set -eu
FWD=%s
BAK=%s
HOOK=%s
CUR_EXPECT=%s
BAK_EXPECT=%s
if [ ! -f "$BAK" ]; then
  echo "ABORT: backup file missing" >&2
  exit 1
fi
%s
CUR_GOT=$(hash_file "$FWD")
BAK_GOT=$(hash_file "$BAK")
if [ "$CUR_GOT" != "$CUR_EXPECT" ]; then
  echo "ABORT: /etc/forward changed concurrently" >&2
  exit 1
fi
if [ "$BAK_GOT" != "$BAK_EXPECT" ]; then
  echo "ABORT: backup checksum changed concurrently" >&2
  exit 1
fi
TMP=%s/.forward.mudi7.restore.tmp.$$
trap 'rm -f "$TMP"' EXIT
cat "$BAK" > "$TMP"
sh -n "$TMP"
chmod 0755 "$TMP"
mv "$TMP" "$FWD"
trap - EXIT
rm -f "$HOOK" "$BAK"`,
		posixSingleQuote(m.target.forwardPath),
		posixSingleQuote(m.target.backupPath),
		posixSingleQuote(m.target.hookScriptPath),
		posixSingleQuote(expectedForwardSHA),
		posixSingleQuote(expectedBackupSHA),
		shellHashFileFunc,
		posixSingleQuote(fwdDir),
	)
	_, errOut, err := m.connector.RunCommandNoRetry(ctx, cmd, nil)
	if err != nil {
		return m.formatSSHError("restore /etc/forward", errOut, err)
	}
	return nil
}

const shellHashFileFunc = `hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "ABORT: neither sha256sum nor shasum is available on target device" >&2
    exit 1
  fi
}`

func (m *HookManager) formatSSHError(action string, errOut []byte, err error) error {
	if errors.Is(err, ErrNoRouterEndpoint) {
		return err
	}
	stderrStr := strings.TrimSpace(string(errOut))
	if m.redactor != nil {
		stderrStr = m.redactor.ScrubString(stderrStr)
	}
	if stderrStr != "" {
		return fmt.Errorf("%s: %s", action, stderrStr)
	}
	errMsg := err.Error()
	if m.redactor != nil {
		errMsg = m.redactor.ScrubString(errMsg)
	}
	return fmt.Errorf("%s: %s", action, errMsg)
}

func parseProbeOutput(out []byte, expectedPaths []string) (map[string]probedFile, error) {
	result := make(map[string]probedFile, len(expectedPaths))
	rest := out
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil, fmt.Errorf("malformed router file probe output: missing header newline")
		}
		header := string(rest[:nl])
		rest = rest[nl+1:]

		switch {
		case strings.HasPrefix(header, "MISSING "):
			p := strings.TrimPrefix(header, "MISSING ")
			result[p] = probedFile{exists: false}
		case strings.HasPrefix(header, "TOOLARGE "):
			body := strings.TrimPrefix(header, "TOOLARGE ")
			sp := strings.LastIndexByte(body, ' ')
			if sp <= 0 {
				return nil, fmt.Errorf("malformed TOOLARGE probe header")
			}
			p := body[:sp]
			result[p] = probedFile{exists: true, tooLarge: true}
		case strings.HasPrefix(header, "FILE "):
			body := strings.TrimPrefix(header, "FILE ")
			sp := strings.LastIndexByte(body, ' ')
			if sp <= 0 {
				return nil, fmt.Errorf("malformed FILE probe header")
			}
			p := body[:sp]
			sz, err := strconv.Atoi(strings.TrimSpace(body[sp+1:]))
			if err != nil || sz < 0 || sz > maxHookProbeFileBytes {
				return nil, fmt.Errorf("invalid probed file size for %s", p)
			}
			if len(rest) < sz+1 || rest[sz] != '\n' {
				return nil, fmt.Errorf("truncated router file probe payload for %s", p)
			}
			buf := make([]byte, sz)
			copy(buf, rest[:sz])
			result[p] = probedFile{exists: true, content: buf}
			rest = rest[sz+1:]
		default:
			return nil, fmt.Errorf("unexpected router file probe line")
		}
	}

	for _, p := range expectedPaths {
		if _, ok := result[p]; !ok {
			return nil, fmt.Errorf("incomplete router file probe: missing entry for %s", p)
		}
	}
	return result, nil
}

func classifyHookState(snap routerFileSnapshot, currentSecret string, cfg hookTargetConfig) HookStatus {
	st := HookStatus{
		ExpectedStockSHA:  cfg.stockSHA256,
		ExpectedPatchSHA:  cfg.patchedSHA256,
		HookScriptPresent: snap.hookScript.exists,
		BackupPresent:     snap.backup.exists,
	}
	if snap.glVersion.exists && !snap.glVersion.tooLarge {
		st.FirmwareVersion = strings.TrimSpace(string(snap.glVersion.content))
	}
	if snap.romForward.exists && !snap.romForward.tooLarge {
		st.RomForwardSHA256 = sha256Hex(snap.romForward.content)
	} else if !snap.romForward.exists {
		st.RomForwardSHA256 = "missing"
	}
	if snap.forward.exists && !snap.forward.tooLarge {
		st.ForwardSHA256 = sha256Hex(snap.forward.content)
	} else if !snap.forward.exists {
		st.ForwardSHA256 = "missing"
	}

	// 1. Active /etc/forward must exist and be within bounds.
	if !snap.forward.exists {
		st.State = HookStateIneligible
		st.Reason = "/etc/forward was not found on the target device (unsupported device or firmware)."
		return st
	}
	if snap.forward.tooLarge {
		st.State = HookStateIneligible
		st.Reason = "/etc/forward exceeds expected file size."
		return st
	}

	// 2. Read-only /rom/etc/forward must match the expected GL-E5800 baseline.
	if !snap.romForward.exists {
		st.State = HookStateIneligible
		st.Reason = "/rom/etc/forward was not found (different device or unsupported firmware)."
		return st
	}
	if snap.romForward.tooLarge || st.RomForwardSHA256 != cfg.stockSHA256 {
		st.State = HookStateIneligible
		if st.FirmwareVersion != "" {
			st.Reason = fmt.Sprintf("/rom/etc/forward checksum does not match expected GL-E5800 4.10.4 baseline (detected firmware %s).", st.FirmwareVersion)
		} else {
			st.Reason = "/rom/etc/forward checksum does not match expected GL-E5800 4.10.4 baseline (firmware update or different device)."
		}
		return st
	}

	// 3. Check whether /etc/forward contains the dashboard hook tag.
	hookLine := expectedHookLine(cfg.hookScriptPath)
	stripped, matchedCount, exactMatch := stripHookLine(snap.forward.content, hookLine)

	if matchedCount == 0 {
		switch st.ForwardSHA256 {
		case cfg.stockSHA256:
			st.State = HookStateStock
			st.Baseline = HookBaselineStock
			st.Reason = "/etc/forward matches the GL-E5800 4.10.4 stock baseline and is eligible for webhook deployment."
		case cfg.patchedSHA256:
			st.State = HookStateStock
			st.Baseline = HookBaselinePatched
			st.Reason = "/etc/forward matches the GL-E5800 4.10.4 sms-email-forward-format baseline and is eligible for webhook deployment."
		default:
			st.State = HookStateIneligible
			st.Reason = "/etc/forward has unrecognized modifications that match neither the stock nor sms-email-forward-format baseline."
		}
		return st
	}

	// 4. Tagged /etc/forward: verify exact single hook line and matching verified backup.
	if matchedCount != 1 || !exactMatch {
		st.State = HookStateIneligible
		st.Reason = "/etc/forward contains an unexpected or duplicated dashboard hook entry."
		return st
	}
	if !snap.backup.exists || snap.backup.tooLarge {
		st.State = HookStateIneligible
		st.Reason = "/etc/forward is tagged with the dashboard hook, but /etc/forward.pre-mudi-dashboard backup is missing."
		return st
	}
	bakSHA := sha256Hex(snap.backup.content)
	switch bakSHA {
	case cfg.stockSHA256:
		st.Baseline = HookBaselineStock
	case cfg.patchedSHA256:
		st.Baseline = HookBaselinePatched
	default:
		st.State = HookStateIneligible
		st.Reason = "/etc/forward.pre-mudi-dashboard backup does not match an expected GL-E5800 4.10.4 baseline."
		return st
	}
	if !matchesBackup(stripped, snap.backup.content) {
		st.State = HookStateIneligible
		st.Reason = "/etc/forward has independent edits outside the dashboard hook line."
		return st
	}

	st.State = HookStateModified
	inSync := false
	if snap.hookScript.exists && !snap.hookScript.tooLarge {
		urls, ok := parseHookScript(snap.hookScript.content, currentSecret)
		st.DeployedURLs = urls
		inSync = ok
	}
	st.TokenInSync = &inSync

	switch {
	case !snap.hookScript.exists:
		st.Reason = "Dashboard hook entry is active in /etc/forward, but /etc/mudi7-dashboard-hook.sh is missing. Update or restore the hook."
	case !inSync:
		st.Reason = "Inbound SMS webhook hook is deployed, but its Bearer token is out of sync with the current dashboard secret."
	default:
		st.Reason = "Inbound SMS webhook hook is deployed and active on the router."
	}
	return st
}

// DeriveHealthzURL converts an inbound SMS webhook callback URL into its corresponding
// Dashboard /healthz URL, preserving any reverse-proxy path prefix before /api/webhooks/router/sms.
func DeriveHealthzURL(callbackURL string) (string, error) {
	probeURL, _, err := deriveHealthzURLs(callbackURL)
	return probeURL, err
}

func deriveHealthzURLs(callbackURL string) (probeURL string, displayURL string, err error) {
	raw := strings.TrimSpace(callbackURL)
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", "", &HookValidationError{Message: fmt.Sprintf("invalid callback URL %q: must be an http:// or https:// URL with a host", raw)}
	}
	hz := *parsed
	p := strings.TrimSuffix(hz.Path, "/")
	const smsWebhookPath = "/api/webhooks/router/sms"
	if strings.HasSuffix(p, smsWebhookPath) {
		prefix := strings.TrimRight(strings.TrimSuffix(p, smsWebhookPath), "/")
		hz.Path = prefix + "/healthz"
	} else {
		hz.Path = "/healthz"
	}
	hz.RawPath = ""
	hz.RawQuery = ""
	hz.Fragment = ""
	probe := hz.String()
	display := probe
	if hz.User != nil {
		display = hz.Redacted()
	}
	return probe, display, nil
}

func (m *HookManager) checkReachabilityNormalized(ctx context.Context, cleanURLs []string) (HookReachabilityReport, error) {
	report := HookReachabilityReport{
		TotalCount: len(cleanURLs),
		Results:    make([]HookReachabilityResult, 0, len(cleanURLs)),
	}
	memo := make(map[string]HookReachabilityResult, len(cleanURLs))

	for _, cbURL := range cleanURLs {
		probeURL, displayHealthzURL, err := deriveHealthzURLs(cbURL)
		if err != nil {
			return HookReachabilityReport{}, err
		}
		if prev, ok := memo[probeURL]; ok {
			cp := prev
			cp.CallbackURL = redactCallbackDisplayURL(cbURL)
			cp.HealthzURL = displayHealthzURL
			if cp.Reachable {
				report.ReachableCount++
			}
			report.Results = append(report.Results, cp)
			continue
		}

		res, err := m.probeHealthzURL(ctx, cbURL)
		if err != nil {
			return HookReachabilityReport{}, err
		}
		memo[probeURL] = res
		if res.Reachable {
			report.ReachableCount++
		}
		report.Results = append(report.Results, res)
	}
	report.Reachable = report.ReachableCount > 0
	return report, nil
}

func (m *HookManager) probeHealthzURL(ctx context.Context, callbackURL string) (HookReachabilityResult, error) {
	probeURL, displayHealthzURL, err := deriveHealthzURLs(callbackURL)
	if err != nil {
		return HookReachabilityResult{}, err
	}
	displayCallbackURL := redactCallbackDisplayURL(callbackURL)

	curlCfg, err := buildCurlProbeConfig(HTTPProbeRequest{
		Method: http.MethodGet,
		URL:    probeURL,
	})
	if err != nil {
		return HookReachabilityResult{}, &HookValidationError{Message: fmt.Sprintf("invalid healthz URL derived from %q: %v", displayCallbackURL, err)}
	}

	probeCmd := m.target.healthzProbeCmd
	if probeCmd == "" {
		probeCmd = defaultHealthzProbeCmd
	}

	perURLCtx, cancel := context.WithTimeout(ctx, healthzProbePerURLTimeout)
	defer cancel()

	start := time.Now()
	stdout, stderr, _, _, exitCode, runErr := m.connector.OpenShellSession(perURLCtx, probeCmd, strings.NewReader(curlCfg), healthzProbeMaxBytes)
	latencyMS := time.Since(start).Milliseconds()

	res := HookReachabilityResult{
		CallbackURL: displayCallbackURL,
		HealthzURL:  displayHealthzURL,
		LatencyMS:   latencyMS,
	}

	if exitCode == -1 {
		return HookReachabilityResult{}, m.formatSSHError("check webhook reachability over SSH", stderr, runErr)
	}
	if exitCode == 127 {
		return HookReachabilityResult{}, fmt.Errorf("check webhook reachability over SSH: /usr/bin/curl is not available on target router")
	}
	if exitCode != 0 {
		res.Error = m.formatHealthzCurlError(stderr, exitCode)
		return res, nil
	}

	br := bufio.NewReader(bytes.NewReader(stdout))
	statusCode, contentEncoding, hdrErr := parseHTTPResponseHeaders(br)
	if hdrErr != nil || statusCode <= 0 {
		res.Error = "invalid HTTP response from /healthz"
		return res, nil
	}
	res.StatusCode = statusCode
	if statusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d from /healthz (expected 200 OK)", statusCode)
		return res, nil
	}

	body, _, bodyErr := ReadProbeBody(br, contentEncoding)
	if bodyErr != nil || !isValidHealthzBody(body) {
		res.Error = `unexpected /healthz response body (expected Dashboard JSON {"status":"ok"})`
		return res, nil
	}

	res.Reachable = true
	return res, nil
}

func (m *HookManager) formatHealthzCurlError(stderr []byte, exitCode int) string {
	msg := strings.TrimSpace(string(stderr))
	if msg != "" {
		lines := strings.Split(msg, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if trimmed := strings.TrimSpace(lines[i]); trimmed != "" {
				msg = trimmed
				break
			}
		}
		if m.redactor != nil {
			msg = m.redactor.ScrubString(msg)
		}
		return msg
	}
	if exitCode == 124 || exitCode == 143 {
		return "connection timed out on router"
	}
	return fmt.Sprintf("curl exited with status %d", exitCode)
}

func isValidHealthzBody(body string) bool {
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return false
	}
	return payload.Status == "ok"
}

func redactCallbackDisplayURL(raw string) string {
	if parsed, err := url.Parse(raw); err == nil && parsed.User != nil {
		return parsed.Redacted()
	}
	return raw
}

// NormalizeHookURLs trims, validates, and deduplicates ordered callback URLs.
func NormalizeHookURLs(urls []string) ([]string, error) {
	seen := make(map[string]struct{}, len(urls))
	var clean []string
	for _, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		if strings.ContainsAny(u, " \t\r\n\x00") {
			return nil, &HookValidationError{Message: fmt.Sprintf("invalid callback URL %q: whitespace or control characters are not allowed", u)}
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, &HookValidationError{Message: fmt.Sprintf("invalid callback URL %q: must be an http:// or https:// URL with a host", u)}
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		clean = append(clean, u)
	}
	if len(clean) == 0 {
		return nil, &HookValidationError{Message: "at least one callback URL is required"}
	}
	return clean, nil
}

// BuildHookScript generates the detached POSIX sh /etc/mudi7-dashboard-hook.sh script
// for the provided ordered callback URLs and Bearer token.
func BuildHookScript(urls []string, bearerToken string) (string, error) {
	cleanURLs, err := NormalizeHookURLs(urls)
	if err != nil {
		return "", err
	}
	var urlList strings.Builder
	for _, u := range cleanURLs {
		urlList.WriteString(" \\\n  ")
		urlList.WriteString(posixSingleQuote(u))
	}
	loopBlock := fmt.Sprintf(`for u in%s
do
  [ -n "$u" ] || continue
  /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 \
    -X POST \
    -H "Authorization: Bearer $TOKEN" \
    "$u" >/dev/null 2>&1 && exit 0
done
exit 0
`, urlList.String())

	return fmt.Sprintf(`#!/bin/sh
# Optional Mudi 7 Dashboard inbound SMS wakeup hook (detached, non-blocking).
TOKEN=%s
%s`, posixSingleQuote(bearerToken), loopBlock), nil
}

func expectedHookLine(hookScriptPath string) string {
	return fmt.Sprintf(`if [ "$1" = "RECEIVED" ]; then %s </dev/null >/dev/null 2>&1 & fi %s`, hookScriptPath, HookTag)
}

func buildModifiedForward(orig []byte, hookLine string) []byte {
	var buf bytes.Buffer
	buf.Write(orig)
	if len(orig) > 0 && orig[len(orig)-1] != '\n' {
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	buf.WriteString(hookLine)
	buf.WriteByte('\n')
	return buf.Bytes()
}

func stripHookLine(content []byte, hookLine string) (stripped []byte, matchedCount int, exactMatch bool) {
	exactMatch = true
	lines := bytes.SplitAfter(content, []byte("\n"))
	var out bytes.Buffer
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		trimmed := bytes.TrimSuffix(line, []byte("\n"))
		if bytes.Contains(trimmed, []byte(HookTag)) {
			matchedCount++
			if string(trimmed) != hookLine {
				exactMatch = false
			}
			continue
		}
		out.Write(line)
	}
	return out.Bytes(), matchedCount, exactMatch
}

func matchesBackup(stripped, backup []byte) bool {
	if bytes.Equal(stripped, backup) {
		return true
	}
	if bytes.HasSuffix(stripped, []byte("\n\n")) && bytes.Equal(stripped[:len(stripped)-1], backup) {
		return true
	}
	if !bytes.HasSuffix(backup, []byte("\n")) {
		if bytes.HasSuffix(stripped, []byte("\n\n")) && bytes.Equal(stripped[:len(stripped)-2], backup) {
			return true
		}
		if bytes.HasSuffix(stripped, []byte("\n")) && bytes.Equal(stripped[:len(stripped)-1], backup) {
			return true
		}
	}
	return false
}

func parseHookScript(content []byte, expectedSecret string) (urls []string, tokenInSync bool) {
	inURLs := false
	for _, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "TOKEN=") {
			if tok, ok := parsePOSIXSingleQuoted(strings.TrimPrefix(line, "TOKEN=")); ok && expectedSecret != "" {
				tokenInSync = subtle.ConstantTimeCompare([]byte(tok), []byte(expectedSecret)) == 1
			}
			continue
		}
		if strings.HasPrefix(line, "for u in") {
			inURLs = true
			continue
		}
		if inURLs {
			if line == "do" {
				inURLs = false
				continue
			}
			candidate := strings.TrimSpace(strings.TrimSuffix(line, "\\"))
			if u, ok := parsePOSIXSingleQuoted(candidate); ok && u != "" {
				urls = append(urls, u)
			}
		}
	}
	return urls, tokenInSync
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func posixSingleQuote(s string) string {
	return common.PosixQuote(s)
}

func parsePOSIXSingleQuoted(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\'' {
			if i+3 < len(s)-1 && s[i:i+4] == `'\''` {
				b.WriteByte('\'')
				i += 3
				continue
			}
			return "", false
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}
