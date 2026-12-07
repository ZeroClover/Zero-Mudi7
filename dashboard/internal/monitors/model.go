package monitors

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	ExecutorRouterCellular = "router_cellular"
	ExecutorRouterDefault  = "router_default"

	PolicyAnyPass = "any_pass"
	PolicyAllPass = "all_pass"

	ProbeTypeHTTP = "http"
	ProbeTypeDNS  = "dns"
	ProbeTypeICMP = "icmp"
	ProbeTypeTCP  = "tcp"

	StatusUnknown  = "unknown"
	StatusOnline   = "online"
	StatusDegraded = "degraded"
	StatusOffline  = "offline"

	PausedRouterUnreachable    = "router_unreachable"
	PausedTelemetryUnavailable = "telemetry_unavailable"
	PausedSwitching            = "switching"
	PausedPostSwitchGrace      = "post_switch_grace"

	ReasonNone          = "none"
	ReasonInterfaceDown = "interface_down"
	ReasonHTTPFailed    = "http_failed"
	ReasonDNSFailed     = "dns_failed"
	ReasonICMPFailed    = "icmp_failed"
	ReasonTCPFailed     = "tcp_failed"
	ReasonHighLatency   = "high_latency"
	ReasonPacketLoss    = "packet_loss"
	ReasonMultiFailed   = "multi_failed"
)

var (
	ErrNotFound   = errors.New("network monitor not found")
	ErrConflict   = errors.New("network monitor conflict")
	ErrValidation = errors.New("network monitor validation failed")

	ReRuleID = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`)
)

// ValidationError carries a human-readable 400 validation failure message.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string        { return e.Message }
func (e *ValidationError) Is(target error) bool { return target == ErrValidation }

// Reference identifies an automation rule referencing a Network Monitor.
type Reference struct {
	Kind  string `json:"kind"`  // "automation_rule"
	Usage string `json:"usage"` // "trigger" | "expression"
	ID    string `json:"id"`
	Name  string `json:"name"`
}

// ConflictError carries a 409 Conflict reason and referencing rules (if any).
type ConflictError struct {
	Message string
	UsedBy  []Reference
}

func (e *ConflictError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "network monitor is in use"
}
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// RefLookup breaks circular imports between internal/monitors and internal/rules.
type RefLookup interface {
	MonitorReferences() (bindingRefsByID map[string][]Reference, exprRefsByRuleID map[string][]Reference, err error)
}

// ProbeConfig is the normalized persisted configuration for one probe inside a Monitor.
type ProbeConfig struct {
	Type         string `json:"type"` // http | dns | icmp | tcp
	Name         string `json:"name,omitempty"`
	MaxLatencyMS int    `json:"max_latency_ms"` // 0..60000 (0 = disabled)

	// HTTP
	URL              string `json:"url,omitempty"`
	Method           string `json:"method,omitempty"`            // GET | HEAD
	ExpectedStatuses []int  `json:"expected_statuses,omitempty"` // 1..16 unique ints in 100..599
	HTTPTimeoutSec   int    `json:"http_timeout_sec,omitempty"`  // 1..15 (serialized as timeout_sec in ProbeInput)

	// DNS
	QueryName     string `json:"query_name,omitempty"`
	RecordType    string `json:"record_type,omitempty"` // A | AAAA
	Server        string `json:"server,omitempty"`      // "carrier" | IP literal
	Transport     string `json:"transport,omitempty"`   // udp | tcp
	DNSTimeoutSec int    `json:"dns_timeout_sec,omitempty"`

	// ICMP
	Target         string `json:"target,omitempty"`
	Count          int    `json:"count,omitempty"`        // 1..5
	MaxLossPct     int    `json:"max_loss_pct,omitempty"` // 0..99
	ICMPTimeoutSec int    `json:"icmp_timeout_sec,omitempty"`

	// TCP
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"` // 1..65535
	TCPTimeoutSec int    `json:"tcp_timeout_sec,omitempty"`
}

// TimeoutSec returns the normalized per-probe timeout in seconds regardless of protocol.
func (p ProbeConfig) TimeoutSec() int {
	switch p.Type {
	case ProbeTypeHTTP:
		return p.HTTPTimeoutSec
	case ProbeTypeDNS:
		return p.DNSTimeoutSec
	case ProbeTypeICMP:
		return p.ICMPTimeoutSec
	case ProbeTypeTCP:
		return p.TCPTimeoutSec
	default:
		return 0
	}
}

// MarshalJSON writes protocol-scoped canonical probe JSON with `"timeout_sec"`.
func (p ProbeConfig) MarshalJSON() ([]byte, error) {
	return marshalProbeConfig(p)
}

// ProbeInput is the JSON input shape for creating, updating, or testing probes.
// Pointer fields distinguish omitted (apply default) from explicit zero (preserve or reject).
type ProbeInput struct {
	Type             string `json:"type"`
	Name             string `json:"name,omitempty"`
	MaxLatencyMS     *int   `json:"max_latency_ms,omitempty"`
	TimeoutSec       *int   `json:"timeout_sec,omitempty"`
	URL              string `json:"url,omitempty"`
	Method           string `json:"method,omitempty"`
	ExpectedStatuses []int  `json:"expected_statuses,omitempty"`
	QueryName        string `json:"query_name,omitempty"`
	RecordType       string `json:"record_type,omitempty"`
	Server           string `json:"server,omitempty"`
	Transport        string `json:"transport,omitempty"`
	Target           string `json:"target,omitempty"`
	Count            *int   `json:"count,omitempty"`
	MaxLossPct       *int   `json:"max_loss_pct,omitempty"`
	Host             string `json:"host,omitempty"`
	Port             *int   `json:"port,omitempty"`
}

// MonitorConfig stores the normalized monitor execution configuration inside config_json.
type MonitorConfig struct {
	Executor           string        `json:"executor"`
	Policy             string        `json:"policy"`
	IntervalSec        int           `json:"interval_sec"`
	FailThreshold      int           `json:"fail_threshold"`
	RecoverThreshold   int           `json:"recover_threshold"`
	PostSwitchGraceSec int           `json:"post_switch_grace_sec"`
	RepeatIntervalSec  int           `json:"repeat_interval_sec"`
	Probes             []ProbeConfig `json:"probes"`
}

// Monitor is the persisted monitor definition.
type Monitor struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	RuleID    string        `json:"rule_id"`
	Enabled   bool          `json:"enabled"`
	Config    MonitorConfig `json:"config"`
	CreatedAt string        `json:"created_at"`
	UpdatedAt string        `json:"updated_at"`
}

// SaveRequest is the HTTP/service input for creating, updating, or draft-testing a Monitor.
type SaveRequest struct {
	Name               string       `json:"name"`
	RuleID             string       `json:"rule_id"`
	Enabled            *bool        `json:"enabled,omitempty"`
	Executor           string       `json:"executor,omitempty"`
	Policy             string       `json:"policy,omitempty"`
	IntervalSec        *int         `json:"interval_sec,omitempty"`
	FailThreshold      *int         `json:"fail_threshold,omitempty"`
	RecoverThreshold   *int         `json:"recover_threshold,omitempty"`
	PostSwitchGraceSec *int         `json:"post_switch_grace_sec,omitempty"`
	RepeatIntervalSec  *int         `json:"repeat_interval_sec,omitempty"`
	Probes             []ProbeInput `json:"probes"`
}

// DuplicateRequest duplicates a saved Monitor with a required distinct name and rule_id.
type DuplicateRequest struct {
	Name   string `json:"name"`
	RuleID string `json:"rule_id"`
}

// ProbeDiagnostic records the live/test outcome of a single probe in a round.
type ProbeDiagnostic struct {
	Index      int    `json:"index"`
	Type       string `json:"type"`
	Name       string `json:"name,omitempty"`
	Target     string `json:"target"`
	State      string `json:"state"` // pass | degraded | fail
	Reason     string `json:"reason"`
	LatencyMS  int    `json:"latency_ms"`
	HTTPStatus int    `json:"http_status,omitempty"`
	LossPct    int    `json:"loss_pct,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
}

// MonitorRuntimeStatus holds the in-memory hysteresis & last-round telemetry for one Monitor.
type MonitorRuntimeStatus struct {
	Status              string            `json:"status"`        // unknown | online | degraded | offline
	PausedReason        string            `json:"paused_reason"` // "" | router_unreachable | telemetry_unavailable | switching | post_switch_grace
	Reason              string            `json:"reason"`
	Slot                int               `json:"slot"`
	Interface           string            `json:"interface"`
	ConsecutiveFailures int               `json:"consecutive_failures"`
	FailedCount         int               `json:"failed_count"`
	PassedCount         int               `json:"passed_count"`
	LatencyMS           int               `json:"latency_ms"`
	PacketLossPct       int               `json:"packet_loss_pct"`
	LastCheckedAt       string            `json:"last_checked_at,omitempty"`
	LastTransitionAt    string            `json:"last_transition_at,omitempty"`
	Probes              []ProbeDiagnostic `json:"probes"`
}

// MonitorView combines persisted Monitor fields, live runtime state, and referencing rules.
type MonitorView struct {
	Monitor
	Runtime MonitorRuntimeStatus `json:"runtime"`
	UsedBy  []Reference          `json:"used_by"`
}

// TestResult is returned by non-mutating saved/draft Monitor tests.
type TestResult struct {
	Outcome       string            `json:"outcome"` // healthy | degraded | failed | interface_down | router_unreachable | telemetry_unavailable
	Reason        string            `json:"reason"`
	Slot          int               `json:"slot"`
	Interface     string            `json:"interface"`
	PassedCount   int               `json:"passed_count"`
	FailedCount   int               `json:"failed_count"`
	LatencyMS     int               `json:"latency_ms"`
	PacketLossPct int               `json:"packet_loss_pct"`
	DurationMS    int64             `json:"duration_ms"`
	Probes        []ProbeDiagnostic `json:"probes"`
	Message       string            `json:"message,omitempty"`
}

// OverviewCounts summarizes exhaustive live Monitor buckets (enabled == online+degraded+offline+unknown+paused).
type OverviewCounts struct {
	Total    int `json:"total"`
	Enabled  int `json:"enabled"`
	Online   int `json:"online"`
	Degraded int `json:"degraded"`
	Offline  int `json:"offline"`
	Unknown  int `json:"unknown"`
	Paused   int `json:"paused"`
}

// MonitorEvent is emitted on state transitions and sustained-offline repeats.
type MonitorEvent struct {
	EventID             string
	MonitorID           string
	RuleID              string
	Name                string
	Status              string
	PrevStatus          string
	Reason              string
	Slot                int
	Interface           string
	ConsecutiveFailures int
	FailedCount         int
	PassedCount         int
	LatencyMS           int
	PacketLossPct       int

	Epoch    uint64
	IsRepeat bool
}

// ValidateRuleID validates monitor rule_id format.
func ValidateRuleID(ruleID string) error {
	if len(ruleID) < 1 || len(ruleID) > 64 || !ReRuleID.MatchString(ruleID) {
		return &ValidationError{
			Message: "rule_id must be 1–64 characters containing only lowercase letters, digits, and underscores without leading or trailing underscores",
		}
	}
	return nil
}

// NormalizeAndValidateSave validates a Monitor SaveRequest (for persistence) or draft test.
// When isDraftTest is true, name and rule_id may be omitted.
func NormalizeAndValidateSave(req SaveRequest, isDraftTest bool) (name, ruleID string, enabled bool, cfg MonitorConfig, err error) {
	name = strings.TrimSpace(req.Name)
	ruleID = strings.TrimSpace(req.RuleID)
	if !isDraftTest {
		if name == "" || len([]rune(name)) > 128 {
			return "", "", false, MonitorConfig{}, &ValidationError{Message: "name must be 1–128 characters"}
		}
		if hasControlChar(name) {
			return "", "", false, MonitorConfig{}, &ValidationError{Message: "name must not contain control characters"}
		}
		if err := ValidateRuleID(ruleID); err != nil {
			return "", "", false, MonitorConfig{}, err
		}
	} else {
		if name == "" {
			name = "Draft Monitor"
		}
		if ruleID == "" {
			ruleID = "draft_monitor"
		}
	}

	enabled = true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	executor := strings.ToLower(strings.TrimSpace(req.Executor))
	if executor == "" {
		executor = ExecutorRouterCellular
	}
	if executor != ExecutorRouterCellular && executor != ExecutorRouterDefault {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: fmt.Sprintf("executor must be %q or %q", ExecutorRouterCellular, ExecutorRouterDefault)}
	}

	policy := strings.ToLower(strings.TrimSpace(req.Policy))
	if policy == "" {
		policy = PolicyAnyPass
	}
	if policy != PolicyAnyPass && policy != PolicyAllPass {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: fmt.Sprintf("policy must be %q or %q", PolicyAnyPass, PolicyAllPass)}
	}

	intervalSec := 10
	if req.IntervalSec != nil {
		intervalSec = *req.IntervalSec
	}
	if intervalSec < 5 || intervalSec > 300 {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: "interval_sec must be between 5 and 300"}
	}

	failThresh := 3
	if req.FailThreshold != nil {
		failThresh = *req.FailThreshold
	}
	if failThresh < 1 || failThresh > 20 {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: "fail_threshold must be between 1 and 20"}
	}

	recoverThresh := 2
	if req.RecoverThreshold != nil {
		recoverThresh = *req.RecoverThreshold
	}
	if recoverThresh < 1 || recoverThresh > 20 {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: "recover_threshold must be between 1 and 20"}
	}

	graceSec := 15
	if req.PostSwitchGraceSec != nil {
		graceSec = *req.PostSwitchGraceSec
	}
	if graceSec < 0 || graceSec > 180 {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: "post_switch_grace_sec must be between 0 and 180"}
	}

	repeatSec := 0
	if req.RepeatIntervalSec != nil {
		repeatSec = *req.RepeatIntervalSec
	}
	if repeatSec != 0 && (repeatSec < intervalSec || repeatSec > 86400) {
		return "", "", false, MonitorConfig{}, &ValidationError{
			Message: fmt.Sprintf("repeat_interval_sec must be 0 (disabled) or between interval_sec (%d) and 86400", intervalSec),
		}
	}

	if len(req.Probes) < 1 || len(req.Probes) > 8 {
		return "", "", false, MonitorConfig{}, &ValidationError{Message: "probes must contain between 1 and 8 entries"}
	}

	probes := make([]ProbeConfig, 0, len(req.Probes))
	for i, pi := range req.Probes {
		p, pErr := normalizeAndValidateProbe(i, pi, executor)
		if pErr != nil {
			return "", "", false, MonitorConfig{}, pErr
		}
		probes = append(probes, p)
	}

	cfg = MonitorConfig{
		Executor:           executor,
		Policy:             policy,
		IntervalSec:        intervalSec,
		FailThreshold:      failThresh,
		RecoverThreshold:   recoverThresh,
		PostSwitchGraceSec: graceSec,
		RepeatIntervalSec:  repeatSec,
		Probes:             probes,
	}
	return name, ruleID, enabled, cfg, nil
}

func normalizeAndValidateProbe(idx int, in ProbeInput, executor string) (ProbeConfig, error) {
	ptype := strings.ToLower(strings.TrimSpace(in.Type))
	pname := strings.TrimSpace(in.Name)
	if len([]rune(pname)) > 64 || hasControlChar(pname) {
		return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d: name must be at most 64 non-control characters", idx+1)}
	}
	maxLat := 0
	if in.MaxLatencyMS != nil {
		maxLat = *in.MaxLatencyMS
	}
	if maxLat < 0 || maxLat > 60000 {
		return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d: max_latency_ms must be between 0 and 60000", idx+1)}
	}

	switch ptype {
	case ProbeTypeHTTP:
		rawURL := strings.TrimSpace(in.URL)
		if err := ValidateHTTPProbeURL(rawURL); err != nil {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): %s", idx+1, err.Error())}
		}
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			method = "HEAD"
		}
		if method != "GET" && method != "HEAD" {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): method must be GET or HEAD", idx+1)}
		}
		statuses := in.ExpectedStatuses
		if statuses == nil {
			statuses = []int{200, 204}
		}
		if len(statuses) == 0 || len(statuses) > 16 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): expected_statuses must contain 1 to 16 codes", idx+1)}
		}
		seen := make(map[int]struct{}, len(statuses))
		normStatuses := make([]int, 0, len(statuses))
		for _, code := range statuses {
			if code < 100 || code > 599 {
				return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): expected status %d must be between 100 and 599", idx+1, code)}
			}
			if _, dup := seen[code]; dup {
				return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): duplicate expected status %d", idx+1, code)}
			}
			seen[code] = struct{}{}
			normStatuses = append(normStatuses, code)
		}
		timeoutSec := 5
		if in.TimeoutSec != nil {
			timeoutSec = *in.TimeoutSec
		}
		if timeoutSec < 1 || timeoutSec > 15 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (http): timeout_sec must be between 1 and 15", idx+1)}
		}
		return ProbeConfig{
			Type:             ProbeTypeHTTP,
			Name:             pname,
			MaxLatencyMS:     maxLat,
			URL:              rawURL,
			Method:           method,
			ExpectedStatuses: normStatuses,
			HTTPTimeoutSec:   timeoutSec,
		}, nil

	case ProbeTypeDNS:
		qname := strings.TrimSpace(in.QueryName)
		if !IsValidHostname(qname) {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): query_name must be a valid RFC 1035 hostname", idx+1)}
		}
		rtype := strings.ToUpper(strings.TrimSpace(in.RecordType))
		if rtype == "" {
			rtype = "A"
		}
		if rtype != "A" && rtype != "AAAA" {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): record_type must be A or AAAA", idx+1)}
		}
		server := strings.TrimSpace(in.Server)
		if server == "" {
			if executor == ExecutorRouterCellular {
				server = "carrier"
			} else {
				return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): server IP literal is required when executor is router_default", idx+1)}
			}
		}
		if strings.EqualFold(server, "carrier") {
			server = "carrier"
			if executor != ExecutorRouterCellular {
				return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): server \"carrier\" is only supported with router_cellular", idx+1)}
			}
		} else if !IsValidIPLiteral(server) {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): server must be \"carrier\" or a valid IP literal", idx+1)}
		}
		transport := strings.ToLower(strings.TrimSpace(in.Transport))
		if transport == "" {
			transport = "udp"
		}
		if transport != "udp" && transport != "tcp" {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): transport must be udp or tcp", idx+1)}
		}
		timeoutSec := 3
		if in.TimeoutSec != nil {
			timeoutSec = *in.TimeoutSec
		}
		if timeoutSec < 1 || timeoutSec > 10 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (dns): timeout_sec must be between 1 and 10", idx+1)}
		}
		return ProbeConfig{
			Type:          ProbeTypeDNS,
			Name:          pname,
			MaxLatencyMS:  maxLat,
			QueryName:     qname,
			RecordType:    rtype,
			Server:        server,
			Transport:     transport,
			DNSTimeoutSec: timeoutSec,
		}, nil

	case ProbeTypeICMP:
		target := strings.TrimSpace(in.Target)
		if !IsValidIPLiteral(target) && !IsValidHostname(target) {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (icmp): target must be a valid IP literal or RFC 1035 hostname", idx+1)}
		}
		count := 3
		if in.Count != nil {
			count = *in.Count
		}
		if count < 1 || count > 5 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (icmp): count must be between 1 and 5", idx+1)}
		}
		timeoutSec := 2
		if in.TimeoutSec != nil {
			timeoutSec = *in.TimeoutSec
		}
		if timeoutSec < 1 || timeoutSec > 10 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (icmp): timeout_sec must be between 1 and 10", idx+1)}
		}
		maxLoss := 99
		if in.MaxLossPct != nil {
			maxLoss = *in.MaxLossPct
		}
		if maxLoss < 0 || maxLoss > 99 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (icmp): max_loss_pct must be between 0 and 99", idx+1)}
		}
		return ProbeConfig{
			Type:           ProbeTypeICMP,
			Name:           pname,
			MaxLatencyMS:   maxLat,
			Target:         target,
			Count:          count,
			MaxLossPct:     maxLoss,
			ICMPTimeoutSec: timeoutSec,
		}, nil

	case ProbeTypeTCP:
		host := strings.TrimSpace(in.Host)
		if !IsValidIPLiteral(host) && !IsValidHostname(host) {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (tcp): host must be a valid IP literal or RFC 1035 hostname", idx+1)}
		}
		if in.Port == nil {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (tcp): port is required (1..65535)", idx+1)}
		}
		port := *in.Port
		if port < 1 || port > 65535 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (tcp): port must be between 1 and 65535", idx+1)}
		}
		timeoutSec := 3
		if in.TimeoutSec != nil {
			timeoutSec = *in.TimeoutSec
		}
		if timeoutSec < 1 || timeoutSec > 10 {
			return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d (tcp): timeout_sec must be between 1 and 10", idx+1)}
		}
		return ProbeConfig{
			Type:          ProbeTypeTCP,
			Name:          pname,
			MaxLatencyMS:  maxLat,
			Host:          host,
			Port:          port,
			TCPTimeoutSec: timeoutSec,
		}, nil

	default:
		return ProbeConfig{}, &ValidationError{Message: fmt.Sprintf("probe %d: unsupported type %q (expected http, dns, icmp, or tcp)", idx+1, in.Type)}
	}
}

// ValidateHTTPProbeURL enforces RFC 3986 http/https URLs allowing IPv6 literals and query strings,
// while rejecting userinfo, control chars, NUL, and whitespace.
func ValidateHTTPProbeURL(raw string) error {
	if raw == "" {
		return errors.New("url is required")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b == 0x7f {
			return errors.New("url must not contain whitespace or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid url format")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("url scheme must be http or https")
	}
	if u.User != nil {
		return errors.New("url must not contain userinfo credentials")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("url must include a host")
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return errors.New("url port must be between 1 and 65535")
		}
	}
	if !IsValidIPLiteral(host) && !IsValidHostname(host) {
		return errors.New("url host must be a valid IP literal or RFC 1035 hostname")
	}
	return nil
}

// IsValidIPLiteral validates an IPv4 or IPv6 literal without zone suffix.
func IsValidIPLiteral(s string) bool {
	if s == "" || strings.ContainsRune(s, '%') {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// IsValidHostname validates a strict RFC 1035 hostname (1..253 chars, labels 1..63 of [A-Za-z0-9-]).
func IsValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	allNumericLast := true
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		lblAllDigits := true
		for j := 0; j < len(lbl); j++ {
			c := lbl[j]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit && !isAlpha && c != '-' {
				return false
			}
			if !isDigit {
				lblAllDigits = false
			}
		}
		if i == len(labels)-1 {
			allNumericLast = lblAllDigits
		}
	}
	return !allNumericLast
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ProbeTargetDisplay returns a concise display target string for a probe.
func (p ProbeConfig) TargetDisplay() string {
	switch p.Type {
	case ProbeTypeHTTP:
		return p.URL
	case ProbeTypeDNS:
		return p.QueryName + " (" + p.RecordType + "@" + p.Server + "/" + p.Transport + ")"
	case ProbeTypeICMP:
		return p.Target
	case ProbeTypeTCP:
		return fmt.Sprintf("%s:%d", p.Host, p.Port)
	default:
		return ""
	}
}
