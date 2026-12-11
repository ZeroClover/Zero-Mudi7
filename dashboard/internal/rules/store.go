package rules

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/webhooks"
)

const (
	TriggerTypeInboundSMS     = "inbound_sms"
	TriggerTypeInboundWebhook = "inbound_webhook"
	TriggerTypeNetworkMonitor = "network_monitor"
	TriggerTypeSchedule       = "schedule"
	TriggerTypeManualControl  = "manual_control"
)

var (
	ErrRuleNotFound = errors.New("automation rule not found")
	ErrRuleInvalid  = errors.New("invalid automation rule")
)

// RuleValidationError wraps a DSL Diagnostic or rule/schedule/action validation failure.
type RuleValidationError struct {
	Message    string          `json:"error"`
	Diagnostic *dsl.Diagnostic `json:"diagnostic,omitempty"`
}

func (e *RuleValidationError) Error() string { return e.Message }
func (e *RuleValidationError) Is(target error) bool {
	return target == ErrRuleInvalid
}

// ActionConfig defines one ordered action inside an automation rule.
type ActionConfig struct {
	Type string `json:"type"` // send_sms | delay | reconnect_data | switch_sim | exec_shell | webhook

	// send_sms (slot_mode is also shared with reconnect_data)
	Recipient   string `json:"recipient,omitempty"` // dialable number or context template
	SlotMode    string `json:"slot_mode,omitempty"` // slot_1 | slot_2 | same_as_incoming | active_data_slot
	Template    string `json:"template,omitempty"`
	WaitForSent bool   `json:"wait_for_sent,omitempty"` // wait for router smsd OTA sent/ confirmation

	// delay
	DelaySeconds int `json:"delay_seconds,omitempty"` // 1..300 seconds

	// switch_sim
	SwitchTarget string `json:"switch_target,omitempty"` // slot_1 | slot_2 | other_slot
	PinPriority  bool   `json:"pin_priority,omitempty"`

	// exec_shell
	Target         string `json:"target,omitempty"`          // router (default) | container | external_ssh
	ContainerShell string `json:"container_shell,omitempty"` // sh | bash
	CredentialID   string `json:"credential_id,omitempty"`
	Script         string `json:"script,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`

	// webhook
	WebhookIDs []string `json:"webhook_ids,omitempty"`
}

// Rule is a persistent Triggered or Scheduled automation rule.
type Rule struct {
	ID                     string         `json:"id"`
	Name                   string         `json:"name"`
	Enabled                bool           `json:"enabled"`
	Priority               int            `json:"priority"`
	Kind                   string         `json:"kind"`               // trigger | schedule
	TriggerSource          string         `json:"trigger_source"`     // inbound_sms | inbound_webhook | network_monitor | ""
	InboundWebhookID       string         `json:"inbound_webhook_id"` // "" (any) or inbound webhook UUID
	NetworkMonitorID       string         `json:"network_monitor_id"` // "" (any) or network monitor UUID
	SchedulePreset         string         `json:"schedule_preset"`    // daily | hourly | every_10m | every_minute | custom | ""
	CronExpression         string         `json:"cron_expression"`    // 5-field cron or descriptor
	Expression             string         `json:"expression"`
	StopOnMatch            bool           `json:"stop_on_match"`
	RateLimitCount         int            `json:"rate_limit_count"`
	RateLimitWindowSeconds int            `json:"rate_limit_window_seconds"`
	Actions                []ActionConfig `json:"actions"`
	IsDNF                  bool           `json:"is_dnf"`
	ExpressionValid        bool           `json:"expression_valid"`
	ExpressionError        string         `json:"expression_error,omitempty"`
	CreatedAt              string         `json:"created_at"`
	UpdatedAt              string         `json:"updated_at"`

	// RateLimitCountSet marks whether RateLimitCount was explicitly provided (allowing explicit 0 on Triggered rules).
	RateLimitCountSet bool `json:"-"`
}

// AuditEntry persists structured non-content outcome metadata for rule/action execution.
// Raw stdout/stderr, SMS/webhook bodies, headers, phone numbers, and secrets are NEVER stored here.
type AuditEntry struct {
	ID          string `json:"id"`
	ExecutionID string `json:"execution_id"`
	TriggerType string `json:"trigger_type"` // inbound_sms | inbound_webhook | schedule | manual_control
	TriggerRef  string `json:"trigger_ref"`
	SMSID       string `json:"sms_id"`
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	ActionIndex int    `json:"action_index"`
	ActionType  string `json:"action_type"`
	Status      string `json:"status"`
	DurationMS  int64  `json:"duration_ms"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	HTTPStatus  *int   `json:"http_status,omitempty"`
	StdoutBytes int    `json:"stdout_bytes"`
	StderrBytes int    `json:"stderr_bytes"`
	ErrorCode   string `json:"error_code,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// AuditFilter controls filtering and pagination on GET /api/rules/audit.
type AuditFilter struct {
	Limit       int
	TriggerType string
	Status      string
	RuleID      string
}

// ExecutionStats summarizes 24h automation executions partitioned exhaustively by execution_id.
type ExecutionStats struct {
	Total       int `json:"total"`
	Success     int `json:"success"`
	Failed      int `json:"failed"`
	RateLimited int `json:"rate_limited"`
	Skipped     int `json:"skipped"`
}

type exprCacheKey struct {
	kind          string
	triggerSource string
	expression    string
}

type compiledExpr struct {
	ast             dsl.Node
	diag            *dsl.Diagnostic
	isDNF           bool
	refsCellular    bool
	refsESIM        bool
	refsSlot2SIM    bool
	outboundRuleIDs []string
	monitorRuleIDs  []string
	hasProbes       bool
}

// CompiledRule pairs a persisted Rule with its pre-parsed AST and static reference metadata.
type CompiledRule struct {
	Rule            Rule
	AST             dsl.Node
	Diag            *dsl.Diagnostic
	RefsCellular    bool
	RefsESIM        bool
	RefsSlot2SIM    bool
	OutboundRuleIDs []string
	MonitorRuleIDs  []string
	HasProbes       bool
}

// Store handles SQLite persistence for automation rules and non-content audit logs.
type Store struct {
	db *sql.DB

	cacheMu       sync.RWMutex
	exprCache     map[exprCacheKey]*compiledExpr
	actionsCache  map[string][]ActionConfig
	cachedRules   []CompiledRule
	cachedValid   bool
	cachedChanges int64
	cachedDataVer int64
}

// NewStore creates a rules Store.
func NewStore(db *sql.DB) *Store {
	return &Store{
		db:           db,
		exprCache:    make(map[exprCacheKey]*compiledExpr),
		actionsCache: make(map[string][]ActionConfig),
	}
}

func (s *Store) invalidateRuleListCache() {
	s.cacheMu.Lock()
	s.cachedValid = false
	s.cacheMu.Unlock()
}

func (s *Store) dbVersionStamp() (changes int64, dataVer int64, ok bool) {
	if err := s.db.QueryRow(`SELECT total_changes()`).Scan(&changes); err != nil {
		return 0, 0, false
	}
	if err := s.db.QueryRow(`PRAGMA data_version`).Scan(&dataVer); err != nil {
		return 0, 0, false
	}
	return changes, dataVer, true
}

func (s *Store) compileExpr(kind, triggerSource, expression string) *compiledExpr {
	key := exprCacheKey{kind: kind, triggerSource: triggerSource, expression: expression}
	s.cacheMu.RLock()
	if ce, ok := s.exprCache[key]; ok {
		s.cacheMu.RUnlock()
		return ce
	}
	s.cacheMu.RUnlock()

	ce := &compiledExpr{}
	ast, diag := dsl.ParseForContext(expression, dsl.ParseContext{
		Kind:                 kind,
		TriggerSource:        triggerSource,
		SkipOutboundIDLookup: true,
	})
	ce.ast = ast
	ce.diag = diag
	if diag == nil && ast != nil {
		_, ce.isDNF = dsl.ToDNF(ast)
		ce.refsCellular = dsl.ReferencesCellular(ast)
		ce.refsESIM = dsl.ReferencesESIM(ast)
		ce.refsSlot2SIM = dsl.ReferencesSlot2SIM(ast)
		ce.outboundRuleIDs = dsl.ReferencedOutboundRuleIDs(ast)
		ce.monitorRuleIDs = dsl.ReferencedMonitorRuleIDs(ast)
		ce.hasProbes = len(ce.outboundRuleIDs) > 0
	} else {
		ce.outboundRuleIDs = dsl.ExtractOutboundRuleIDsLexical(expression)
		ce.monitorRuleIDs = dsl.ExtractMonitorRuleIDLiteralsLexical(expression)
	}

	s.cacheMu.Lock()
	if len(s.exprCache) > 2048 {
		s.exprCache = make(map[exprCacheKey]*compiledExpr)
	}
	s.exprCache[key] = ce
	s.cacheMu.Unlock()
	return ce
}

func (s *Store) parseActionsCached(actionsJSON string) []ActionConfig {
	s.cacheMu.RLock()
	if cached, ok := s.actionsCache[actionsJSON]; ok {
		s.cacheMu.RUnlock()
		return cached
	}
	s.cacheMu.RUnlock()

	var actions []ActionConfig
	_ = json.Unmarshal([]byte(actionsJSON), &actions)
	if actions == nil {
		actions = []ActionConfig{}
	}
	s.cacheMu.Lock()
	if len(s.actionsCache) > 2048 {
		s.actionsCache = make(map[string][]ActionConfig)
	}
	s.actionsCache[actionsJSON] = actions
	s.cacheMu.Unlock()
	return actions
}

// ListCompiledRules returns all rules with pre-parsed ASTs and reference metadata,
// serving directly from memory when SQLite reports no intervening writes.
func (s *Store) ListCompiledRules() ([]CompiledRule, error) {
	changes, dataVer, hasStamp := s.dbVersionStamp()
	if hasStamp {
		s.cacheMu.RLock()
		if s.cachedValid && s.cachedChanges == changes && s.cachedDataVer == dataVer {
			out := s.cachedRules
			s.cacheMu.RUnlock()
			return out, nil
		}
		s.cacheMu.RUnlock()
	}

	rows, err := s.db.Query(`
		SELECT id, name, enabled, priority, kind, trigger_source, inbound_webhook_id, network_monitor_id,
		       schedule_preset, cron_expression, expression, stop_on_match,
		       rate_limit_count, rate_limit_window_seconds, actions_json,
		       created_at, updated_at
		FROM automation_rules
		ORDER BY priority ASC, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []CompiledRule{}
	for rows.Next() {
		cr, err := s.scanCompiledRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cr)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasStamp {
		s.cacheMu.Lock()
		s.cachedRules = out
		s.cachedChanges = changes
		s.cachedDataVer = dataVer
		s.cachedValid = true
		s.cacheMu.Unlock()
	}
	return out, nil
}

// OverviewRuleCounts returns total, enabled, triggered, and scheduled rule counts via one SQL query.
func (s *Store) OverviewRuleCounts() (total, enabled, triggered, scheduled int, err error) {
	var enN, schN sql.NullInt64
	err = s.db.QueryRow(`
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN enabled != 0 THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN kind = 'schedule' THEN 1 ELSE 0 END), 0)
		FROM automation_rules
	`).Scan(&total, &enN, &schN)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	enabled = int(enN.Int64)
	scheduled = int(schN.Int64)
	triggered = total - scheduled
	return total, enabled, triggered, scheduled, nil
}

// ListRules returns all rules ordered by priority ASC, created_at ASC.
func (s *Store) ListRules() ([]Rule, error) {
	compiled, err := s.ListCompiledRules()
	if err != nil {
		return nil, err
	}
	out := make([]Rule, len(compiled))
	for i := range compiled {
		r := compiled[i].Rule
		r.Actions = append([]ActionConfig(nil), r.Actions...)
		out[i] = r
	}
	return out, nil
}

// GetCompiledRule fetches a single compiled rule by ID.
func (s *Store) GetCompiledRule(id string) (*CompiledRule, error) {
	row := s.db.QueryRow(`
		SELECT id, name, enabled, priority, kind, trigger_source, inbound_webhook_id, network_monitor_id,
		       schedule_preset, cron_expression, expression, stop_on_match,
		       rate_limit_count, rate_limit_window_seconds, actions_json,
		       created_at, updated_at
		FROM automation_rules WHERE id = ?
	`, id)
	cr, err := s.scanCompiledRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRuleNotFound
	}
	if err != nil {
		return nil, err
	}
	return &cr, nil
}

// GetRule fetches a single rule by ID.
func (s *Store) GetRule(id string) (*Rule, error) {
	cr, err := s.GetCompiledRule(id)
	if err != nil {
		return nil, err
	}
	r := cr.Rule
	r.Actions = append([]ActionConfig(nil), r.Actions...)
	return &r, nil
}

// SaveRule validates and persists a rule using SkipOutboundIDLookup=true (for direct internal/test callers).
func (s *Store) SaveRule(id string, in Rule) (*Rule, error) {
	return s.SaveRuleWithOutboundIDs(id, in, nil, true)
}

// SaveRuleWithOutboundIDs validates rule mode, schedule, context-scoped DSL expression (checking OutboundRuleIDs
// unless skipOutboundLookup is true), rate-limit semantics, and actions before persisting.
func (s *Store) SaveRuleWithOutboundIDs(id string, in Rule, outboundRuleIDs map[string]struct{}, skipOutboundLookup bool) (*Rule, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, &RuleValidationError{Message: "rule name is required"}
	}

	// Normalize & validate mode (trigger vs schedule)
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = dsl.KindTrigger
	}
	switch kind {
	case dsl.KindTrigger:
		src := strings.ToLower(strings.TrimSpace(in.TriggerSource))
		if src == "" {
			src = dsl.TriggerSourceInboundSMS
		}
		if src != dsl.TriggerSourceInboundSMS && src != dsl.TriggerSourceInboundWebhook && src != dsl.TriggerSourceNetworkMonitor {
			return nil, &RuleValidationError{Message: fmt.Sprintf("unsupported trigger_source %q (expected inbound_sms, inbound_webhook, or network_monitor)", in.TriggerSource)}
		}
		in.Kind = kind
		in.TriggerSource = src
		if src != dsl.TriggerSourceInboundWebhook {
			in.InboundWebhookID = ""
		} else {
			in.InboundWebhookID = strings.TrimSpace(in.InboundWebhookID)
		}
		if src != dsl.TriggerSourceNetworkMonitor {
			in.NetworkMonitorID = ""
		} else {
			in.NetworkMonitorID = strings.TrimSpace(in.NetworkMonitorID)
		}
		in.SchedulePreset = ""
		in.CronExpression = ""

	case dsl.KindSchedule:
		in.Kind = kind
		in.TriggerSource = ""
		in.InboundWebhookID = ""
		in.NetworkMonitorID = ""
		in.StopOnMatch = false
		preset, resolvedExpr, err := ResolveScheduleExpression(in.SchedulePreset, in.CronExpression)
		if err != nil {
			return nil, &RuleValidationError{Message: err.Error()}
		}
		if _, err := ParseAndValidateCron(resolvedExpr); err != nil {
			return nil, &RuleValidationError{Message: err.Error()}
		}
		in.SchedulePreset = preset
		in.CronExpression = resolvedExpr

	default:
		return nil, &RuleValidationError{Message: fmt.Sprintf("unsupported rule kind %q (expected trigger or schedule)", in.Kind)}
	}

	pctx := dsl.ParseContext{
		Kind:                 in.Kind,
		TriggerSource:        in.TriggerSource,
		OutboundRuleIDs:      outboundRuleIDs,
		SkipOutboundIDLookup: skipOutboundLookup,
	}
	if _, diag := dsl.ParseForContext(in.Expression, pctx); diag != nil {
		return nil, &RuleValidationError{Message: diag.Message, Diagnostic: diag}
	}

	if len(in.Actions) == 0 {
		return nil, &RuleValidationError{Message: "at least one action is required"}
	}
	isSMSRule := in.Kind == dsl.KindTrigger && in.TriggerSource == dsl.TriggerSourceInboundSMS
	totalDelaySeconds := 0
	for i := range in.Actions {
		a := &in.Actions[i]
		switch a.Type {
		case "send_sms":
			if strings.TrimSpace(a.Recipient) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (send_sms): recipient is required", i+1)}
			}
			if a.SlotMode == "" {
				if isSMSRule {
					a.SlotMode = "same_as_incoming"
				} else {
					a.SlotMode = "active_data_slot"
				}
			}
			switch a.SlotMode {
			case "same_as_incoming":
				if !isSMSRule {
					return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (send_sms): slot_mode 'same_as_incoming' is only valid for Inbound SMS trigger rules", i+1)}
				}
			case "active_data_slot", "slot_1", "slot_2":
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (send_sms): unsupported slot_mode %q", i+1, a.SlotMode)}
			}
		case "delay":
			if a.DelaySeconds < 1 || a.DelaySeconds > 300 {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (delay): delay_seconds must be between 1 and 300", i+1)}
			}
			totalDelaySeconds += a.DelaySeconds
			if totalDelaySeconds > 300 {
				return nil, &RuleValidationError{Message: "total delay_seconds across actions in a rule must not exceed 300"}
			}
		case "reconnect_data":
			if a.SlotMode == "" {
				if isSMSRule {
					a.SlotMode = "same_as_incoming"
				} else {
					a.SlotMode = "active_data_slot"
				}
			}
			switch a.SlotMode {
			case "same_as_incoming":
				if !isSMSRule {
					return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (reconnect_data): slot_mode 'same_as_incoming' is only valid for Inbound SMS trigger rules", i+1)}
				}
			case "active_data_slot", "slot_1", "slot_2":
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (reconnect_data): unsupported slot_mode %q", i+1, a.SlotMode)}
			}
		case "switch_sim":
			if a.SwitchTarget == "" {
				a.SwitchTarget = "other_slot"
			}
			switch a.SwitchTarget {
			case "other_slot", "slot_1", "slot_2":
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (switch_sim): unsupported switch_target %q", i+1, a.SwitchTarget)}
			}
		case "exec_shell":
			if a.Target == "" {
				a.Target = TargetRouter
			}
			switch a.Target {
			case TargetRouter, TargetContainer, TargetExternalSSH:
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): unsupported target %q", i+1, a.Target)}
			}
			if a.Target != TargetExternalSSH {
				a.CredentialID = ""
			} else if strings.TrimSpace(a.CredentialID) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): external_ssh requires credential_id", i+1)}
			}
			if a.Target == TargetContainer {
				if a.ContainerShell == "" {
					a.ContainerShell = "sh"
				}
				if a.ContainerShell != "sh" && a.ContainerShell != "bash" {
					return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): unsupported container_shell %q", i+1, a.ContainerShell)}
				}
			}
			if strings.TrimSpace(a.Script) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): script cannot be empty", i+1)}
			}
		case "webhook":
			if len(a.WebhookIDs) == 0 {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (webhook): select at least one outbound webhook", i+1)}
			}
		default:
			return nil, &RuleValidationError{Message: fmt.Sprintf("unsupported action type %q", a.Type)}
		}
	}

	if in.RateLimitCount < 0 {
		return nil, &RuleValidationError{Message: "rate_limit_count must be >= 0"}
	}

	var existing *Rule
	if id != "" {
		var gErr error
		existing, gErr = s.GetRule(id)
		if gErr != nil {
			return nil, gErr
		}
		if in.Priority <= 0 {
			in.Priority = existing.Priority
		}
	} else if in.Priority <= 0 {
		in.Priority = s.nextPriority()
	}

	// Mode-aware rate limit defaults while preserving explicit 0 across create/update.
	if !in.RateLimitCountSet {
		if existing != nil {
			if in.RateLimitCount == 0 {
				in.RateLimitCount = existing.RateLimitCount
			}
		} else if in.RateLimitCount == 0 {
			if in.Kind == dsl.KindTrigger {
				in.RateLimitCount = 5
			} else {
				in.RateLimitCount = 0
			}
		}
	}
	if in.RateLimitWindowSeconds <= 0 {
		if existing != nil && existing.RateLimitWindowSeconds > 0 {
			in.RateLimitWindowSeconds = existing.RateLimitWindowSeconds
		} else {
			in.RateLimitWindowSeconds = 300
		}
	}

	actionsBytes, err := json.Marshal(in.Actions)
	if err != nil {
		return nil, err
	}
	en := 0
	if in.Enabled {
		en = 1
	}
	stop := 0
	if in.StopOnMatch {
		stop = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	if id == "" {
		id = uuid.NewString()
		_, err = s.db.Exec(`
			INSERT INTO automation_rules (
				id, name, enabled, priority, kind, trigger_source, inbound_webhook_id, network_monitor_id,
				schedule_preset, cron_expression, expression, stop_on_match,
				rate_limit_count, rate_limit_window_seconds, actions_json,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, id, name, en, in.Priority, in.Kind, in.TriggerSource, in.InboundWebhookID, in.NetworkMonitorID,
			in.SchedulePreset, in.CronExpression, in.Expression, stop,
			in.RateLimitCount, in.RateLimitWindowSeconds, string(actionsBytes), now, now)
	} else {
		_, err = s.db.Exec(`
			UPDATE automation_rules
			SET name = ?, enabled = ?, priority = ?, kind = ?, trigger_source = ?, inbound_webhook_id = ?, network_monitor_id = ?,
			    schedule_preset = ?, cron_expression = ?, expression = ?, stop_on_match = ?,
			    rate_limit_count = ?, rate_limit_window_seconds = ?, actions_json = ?, updated_at = ?
			WHERE id = ?
		`, name, en, in.Priority, in.Kind, in.TriggerSource, in.InboundWebhookID, in.NetworkMonitorID,
			in.SchedulePreset, in.CronExpression, in.Expression, stop,
			in.RateLimitCount, in.RateLimitWindowSeconds, string(actionsBytes), now, id)
	}
	if err != nil {
		return nil, err
	}
	s.invalidateRuleListCache()
	return s.GetRule(id)
}

// DeleteRule removes an automation rule.
func (s *Store) DeleteRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM automation_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrRuleNotFound
	}
	s.invalidateRuleListCache()
	return nil
}

// ReorderRules updates priorities atomically according to orderedIDs.
func (s *Store) ReorderRules(orderedIDs []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i, id := range orderedIDs {
		if _, err := tx.Exec(`UPDATE automation_rules SET priority = ?, updated_at = ? WHERE id = ?`, i+1, now, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.invalidateRuleListCache()
	return nil
}

// OutboundReferences implements webhooks.RefLookup returning action refs keyed by outbound webhook UUID
// and expression refs keyed by outbound webhook rule_id.
func (s *Store) OutboundReferences() (map[string][]webhooks.Reference, map[string][]webhooks.Reference, error) {
	allRules, err := s.ListCompiledRules()
	if err != nil {
		return nil, nil, err
	}
	actionRefs := make(map[string][]webhooks.Reference)
	exprRefs := make(map[string][]webhooks.Reference)

	for i := range allRules {
		cr := &allRules[i]
		r := &cr.Rule
		seenAction := make(map[string]struct{})
		for _, a := range r.Actions {
			if a.Type == "webhook" {
				for _, whID := range a.WebhookIDs {
					whID = strings.TrimSpace(whID)
					if whID == "" {
						continue
					}
					if _, dup := seenAction[whID]; dup {
						continue
					}
					seenAction[whID] = struct{}{}
					actionRefs[whID] = append(actionRefs[whID], webhooks.Reference{
						Kind:  "automation_rule",
						Usage: "action",
						ID:    r.ID,
						Name:  r.Name,
					})
				}
			}
		}

		for _, rid := range cr.OutboundRuleIDs {
			exprRefs[rid] = append(exprRefs[rid], webhooks.Reference{
				Kind:  "automation_rule",
				Usage: "expression",
				ID:    r.ID,
				Name:  r.Name,
			})
		}
	}
	return actionRefs, exprRefs, nil
}

// InboundReferences implements webhooks.RefLookup returning trigger refs keyed by inbound webhook UUID.
func (s *Store) InboundReferences() (map[string][]webhooks.Reference, error) {
	allRules, err := s.ListCompiledRules()
	if err != nil {
		return nil, err
	}
	refs := make(map[string][]webhooks.Reference)
	for i := range allRules {
		r := &allRules[i].Rule
		if r.Kind == dsl.KindTrigger && r.TriggerSource == dsl.TriggerSourceInboundWebhook && r.InboundWebhookID != "" {
			refs[r.InboundWebhookID] = append(refs[r.InboundWebhookID], webhooks.Reference{
				Kind:  "automation_rule",
				Usage: "trigger",
				ID:    r.ID,
				Name:  r.Name,
			})
		}
	}
	return refs, nil
}

// MonitorReferences implements monitors.RefLookup returning trigger binding refs keyed by monitor UUID
// and expression literal refs keyed by monitor rule_id.
func (s *Store) MonitorReferences() (map[string][]monitors.Reference, map[string][]monitors.Reference, error) {
	allRules, err := s.ListCompiledRules()
	if err != nil {
		return nil, nil, err
	}
	bindingRefs := make(map[string][]monitors.Reference)
	exprRefs := make(map[string][]monitors.Reference)
	for i := range allRules {
		cr := &allRules[i]
		r := &cr.Rule
		if r.Kind == dsl.KindTrigger && r.TriggerSource == dsl.TriggerSourceNetworkMonitor && r.NetworkMonitorID != "" {
			bindingRefs[r.NetworkMonitorID] = append(bindingRefs[r.NetworkMonitorID], monitors.Reference{
				Kind:  "automation_rule",
				Usage: "trigger",
				ID:    r.ID,
				Name:  r.Name,
			})
		}
		for _, rid := range cr.MonitorRuleIDs {
			exprRefs[rid] = append(exprRefs[rid], monitors.Reference{
				Kind:  "automation_rule",
				Usage: "expression",
				ID:    r.ID,
				Name:  r.Name,
			})
		}
	}
	return bindingRefs, exprRefs, nil
}

// InsertAudit inserts a structured non-content audit log entry.
func (s *Store) InsertAudit(e AuditEntry) error {
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.ExecutionID == "" {
		e.ExecutionID = e.ID
	}
	if e.TriggerType == "" {
		if e.RuleName == "manual_control" && e.RuleID == "" && e.SMSID == "" {
			e.TriggerType = TriggerTypeManualControl
		} else {
			e.TriggerType = TriggerTypeInboundSMS
		}
	}
	if e.TriggerRef == "" && e.SMSID != "" {
		e.TriggerRef = e.SMSID
	}
	if e.CreatedAt == "" {
		e.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`
		INSERT INTO automation_audit_logs (
			id, execution_id, trigger_type, trigger_ref, sms_id, rule_id, rule_name, action_index, action_type, status,
			duration_ms, exit_code, http_status, stdout_bytes, stderr_bytes, error_code, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.ID, e.ExecutionID, e.TriggerType, e.TriggerRef, e.SMSID, e.RuleID, e.RuleName, e.ActionIndex, e.ActionType, e.Status,
		e.DurationMS, e.ExitCode, e.HTTPStatus, e.StdoutBytes, e.StderrBytes, e.ErrorCode, e.CreatedAt)
	return err
}

// ListAuditLogs returns recent structured non-content audit entries.
func (s *Store) ListAuditLogs(limit int) ([]AuditEntry, error) {
	return s.ListAuditLogsFiltered(AuditFilter{Limit: limit})
}

// ListAuditLogsFiltered returns recent structured non-content audit entries matching optional filters.
func (s *Store) ListAuditLogsFiltered(f AuditFilter) ([]AuditEntry, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	var where []string
	var args []any
	if tt := strings.TrimSpace(f.TriggerType); tt != "" {
		where = append(where, "trigger_type = ?")
		args = append(args, tt)
	}
	if st := strings.TrimSpace(f.Status); st != "" {
		where = append(where, "status = ?")
		args = append(args, st)
	}
	if rid := strings.TrimSpace(f.RuleID); rid != "" {
		where = append(where, "rule_id = ?")
		args = append(args, rid)
	}

	query := `
		SELECT id, execution_id, trigger_type, trigger_ref, sms_id, rule_id, rule_name, action_index, action_type, status,
		       duration_ms, exit_code, http_status, stdout_bytes, stderr_bytes, error_code, created_at
		FROM automation_audit_logs
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(
			&e.ID, &e.ExecutionID, &e.TriggerType, &e.TriggerRef, &e.SMSID, &e.RuleID, &e.RuleName, &e.ActionIndex, &e.ActionType, &e.Status,
			&e.DurationMS, &e.ExitCode, &e.HTTPStatus, &e.StdoutBytes, &e.StderrBytes, &e.ErrorCode, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ExecutionStatsSince aggregates automation executions (excluding manual_control) grouped by execution_id
// with exact mutually exclusive precedence: failed > rate_limited > success > skipped,
// guaranteeing total == success + failed + rate_limited + skipped.
func (s *Store) ExecutionStatsSince(since time.Time) (ExecutionStats, error) {
	cutoff := since.UTC().Format(time.RFC3339Nano)
	rows, err := s.db.Query(`
		SELECT
			CASE WHEN execution_id != '' THEN execution_id ELSE id END AS exec_key,
			MAX(CASE WHEN status IN ('failed', 'blocked') THEN 1 ELSE 0 END) AS has_failed,
			MAX(CASE WHEN status = 'rate_limited' THEN 1 ELSE 0 END) AS has_rate_limited,
			MAX(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS has_success
		FROM automation_audit_logs
		WHERE trigger_type != 'manual_control' AND created_at >= ?
		GROUP BY exec_key
	`, cutoff)
	if err != nil {
		return ExecutionStats{}, err
	}
	defer func() { _ = rows.Close() }()

	var stats ExecutionStats
	for rows.Next() {
		var execKey string
		var hasFailed, hasRateLimited, hasSuccess int
		if err := rows.Scan(&execKey, &hasFailed, &hasRateLimited, &hasSuccess); err != nil {
			return ExecutionStats{}, err
		}
		stats.Total++
		switch {
		case hasFailed > 0:
			stats.Failed++
		case hasRateLimited > 0:
			stats.RateLimited++
		case hasSuccess > 0:
			stats.Success++
		default:
			stats.Skipped++
		}
	}
	return stats, rows.Err()
}

func (s *Store) nextPriority() int {
	var maxP sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(priority) FROM automation_rules`).Scan(&maxP)
	if maxP.Valid {
		return int(maxP.Int64) + 1
	}
	return 1
}

func (s *Store) scanCompiledRule(r common.RowScanner) (CompiledRule, error) {
	var rule Rule
	var enInt, stopInt int
	var actionsJSON string
	err := r.Scan(
		&rule.ID, &rule.Name, &enInt, &rule.Priority, &rule.Kind, &rule.TriggerSource, &rule.InboundWebhookID, &rule.NetworkMonitorID,
		&rule.SchedulePreset, &rule.CronExpression, &rule.Expression, &stopInt,
		&rule.RateLimitCount, &rule.RateLimitWindowSeconds, &actionsJSON,
		&rule.CreatedAt, &rule.UpdatedAt,
	)
	if err != nil {
		return CompiledRule{}, err
	}
	if rule.Kind == "" {
		rule.Kind = dsl.KindTrigger
	}
	if rule.Kind == dsl.KindTrigger && rule.TriggerSource == "" {
		rule.TriggerSource = dsl.TriggerSourceInboundSMS
	}
	rule.Enabled = enInt != 0
	rule.StopOnMatch = stopInt != 0
	rule.Actions = s.parseActionsCached(actionsJSON)

	ce := s.compileExpr(rule.Kind, rule.TriggerSource, rule.Expression)
	if ce.diag == nil {
		rule.ExpressionValid = true
		rule.IsDNF = ce.isDNF
	} else {
		rule.ExpressionValid = false
		rule.IsDNF = false
		rule.ExpressionError = ce.diag.Message
	}
	return CompiledRule{
		Rule:            rule,
		AST:             ce.ast,
		Diag:            ce.diag,
		RefsCellular:    ce.refsCellular,
		RefsESIM:        ce.refsESIM,
		RefsSlot2SIM:    ce.refsSlot2SIM,
		OutboundRuleIDs: ce.outboundRuleIDs,
		MonitorRuleIDs:  ce.monitorRuleIDs,
		HasProbes:       ce.hasProbes,
	}, nil
}
