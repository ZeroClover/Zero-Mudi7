package rules

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

// MonitorLookup provides read-only Network Monitor metadata and overview counts without an import cycle.
type MonitorLookup interface {
	GetMonitorMeta(id string) (ruleID, name string, err error)
	OverviewCounts() monitors.OverviewCounts
}

// CellularRecoveryPauser is an optional interface implemented by monitors.Manager to pause
// router_cellular failure counting while a multi-step recovery rule waits before reconnecting/switching.
type CellularRecoveryPauser interface {
	BeginCellularRecovery() func()
}

// DryRunRequest tests an expression + actions against SMS, Inbound Webhook, Network Monitor, or Schedule contexts
// with optional simulated active HTTP probe responses (never executing live probes or external actions).
type DryRunRequest struct {
	Kind             string                          `json:"kind,omitempty"`
	TriggerSource    string                          `json:"trigger_source,omitempty"`
	InboundWebhookID string                          `json:"inbound_webhook_id,omitempty"`
	NetworkMonitorID string                          `json:"network_monitor_id,omitempty"`
	CronExpression   string                          `json:"cron_expression,omitempty"`
	Expression       string                          `json:"expression"`
	Actions          []ActionConfig                  `json:"actions"`
	SMSID            string                          `json:"sms_id,omitempty"`
	Sample           *DryRunSample                   `json:"sample,omitempty"`
	WebhookSample    *DryRunWebhookSample            `json:"webhook_sample,omitempty"`
	MonitorSample    *DryRunMonitorSample            `json:"monitor_sample,omitempty"`
	SimulatedProbes  map[string]DryRunSimulatedProbe `json:"simulated_probes,omitempty"`
}

type DryRunSample struct {
	Sender    string `json:"sender"`
	SenderTOA string `json:"sender_toa"`
	Slot      int    `json:"slot"`
	SimName   string `json:"sim_name"`
	Body      string `json:"body"`
	Timestamp string `json:"timestamp"`
}

type DryRunWebhookSample struct {
	RuleID      string            `json:"rule_id"`
	Name        string            `json:"name"`
	Method      string            `json:"method"`
	Query       string            `json:"query"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	ContentType string            `json:"content_type"`
}

type DryRunMonitorSample struct {
	RuleID              string `json:"rule_id"`
	Name                string `json:"name"`
	Status              string `json:"status"`
	PrevStatus          string `json:"prev_status"`
	Reason              string `json:"reason"`
	Slot                int    `json:"slot"`
	Interface           string `json:"interface"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	FailedCount         int    `json:"failed_count"`
	PassedCount         int    `json:"passed_count"`
	LatencyMS           int    `json:"latency_ms"`
	PacketLossPct       int    `json:"packet_loss_pct"`
}

type DryRunSimulatedProbe struct {
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
}

// DryRunActionPreview describes what an action would dispatch without firing external effects or leaking secrets.
type DryRunActionPreview struct {
	ActionIndex int                    `json:"action_index"`
	ActionType  string                 `json:"action_type"`
	Status      string                 `json:"status"` // ready | blocked_self_msisdn | invalid_recipient | skipped_target_unregistered | error
	Detail      string                 `json:"detail,omitempty"`
	Recipient   string                 `json:"recipient,omitempty"`
	Slot        int                    `json:"slot,omitempty"`
	BodyPreview string                 `json:"body_preview,omitempty"`
	ShellTarget string                 `json:"shell_target,omitempty"`
	ShellInterp string                 `json:"shell_interp,omitempty"`
	Webhooks    []DryRunWebhookPreview `json:"webhooks,omitempty"`
}

// DryRunWebhookPreview exposes ONLY url_preview and non-secret header names (never decrypted URLs or tokens).
type DryRunWebhookPreview struct {
	WebhookID      string   `json:"webhook_id"`
	WebhookName    string   `json:"webhook_name"`
	RuleID         string   `json:"rule_id,omitempty"`
	CredentialID   string   `json:"credential_id,omitempty"`
	CredentialName string   `json:"credential_name,omitempty"`
	Method         string   `json:"method"`
	URLPreview     string   `json:"url_preview"`
	HeaderNames    []string `json:"header_names"`
	BodyPreview    string   `json:"body_preview"`
}

// DryRunResponse returns evaluation trace, regex captures, and secret-safe action previews.
type DryRunResponse struct {
	Valid          bool                  `json:"valid"`
	Diagnostic     *dsl.Diagnostic       `json:"diagnostic,omitempty"`
	Matched        bool                  `json:"matched"`
	Captures       []string              `json:"captures"`
	Trace          []dsl.ClauseTrace     `json:"trace"`
	ActionPreviews []DryRunActionPreview `json:"action_previews"`
}

// Engine evaluates Triggered (inbound_sms / inbound_webhook / network_monitor) and Scheduled automation rules and executes actions.
type Engine struct {
	store     *Store
	smsStore  *sms.Store
	creds     *credentials.Service
	webhooks  *webhooks.Service
	monitors  MonitorLookup
	connector *router.Connector
	cellular  *cellular.Collector
	sender    *sms.Sender
	runner    *ShellRunner
	broker    *events.Broker
	redactor  *redact.Redactor
	logger    *slog.Logger

	rateMu          sync.Mutex
	ruleHits        map[string][]time.Time
	warnedInvalidMu sync.Mutex
	warnedInvalid   map[string]string
	httpClient      *http.Client
	snapshotAge     time.Duration
	esimMaxAge      time.Duration
	sleepMu         sync.RWMutex
	sleepFn         func(context.Context, time.Duration) error
}

// NewEngine constructs an Automation Engine.
func NewEngine(
	store *Store,
	smsStore *sms.Store,
	creds *credentials.Service,
	whSvc *webhooks.Service,
	connector *router.Connector,
	cell *cellular.Collector,
	sender *sms.Sender,
	runner *ShellRunner,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
) *Engine {
	return &Engine{
		store:         store,
		smsStore:      smsStore,
		creds:         creds,
		webhooks:      whSvc,
		connector:     connector,
		cellular:      cell,
		sender:        sender,
		runner:        runner,
		broker:        broker,
		redactor:      redactor,
		logger:        logger,
		ruleHits:      make(map[string][]time.Time),
		warnedInvalid: make(map[string]string),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		snapshotAge: 5 * time.Second,
		esimMaxAge:  30 * time.Second,
		sleepFn:     defaultSleep,
	}
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// SetSleepFunc overrides the cancellable wait function used by delay actions (primarily for tests).
func (e *Engine) SetSleepFunc(fn func(context.Context, time.Duration) error) {
	e.sleepMu.Lock()
	defer e.sleepMu.Unlock()
	if fn == nil {
		e.sleepFn = defaultSleep
		return
	}
	e.sleepFn = fn
}

func (e *Engine) sleep(ctx context.Context, d time.Duration) error {
	e.sleepMu.RLock()
	fn := e.sleepFn
	e.sleepMu.RUnlock()
	if fn == nil {
		fn = defaultSleep
	}
	return fn(ctx, d)
}

// SetMonitorLookup attaches a read-only Network Monitor metadata lookup.
func (e *Engine) SetMonitorLookup(lookup MonitorLookup) {
	e.monitors = lookup
}

// RecordStaleSkip logs an audit record when an inbound SMS exceeds AUTOMATION_MAX_SMS_AGE.
func (e *Engine) RecordStaleSkip(_ context.Context, msg sms.Message) {
	_ = e.store.InsertAudit(AuditEntry{
		ExecutionID: uuid.NewString(),
		TriggerType: TriggerTypeInboundSMS,
		TriggerRef:  msg.ID,
		SMSID:       msg.ID,
		RuleID:      "",
		RuleName:    "stale_cutoff",
		ActionIndex: -1,
		ActionType:  "rule_evaluation",
		Status:      "skipped_stale",
		ErrorCode:   "skipped_stale",
	})
	if e.logger != nil {
		e.logger.Info("skipped stale inbound sms", "sms_id", msg.ID, "slot", msg.Slot, "status", "skipped_stale")
	}
}

// EvaluateInbound runs all enabled inbound_sms trigger rules in priority order once for a newly arrived non-stale SMS.
func (e *Engine) EvaluateInbound(ctx context.Context, msg sms.Message) {
	if msg.AutomationEvaluated {
		return
	}
	if e.smsStore != nil {
		defer func() {
			_ = e.smsStore.MarkAutomationEvaluated(msg.ID, "")
		}()
	}

	allRules, err := e.store.ListCompiledRules()
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("failed to load automation rules", "sms_id", msg.ID, "error", err)
		}
		return
	}

	for i := range allRules {
		cr := &allRules[i]
		if !cr.Rule.Enabled || cr.Rule.Kind != dsl.KindTrigger || cr.Rule.TriggerSource != dsl.TriggerSourceInboundSMS {
			continue
		}
		matched := e.evaluateAndExecuteRule(ctx, cr, TriggerTypeInboundSMS, msg.ID, msg.ID, &msg, nil, nil, "", time.Time{})
		if matched && cr.Rule.StopOnMatch {
			break
		}
	}
}

// OnInboundWebhook evaluates enabled inbound_webhook trigger rules matching an authenticated external webhook event.
func (e *Engine) OnInboundWebhook(ctx context.Context, whEv webhooks.InboundWebhookEvent) {
	allRules, err := e.store.ListCompiledRules()
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("failed to load automation rules for inbound webhook", "webhook_rule_id", whEv.RuleID, "event_id", whEv.EventID, "error", err)
		}
		return
	}
	triggerRef := whEv.RuleID + ":" + whEv.EventID
	for i := range allRules {
		cr := &allRules[i]
		if !cr.Rule.Enabled || cr.Rule.Kind != dsl.KindTrigger || cr.Rule.TriggerSource != dsl.TriggerSourceInboundWebhook {
			continue
		}
		if cr.Rule.InboundWebhookID != "" && cr.Rule.InboundWebhookID != whEv.WebhookID {
			continue
		}
		matched := e.evaluateAndExecuteRule(ctx, cr, TriggerTypeInboundWebhook, triggerRef, "", nil, &whEv, nil, "", time.Time{})
		if matched && cr.Rule.StopOnMatch {
			break
		}
	}
}

// OnNetworkMonitor evaluates enabled network_monitor trigger rules matching a delivered MonitorEvent in priority order.
func (e *Engine) OnNetworkMonitor(ctx context.Context, monEv monitors.MonitorEvent) {
	allRules, err := e.store.ListCompiledRules()
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("failed to load automation rules for network monitor", "monitor_rule_id", monEv.RuleID, "event_id", monEv.EventID, "error", err)
		}
		return
	}
	triggerRef := monEv.EventID
	if monEv.RuleID != "" {
		triggerRef = monEv.RuleID + ":" + monEv.EventID
	}
	for i := range allRules {
		cr := &allRules[i]
		if !cr.Rule.Enabled || cr.Rule.Kind != dsl.KindTrigger || cr.Rule.TriggerSource != dsl.TriggerSourceNetworkMonitor {
			continue
		}
		if cr.Rule.NetworkMonitorID != "" && cr.Rule.NetworkMonitorID != monEv.MonitorID {
			continue
		}
		matched := e.evaluateAndExecuteRule(ctx, cr, TriggerTypeNetworkMonitor, triggerRef, "", nil, nil, &monEv, "", time.Time{})
		if matched && cr.Rule.StopOnMatch {
			break
		}
	}
}

// EvaluateScheduled runs a single enabled Scheduled rule on its scheduled tick.
func (e *Engine) EvaluateScheduled(ctx context.Context, ruleID, cronExpr string, firedAt time.Time) {
	cr, err := e.store.GetCompiledRule(ruleID)
	if err != nil || cr == nil || !cr.Rule.Enabled || cr.Rule.Kind != dsl.KindSchedule {
		return
	}
	if cronExpr == "" {
		cronExpr = cr.Rule.CronExpression
	}
	triggerRef := firedAt.Format(time.RFC3339)
	e.evaluateAndExecuteRule(ctx, cr, TriggerTypeSchedule, triggerRef, "", nil, nil, nil, cronExpr, firedAt)
}

func (e *Engine) evaluateAndExecuteRule(
	ctx context.Context,
	cr *CompiledRule,
	triggerType string,
	triggerRef string,
	smsID string,
	smsMsg *sms.Message,
	whEv *webhooks.InboundWebhookEvent,
	monEv *monitors.MonitorEvent,
	cronExpr string,
	firedAt time.Time,
) bool {
	rule := cr.Rule
	if cr.Diag != nil || cr.AST == nil {
		e.warnInvalidStoredRuleOnce(rule, triggerType, cr.Diag)
		return false
	}

	needsCellular := e.compiledRuleRequiresCellular(cr)

	var snap cellular.Snapshot
	if needsCellular && e.cellular != nil {
		fresh, fErr := e.cellular.EnsureFresh(ctx, e.snapshotAge)
		if fErr != nil || fresh == nil || !fresh.Available {
			e.recordRuleEvalFailure(uuid.NewString(), triggerType, triggerRef, smsID, rule, "cellular_snapshot_unavailable")
			return false
		}
		snap = *fresh

		// Check eSIM requirement: cellular.esim.available OR (cellular.slot2.sim_available when Slot 2 is in eSIM mode)
		if cr.RefsESIM || (cr.RefsSlot2SIM && isSlot2ESIMMode(snap)) {
			if !isSlot2ESIMMode(snap) || !esimFresh(snap.ESIM, e.esimMaxAge) {
				esimSt, esimErr := e.cellular.RefreshESIM(ctx)
				if esimErr != nil || esimSt == nil {
					e.recordRuleEvalFailure(uuid.NewString(), triggerType, triggerRef, smsID, rule, "esim_status_unavailable")
					return false
				}
				snap.ESIM = esimSt
			}
		}
	} else if !needsCellular && e.cellular != nil {
		// Non-cellular rules still run during router outages with zeroed cellular metadata;
		// only populate non-blocking metadata when the router is currently connected and the cached fast poll is live.
		if cur, ok := e.cellular.LiveSnapshot(35 * time.Second); ok {
			snap = cur
		}
	}

	evalCtx, ev := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, snap, nil)
	if cr.HasProbes {
		evalCtx.ProbeExec = e.buildLiveProbeExecutor(ctx, ev)
	}

	matched, captures := dsl.EvalFast(cr.AST, evalCtx, cr.HasProbes)
	if !matched {
		if e.logger != nil {
			e.logger.Debug("automation rule did not match", "rule_id", rule.ID, "trigger_type", triggerType, "trigger_ref", triggerRef, "matched", false)
		}
		return false
	}
	execID := uuid.NewString()
	ev.Captures = captures

	if !e.allowRateLimit(rule.ID, rule.RateLimitCount, rule.RateLimitWindowSeconds) {
		_ = e.store.InsertAudit(AuditEntry{
			ExecutionID: execID,
			TriggerType: triggerType,
			TriggerRef:  triggerRef,
			SMSID:       smsID,
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			ActionIndex: -1,
			ActionType:  "rate_limit",
			Status:      "rate_limited",
			ErrorCode:   "rate_limited",
		})
		if e.logger != nil {
			e.logger.Warn("automation rule rate limited", "rule_id", rule.ID, "trigger_type", triggerType, "trigger_ref", triggerRef, "status", "rate_limited")
		}
		if e.broker != nil {
			e.broker.Publish("automation.executed", map[string]any{
				"rule_id":      rule.ID,
				"execution_id": execID,
				"trigger_type": triggerType,
				"sms_id":       smsID,
				"status":       "rate_limited",
			})
		}
		return true
	}

	incomingSlot := 0
	if smsMsg != nil && !smsMsg.SlotUnverified {
		incomingSlot = smsMsg.Slot
	}

	var releaseRecovery func()
	holdEndIdx := -1
	defer func() {
		if releaseRecovery != nil {
			releaseRecovery()
		}
	}()

	unconfirmedSend := false
	for idx, act := range rule.Actions {
		if !unconfirmedSend && (act.Type == "delay" || (act.Type == "send_sms" && act.WaitForSent)) {
			if endIdx := findLastEligibleReconnectAfter(triggerType, rule.Actions, idx, incomingSlot, snap); endIdx > idx {
				holdEndIdx = endIdx
				if releaseRecovery == nil {
					if pauser, ok := e.monitors.(CellularRecoveryPauser); ok {
						releaseRecovery = pauser.BeginCellularRecovery()
					}
				}
			} else if releaseRecovery != nil {
				releaseRecovery()
				releaseRecovery = nil
				holdEndIdx = -1
			}
		}

		var entry AuditEntry
		if unconfirmedSend && (act.Type == "delay" || act.Type == "reconnect_data") {
			entry = AuditEntry{
				ExecutionID: execID,
				TriggerType: triggerType,
				TriggerRef:  triggerRef,
				SMSID:       smsID,
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				ActionIndex: idx,
				ActionType:  act.Type,
				Status:      "skipped",
				ErrorCode:   "skipped_send_not_confirmed",
			}
		} else if needsCellular && e.cellular != nil && !snap.Available && e.actionRequiresCellular(act) {
			entry = AuditEntry{
				ExecutionID: execID,
				TriggerType: triggerType,
				TriggerRef:  triggerRef,
				SMSID:       smsID,
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				ActionIndex: idx,
				ActionType:  act.Type,
				Status:      "failed",
				ErrorCode:   "cellular_snapshot_unavailable",
			}
		} else {
			entry = e.executeAction(ctx, execID, triggerType, triggerRef, smsID, incomingSlot, &snap, rule, idx, act, &ev, smsMsg, whEv, monEv, cronExpr, firedAt)
		}

		if act.Type == "send_sms" && act.WaitForSent && entry.Status != "success" {
			unconfirmedSend = true
		}
		if act.Type == "delay" && entry.Status == "success" && needsCellular && e.cellular != nil {
			// Invalidate pre-delay cellular state before refreshing so downstream actions fail closed
			// if the post-delay refresh fails and short delays never reuse a cached pre-delay sample.
			snap = cellular.Snapshot{}
			_, emptyEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, snap, ev.Captures)
			ev = emptyEV
			e.cellular.Invalidate()
			if fresh, fErr := e.cellular.EnsureFresh(ctx, 0); fErr == nil && fresh != nil && fresh.Available {
				snap = *fresh
				_, refreshedEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, snap, ev.Captures)
				ev = refreshedEV
			}
		}
		if releaseRecovery != nil {
			if unconfirmedSend || idx >= holdEndIdx || findLastEligibleReconnectAfter(triggerType, rule.Actions, idx, incomingSlot, snap) < 0 {
				releaseRecovery()
				releaseRecovery = nil
				holdEndIdx = -1
			}
		}
		_ = e.store.InsertAudit(entry)
		if e.logger != nil {
			e.logger.Info("automation action executed",
				"execution_id", execID,
				"trigger_type", triggerType,
				"trigger_ref", triggerRef,
				"sms_id", smsID,
				"rule_id", rule.ID,
				"action_index", idx,
				"action_type", act.Type,
				"status", entry.Status,
				"error_code", entry.ErrorCode,
				"duration_ms", entry.DurationMS,
			)
		}
	}

	if e.broker != nil {
		e.broker.Publish("automation.executed", map[string]any{
			"rule_id":      rule.ID,
			"execution_id": execID,
			"trigger_type": triggerType,
			"sms_id":       smsID,
		})
	}
	return true
}

func (e *Engine) warnInvalidStoredRuleOnce(rule Rule, triggerType string, diag *dsl.Diagnostic) {
	e.warnedInvalidMu.Lock()
	prev, seen := e.warnedInvalid[rule.ID]
	if seen && prev == rule.UpdatedAt {
		e.warnedInvalidMu.Unlock()
		return
	}
	e.warnedInvalid[rule.ID] = rule.UpdatedAt
	e.warnedInvalidMu.Unlock()

	if e.logger != nil {
		e.logger.Warn("skipping automation rule with invalid expression",
			"rule_id", rule.ID,
			"trigger_type", triggerType,
			"reason", "invalid_expression",
			"span_start", diag.Start,
			"span_end", diag.End,
		)
	}
}

func (e *Engine) recordRuleEvalFailure(execID, triggerType, triggerRef, smsID string, rule Rule, errorCode string) {
	_ = e.store.InsertAudit(AuditEntry{
		ExecutionID: execID,
		TriggerType: triggerType,
		TriggerRef:  triggerRef,
		SMSID:       smsID,
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		ActionIndex: -1,
		ActionType:  "rule_evaluation",
		Status:      "failed",
		ErrorCode:   errorCode,
	})
	if e.logger != nil {
		e.logger.Warn("automation rule evaluation failed",
			"execution_id", execID,
			"trigger_type", triggerType,
			"trigger_ref", triggerRef,
			"sms_id", smsID,
			"rule_id", rule.ID,
			"status", "failed",
			"error_code", errorCode,
		)
	}
	if e.broker != nil {
		e.broker.Publish("automation.executed", map[string]any{
			"rule_id":      rule.ID,
			"execution_id": execID,
			"trigger_type": triggerType,
			"sms_id":       smsID,
			"status":       "failed",
			"error_code":   errorCode,
		})
	}
}

func (e *Engine) compiledRuleRequiresCellular(cr *CompiledRule) bool {
	if cr.RefsCellular {
		return true
	}
	for _, a := range cr.Rule.Actions {
		if e.actionRequiresCellular(a) {
			return true
		}
	}
	if e.webhooks != nil {
		for _, rid := range cr.OutboundRuleIDs {
			if e.webhooks.OutboundReferencesCellularByRuleID(rid) {
				return true
			}
		}
	}
	return false
}

func findLastEligibleReconnectAfter(triggerType string, actions []ActionConfig, afterIdx int, incomingSlot int, snap cellular.Snapshot) int {
	if !snap.Available || (snap.CurrentSimSlot != 1 && snap.CurrentSimSlot != 2) {
		return -1
	}
	lastIdx := -1
	for i := afterIdx + 1; i < len(actions); i++ {
		if actions[i].Type != "reconnect_data" {
			continue
		}
		slotMode := actions[i].SlotMode
		if slotMode == "" {
			if triggerType == TriggerTypeInboundSMS {
				slotMode = "same_as_incoming"
			} else {
				slotMode = "active_data_slot"
			}
		}
		if slotMode == "same_as_incoming" && incomingSlot != 1 && incomingSlot != 2 {
			continue
		}
		target := resolveReconnectTargetSlot(slotMode, incomingSlot, snap.CurrentSimSlot)
		if target != snap.CurrentSimSlot || !isSlotRegistered(snap, target) {
			continue
		}
		lastIdx = i
	}
	return lastIdx
}

func (e *Engine) actionRequiresCellular(act ActionConfig) bool {
	switch act.Type {
	case "switch_sim", "send_sms", "reconnect_data":
		return true
	case "webhook":
		if e.webhooks == nil {
			return false
		}
		for _, id := range act.WebhookIDs {
			if e.webhooks.OutboundReferencesCellularByID(id) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) buildLiveProbeExecutor(ctx context.Context, ev EventValues) dsl.ProbeExecutor {
	return func(executor string, ruleID string) dsl.ProbeResponse {
		if e.webhooks == nil {
			return dsl.ProbeResponse{}
		}
		dw, err := e.webhooks.GetOutboundDecryptedByRuleID(ruleID)
		if err != nil || dw == nil {
			return dsl.ProbeResponse{}
		}
		req := router.HTTPProbeRequest{
			Method:        dw.Config.Method,
			URL:           RenderWebhookURL(dw.Secret.URL, dw.Secret.Token, ev),
			Headers:       dw.Config.Headers,
			SecretHeaders: dw.Secret.SecretHeaders,
			AuthType:      dw.Secret.AuthType,
			Token:         dw.Secret.Token,
			BasicUser:     dw.Secret.BasicUser,
			BasicPass:     dw.Secret.BasicPass,
			Body:          RenderProbeBody(dw.Config.BodyTemplate, ev),
		}
		var res router.HTTPProbeResult
		switch executor {
		case dsl.ProbeExecutorRouter:
			conn := e.connector
			if conn == nil && e.runner != nil {
				conn = e.runner.connector
			}
			if conn == nil {
				return dsl.ProbeResponse{}
			}
			res = conn.RunHTTPProbe(ctx, req)
		case dsl.ProbeExecutorDevice:
			res = router.RunDeviceHTTPProbe(ctx, req)
		default:
			return dsl.ProbeResponse{}
		}
		return dsl.ProbeResponse{
			StatusCode: res.StatusCode,
			Body:       res.Body,
		}
	}
}

func (e *Engine) executeAction(
	ctx context.Context,
	execID string,
	triggerType string,
	triggerRef string,
	smsID string,
	incomingSlot int,
	snap *cellular.Snapshot,
	rule Rule,
	idx int,
	act ActionConfig,
	ev *EventValues,
	smsMsg *sms.Message,
	whEv *webhooks.InboundWebhookEvent,
	monEv *monitors.MonitorEvent,
	cronExpr string,
	firedAt time.Time,
) AuditEntry {
	start := time.Now()
	base := AuditEntry{
		ExecutionID: execID,
		TriggerType: triggerType,
		TriggerRef:  triggerRef,
		SMSID:       smsID,
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		ActionIndex: idx,
		ActionType:  act.Type,
	}

	switch act.Type {
	case "send_sms":
		if e.sender == nil {
			base.Status = "failed"
			base.ErrorCode = "sender_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		dest := strings.TrimSpace(RenderPlainTemplate(act.Recipient, *ev))
		normDest, _, err := sms.ValidateRecipient(dest)
		if err != nil {
			base.Status = "failed"
			base.ErrorCode = "invalid_recipient"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if isSelfMSISDN(normDest, *snap) || (e.cellular != nil && isSelfMSISDN(normDest, e.cellular.CurrentSnapshot(24))) {
			base.Status = "blocked"
			base.ErrorCode = "blocked_self_msisdn"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		slotMode := act.SlotMode
		if slotMode == "" {
			if triggerType == TriggerTypeInboundSMS {
				slotMode = "same_as_incoming"
			} else {
				slotMode = "active_data_slot"
			}
		}
		if slotMode == "same_as_incoming" && incomingSlot != 1 && incomingSlot != 2 {
			base.Status = "failed"
			base.ErrorCode = "unknown_incoming_slot"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if slotMode == "active_data_slot" && (!snap.Available || (snap.CurrentSimSlot != 1 && snap.CurrentSimSlot != 2)) {
			base.Status = "failed"
			base.ErrorCode = "cellular_snapshot_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		slot := resolveSMSSlot(slotMode, incomingSlot, snap.CurrentSimSlot)
		body := RenderPlainTemplate(act.Template, *ev)
		sentMsg, sendErr := e.sender.Send(ctx, sms.SendRequest{
			Slot:      slot,
			Recipient: normDest,
			Body:      body,
		})
		if sendErr != nil {
			base.DurationMS = time.Since(start).Milliseconds()
			base.Status = "failed"
			base.ErrorCode = "send_failed"
			return base
		}
		if act.WaitForSent {
			var msgID, spoolBase string
			if sentMsg != nil {
				msgID = sentMsg.ID
				spoolBase = sentMsg.SpoolBasename
			}
			if waitErr := e.sender.WaitForDelivery(ctx, msgID, spoolBase, 0); waitErr != nil {
				base.DurationMS = time.Since(start).Milliseconds()
				base.Status = "failed"
				if errors.Is(waitErr, sms.ErrOutboundDeliveryTimeout) {
					base.ErrorCode = "send_timeout"
				} else {
					base.ErrorCode = "send_failed"
				}
				return base
			}
		}
		base.DurationMS = time.Since(start).Milliseconds()
		base.Status = "success"
		return base

	case "delay":
		if act.DelaySeconds < 1 || act.DelaySeconds > 300 {
			base.Status = "failed"
			base.ErrorCode = "invalid_delay"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if err := e.sleep(ctx, time.Duration(act.DelaySeconds)*time.Second); err != nil {
			base.Status = "failed"
			base.ErrorCode = "canceled"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		base.Status = "success"
		base.DurationMS = time.Since(start).Milliseconds()
		return base

	case "reconnect_data":
		if e.cellular == nil {
			base.Status = "failed"
			base.ErrorCode = "cellular_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if !snap.Available || (snap.CurrentSimSlot != 1 && snap.CurrentSimSlot != 2) {
			base.Status = "failed"
			base.ErrorCode = "cellular_snapshot_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		slotMode := act.SlotMode
		if slotMode == "" {
			if triggerType == TriggerTypeInboundSMS {
				slotMode = "same_as_incoming"
			} else {
				slotMode = "active_data_slot"
			}
		}
		if slotMode == "same_as_incoming" && incomingSlot != 1 && incomingSlot != 2 {
			base.Status = "skipped"
			base.ErrorCode = "skipped_not_active_slot"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		targetSlot := resolveReconnectTargetSlot(slotMode, incomingSlot, snap.CurrentSimSlot)
		if targetSlot != 1 && targetSlot != 2 {
			base.Status = "failed"
			base.ErrorCode = "cellular_snapshot_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if targetSlot != snap.CurrentSimSlot {
			base.Status = "skipped"
			base.ErrorCode = "skipped_not_active_slot"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if !isSlotRegistered(*snap, targetSlot) {
			base.Status = "skipped"
			base.ErrorCode = "skipped_target_unregistered"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		outcome, err := e.cellular.ReconnectDataAndWait(ctx, cellular.ReconnectDataRequest{
			Slot:      targetSlot,
			Confirmed: true,
		})
		base.DurationMS = time.Since(start).Milliseconds()

		if errors.Is(err, cellular.ErrSlotNotActive) || errors.Is(err, cellular.ErrTransitionInProgress) {
			// Non-mutating preflight skip: refresh cellular snapshot so trailing actions see live state.
			e.cellular.Invalidate()
			if fresh, fErr := e.cellular.EnsureFresh(ctx, 0); fErr == nil && fresh != nil && fresh.Available {
				*snap = *fresh
				_, refreshedEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
				*ev = refreshedEV
			} else {
				*snap = cellular.Snapshot{}
				_, emptyEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
				*ev = emptyEV
			}
			base.Status = "skipped"
			if errors.Is(err, cellular.ErrTransitionInProgress) {
				base.ErrorCode = "skipped_transition_in_progress"
			} else {
				base.ErrorCode = "skipped_not_active_slot"
			}
			return base
		}

		// Invalidate pre-reconnect snapshot & template context immediately after dispatch.
		*snap = cellular.Snapshot{}
		_, emptyEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
		*ev = emptyEV

		if err != nil {
			base.Status = "failed"
			base.ErrorCode = "reconnect_failed"
			return base
		}
		if outcome.DurationMS > 0 {
			base.DurationMS = outcome.DurationMS
		}
		if !outcome.OK {
			base.Status = "failed"
			if outcome.ErrorCode != "" {
				base.ErrorCode = outcome.ErrorCode
			} else {
				base.ErrorCode = "reconnect_timeout"
			}
			return base
		}
		if fresh, fErr := e.cellular.EnsureFresh(ctx, 0); fErr == nil && fresh != nil && fresh.Available {
			*snap = *fresh
			_, refreshedEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
			*ev = refreshedEV
		}
		base.Status = "success"
		return base

	case "switch_sim":
		if e.cellular == nil {
			base.Status = "failed"
			base.ErrorCode = "cellular_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		if !snap.Available || (snap.CurrentSimSlot != 1 && snap.CurrentSimSlot != 2 && act.SwitchTarget == "other_slot") {
			base.Status = "failed"
			base.ErrorCode = "cellular_snapshot_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		targetSlot := resolveSwitchTargetSlot(act.SwitchTarget, snap.CurrentSimSlot)
		if !isSlotRegistered(*snap, targetSlot) {
			base.Status = "skipped"
			base.ErrorCode = "skipped_target_unregistered"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		outcome, err := e.cellular.SwitchDataSIMAndWait(ctx, cellular.SwitchSIMRequest{
			TargetSlot:  targetSlot,
			PinPriority: act.PinPriority,
			Confirmed:   true,
		})
		base.DurationMS = time.Since(start).Milliseconds()

		if errors.Is(err, cellular.ErrTransitionInProgress) {
			e.cellular.Invalidate()
			if fresh, fErr := e.cellular.EnsureFresh(ctx, 0); fErr == nil && fresh != nil && fresh.Available {
				*snap = *fresh
				_, refreshedEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
				*ev = refreshedEV
			} else {
				*snap = cellular.Snapshot{}
				_, emptyEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
				*ev = emptyEV
			}
			base.Status = "skipped"
			base.ErrorCode = "skipped_transition_in_progress"
			return base
		}

		// Invalidate pre-switch snapshot & template context immediately after dispatch.
		*snap = cellular.Snapshot{}
		_, emptyEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
		*ev = emptyEV

		if err != nil {
			base.Status = "failed"
			base.ErrorCode = "switch_failed"
			return base
		}
		if outcome.DurationMS > 0 {
			base.DurationMS = outcome.DurationMS
		}
		if !outcome.OK {
			base.Status = "failed"
			if outcome.ErrorCode != "" {
				base.ErrorCode = outcome.ErrorCode
			} else {
				base.ErrorCode = "switch_timeout"
			}
			return base
		}
		if fresh, fErr := e.cellular.EnsureFresh(ctx, e.snapshotAge); fErr == nil && fresh != nil && fresh.Available && fresh.CurrentSimSlot == targetSlot {
			*snap = *fresh
			_, refreshedEV := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, *snap, ev.Captures)
			*ev = refreshedEV
		}
		base.Status = "success"
		return base

	case "exec_shell":
		if e.runner == nil {
			base.Status = "failed"
			base.ErrorCode = "runner_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		res := e.runner.Run(ctx, act.Target, act.ContainerShell, act.CredentialID, act.Script, act.TimeoutSeconds, *ev)
		base.Status = res.Status
		base.DurationMS = res.DurationMS
		code := res.ExitCode
		base.ExitCode = &code
		base.StdoutBytes = res.StdoutBytes
		base.StderrBytes = res.StderrBytes
		base.ErrorCode = res.ErrorCode
		return base

	case "webhook":
		return e.executeWebhooksConcurrent(ctx, base, act.WebhookIDs, *ev, start)

	default:
		base.Status = "failed"
		base.ErrorCode = "unsupported_action"
		base.DurationMS = time.Since(start).Milliseconds()
		return base
	}
}

func (e *Engine) executeWebhooksConcurrent(ctx context.Context, base AuditEntry, webhookIDs []string, ev EventValues, start time.Time) AuditEntry {
	type whOutcome struct {
		ok         bool
		httpStatus int
		errCode    string
	}
	results := make([]whOutcome, len(webhookIDs))
	var wg sync.WaitGroup
	for i, id := range webhookIDs {
		wg.Add(1)
		go func(idx int, whID string) {
			defer wg.Done()
			if e.webhooks == nil {
				results[idx] = whOutcome{errCode: "webhooks_service_unavailable"}
				return
			}
			dw, err := e.webhooks.GetOutboundDecrypted(whID)
			if err != nil || dw == nil {
				results[idx] = whOutcome{errCode: "invalid_outbound_webhook"}
				return
			}
			targetURL := RenderWebhookURL(dw.Secret.URL, dw.Secret.Token, ev)
			var bodyReader io.Reader
			if dw.Config.Method != http.MethodGet {
				body := RenderWebhookBody(dw.Config.BodyTemplate, ev)
				bodyReader = strings.NewReader(body)
			}
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, dw.Config.Method, targetURL, bodyReader)
			if err != nil {
				results[idx] = whOutcome{errCode: "invalid_webhook_url"}
				return
			}
			webhooks.ApplyOutboundHeaders(req, dw.Config, dw.Secret)

			resp, err := e.httpClient.Do(req)
			if err != nil {
				results[idx] = whOutcome{errCode: "webhook_request_failed"}
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			ok := resp.StatusCode >= 200 && resp.StatusCode < 400
			errCode := ""
			if !ok {
				errCode = "webhook_http_error"
			}
			results[idx] = whOutcome{ok: ok, httpStatus: resp.StatusCode, errCode: errCode}
		}(i, id)
	}
	wg.Wait()

	base.DurationMS = time.Since(start).Milliseconds()
	allOK := true
	var lastStatus int
	var firstFailStatus int
	var firstErr string
	for _, r := range results {
		if r.httpStatus != 0 {
			lastStatus = r.httpStatus
		}
		if !r.ok {
			allOK = false
			if firstFailStatus == 0 && r.httpStatus != 0 {
				firstFailStatus = r.httpStatus
			}
			if firstErr == "" {
				firstErr = r.errCode
			}
		}
	}
	if !allOK && firstFailStatus != 0 {
		base.HTTPStatus = &firstFailStatus
	} else if lastStatus != 0 {
		base.HTTPStatus = &lastStatus
	}
	if allOK {
		base.Status = "success"
	} else {
		base.Status = "failed"
		base.ErrorCode = firstErr
	}
	return base
}

// DryRun simulates expression matching and renders secret-safe action previews without side effects or live HTTP probes.
func (e *Engine) DryRun(_ context.Context, req DryRunRequest) DryRunResponse {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = dsl.KindTrigger
	}
	triggerSource := strings.ToLower(strings.TrimSpace(req.TriggerSource))
	if kind == dsl.KindTrigger && triggerSource == "" {
		triggerSource = dsl.TriggerSourceInboundSMS
	}
	if kind == dsl.KindSchedule {
		triggerSource = ""
	}

	var outboundIDs map[string]struct{}
	skipLookup := true
	if e.webhooks != nil {
		ids, err := e.webhooks.ListOutboundRuleIDs()
		if err != nil {
			return DryRunResponse{
				Valid:          false,
				Diagnostic:     &dsl.Diagnostic{Message: "failed to load outbound webhook inventory"},
				Captures:       []string{},
				Trace:          []dsl.ClauseTrace{},
				ActionPreviews: []DryRunActionPreview{},
			}
		}
		outboundIDs = ids
		skipLookup = false
	}

	pctx := dsl.ParseContext{
		Kind:                 kind,
		TriggerSource:        triggerSource,
		OutboundRuleIDs:      outboundIDs,
		SkipOutboundIDLookup: skipLookup,
	}
	ast, diag := dsl.ParseForContext(req.Expression, pctx)
	if diag != nil {
		return DryRunResponse{Valid: false, Diagnostic: diag, Captures: []string{}, Trace: []dsl.ClauseTrace{}, ActionPreviews: []DryRunActionPreview{}}
	}

	var (
		triggerType string
		smsMsg      *sms.Message
		whEv        *webhooks.InboundWebhookEvent
		monEv       *monitors.MonitorEvent
		cronExpr    string
		firedAt     time.Time
	)

	switch {
	case kind == dsl.KindSchedule:
		triggerType = TriggerTypeSchedule
		cronExpr = strings.TrimSpace(req.CronExpression)
		if cronExpr == "" {
			cronExpr = "* * * * *"
		}
		firedAt = time.Now().In(time.Local)

	case triggerSource == dsl.TriggerSourceInboundWebhook:
		triggerType = TriggerTypeInboundWebhook
		ws := req.WebhookSample
		if ws == nil {
			ws = &DryRunWebhookSample{}
		}
		ruleID := strings.TrimSpace(ws.RuleID)
		name := strings.TrimSpace(ws.Name)
		if req.InboundWebhookID != "" && e.webhooks != nil {
			if wh, err := e.webhooks.GetInbound(req.InboundWebhookID); err == nil && wh != nil {
				if ruleID == "" {
					ruleID = wh.RuleID
				}
				if name == "" {
					name = wh.Name
				}
			}
		}
		method := strings.ToUpper(strings.TrimSpace(ws.Method))
		if method == "" {
			method = http.MethodPost
		}
		qParams, _ := url.ParseQuery(ws.Query)
		sanitizedHeaders := make(map[string]string, len(ws.Headers))
		for k, v := range ws.Headers {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" || lk == "authorization" || lk == "proxy-authorization" || lk == "cookie" {
				continue
			}
			sanitizedHeaders[lk] = v
		}
		whEv = &webhooks.InboundWebhookEvent{
			EventID:     "dry-run-event",
			WebhookID:   req.InboundWebhookID,
			RuleID:      ruleID,
			Name:        name,
			Method:      method,
			Body:        ws.Body,
			Query:       ws.Query,
			QueryParams: qParams,
			Headers:     sanitizedHeaders,
			ContentType: webhooks.NormalizeContentType(ws.ContentType),
			ReceivedAt:  time.Now().UTC(),
		}

	case triggerSource == dsl.TriggerSourceNetworkMonitor:
		triggerType = TriggerTypeNetworkMonitor
		ms := req.MonitorSample
		if ms == nil {
			ms = &DryRunMonitorSample{}
		}
		ruleID := strings.TrimSpace(ms.RuleID)
		name := strings.TrimSpace(ms.Name)
		if req.NetworkMonitorID != "" && e.monitors != nil {
			if mRuleID, mName, err := e.monitors.GetMonitorMeta(req.NetworkMonitorID); err == nil {
				if ruleID == "" {
					ruleID = mRuleID
				}
				if name == "" {
					name = mName
				}
			}
		}
		status := strings.TrimSpace(ms.Status)
		if status == "" {
			status = monitors.StatusOffline
		}
		prevStatus := strings.TrimSpace(ms.PrevStatus)
		if prevStatus == "" {
			prevStatus = monitors.StatusOnline
		}
		reason := strings.TrimSpace(ms.Reason)
		if reason == "" {
			reason = monitors.ReasonHTTPFailed
		}
		monEv = &monitors.MonitorEvent{
			EventID:             "dry-run-event",
			MonitorID:           req.NetworkMonitorID,
			RuleID:              ruleID,
			Name:                name,
			Status:              status,
			PrevStatus:          prevStatus,
			Reason:              reason,
			Slot:                ms.Slot,
			Interface:           strings.TrimSpace(ms.Interface),
			ConsecutiveFailures: ms.ConsecutiveFailures,
			FailedCount:         ms.FailedCount,
			PassedCount:         ms.PassedCount,
			LatencyMS:           ms.LatencyMS,
			PacketLossPct:       ms.PacketLossPct,
		}

	default:
		triggerType = TriggerTypeInboundSMS
		var msg sms.Message
		if req.SMSID != "" {
			if e.smsStore == nil {
				return DryRunResponse{
					Valid:          false,
					Diagnostic:     &dsl.Diagnostic{Start: 0, End: 0, Message: "historical SMS ID not found"},
					Captures:       []string{},
					Trace:          []dsl.ClauseTrace{},
					ActionPreviews: []DryRunActionPreview{},
				}
			}
			m, err := e.smsStore.Get(req.SMSID)
			if err != nil || m == nil || m.DeletedAt != "" {
				return DryRunResponse{
					Valid:          false,
					Diagnostic:     &dsl.Diagnostic{Start: 0, End: 0, Message: "historical SMS ID not found"},
					Captures:       []string{},
					Trace:          []dsl.ClauseTrace{},
					ActionPreviews: []DryRunActionPreview{},
				}
			}
			msg = *m
		} else if req.Sample != nil {
			msg = sms.Message{
				ID:              "dry-run-sample",
				Slot:            req.Sample.Slot,
				SimName:         req.Sample.SimName,
				Sender:          req.Sample.Sender,
				SenderTOA:       req.Sample.SenderTOA,
				Body:            req.Sample.Body,
				RouterTimestamp: req.Sample.Timestamp,
			}
		}
		if msg.Slot == 0 {
			msg.Slot = 1
		}
		smsMsg = &msg
	}

	var snap cellular.Snapshot
	if e.cellular != nil {
		snap = e.cellular.CurrentSnapshot(24)
	}

	evalCtx, ev := buildContextForTrigger(triggerType, smsMsg, whEv, monEv, cronExpr, firedAt, snap, nil)
	// Dry-Run NEVER executes live probes; consult SimulatedProbes or default to {0, ""} with notice.
	evalCtx.ProbeExec = func(executor string, ruleID string) dsl.ProbeResponse {
		key := executor + ":" + ruleID
		if sim, ok := req.SimulatedProbes[key]; ok {
			return dsl.ProbeResponse{
				StatusCode: sim.StatusCode,
				Body:       sim.Body,
				Notice:     "simulated response",
			}
		}
		return dsl.ProbeResponse{
			StatusCode: 0,
			Body:       "",
			Notice:     "simulated default (status 0, empty body; no live probe executed)",
		}
	}

	res := dsl.Eval(ast, evalCtx, req.Expression)
	ev.Captures = res.Captures

	incomingSlot := 0
	if smsMsg != nil && !smsMsg.SlotUnverified {
		incomingSlot = smsMsg.Slot
	}

	previews := make([]DryRunActionPreview, 0, len(req.Actions))
	cumDelaySec := 0
	for idx, act := range req.Actions {
		p := e.previewAction(idx, act, incomingSlot, snap, ev)
		if act.Type == "delay" && act.DelaySeconds >= 1 && act.DelaySeconds <= 300 {
			cumDelaySec += act.DelaySeconds
			if cumDelaySec > 300 {
				p.Status = "error"
				p.Detail = "total delay_seconds across actions in a rule must not exceed 300"
			}
		}
		previews = append(previews, p)
	}

	return DryRunResponse{
		Valid:          true,
		Matched:        res.Matched,
		Captures:       res.Captures,
		Trace:          res.Trace,
		ActionPreviews: previews,
	}
}

func (e *Engine) previewAction(idx int, act ActionConfig, incomingSlot int, snap cellular.Snapshot, ev EventValues) DryRunActionPreview {
	p := DryRunActionPreview{
		ActionIndex: idx,
		ActionType:  act.Type,
		Status:      "ready",
	}
	switch act.Type {
	case "send_sms":
		if act.SlotMode == "same_as_incoming" && ev.effectiveTriggerType() != TriggerTypeInboundSMS {
			p.Status = "error"
			p.Detail = "slot_mode 'same_as_incoming' is only valid for Inbound SMS trigger rules"
			return p
		}
		dest := strings.TrimSpace(RenderPlainTemplate(act.Recipient, ev))
		norm, _, err := sms.ValidateRecipient(dest)
		p.Recipient = dest
		p.Slot = resolveSMSSlot(act.SlotMode, incomingSlot, snap.CurrentSimSlot)
		p.BodyPreview = RenderPlainTemplate(act.Template, ev)
		if err != nil {
			p.Status = "invalid_recipient"
			p.Detail = err.Error()
		} else if isSelfMSISDN(norm, snap) {
			p.Status = "blocked_self_msisdn"
			p.Detail = "destination matches known router SIM MSISDN"
		} else if act.WaitForSent {
			p.Detail = "waits for router smsd OTA delivery confirmation (sent/) before continuing"
		}

	case "delay":
		if act.DelaySeconds < 1 || act.DelaySeconds > 300 {
			p.Status = "error"
			p.Detail = "delay_seconds must be between 1 and 300"
		} else {
			p.Detail = fmt.Sprintf("would pause %d seconds before next action", act.DelaySeconds)
		}

	case "reconnect_data":
		slotMode := act.SlotMode
		if slotMode == "" {
			if ev.effectiveTriggerType() == TriggerTypeInboundSMS {
				slotMode = "same_as_incoming"
			} else {
				slotMode = "active_data_slot"
			}
		}
		if slotMode == "same_as_incoming" && ev.effectiveTriggerType() != TriggerTypeInboundSMS {
			p.Status = "error"
			p.Detail = "slot_mode 'same_as_incoming' is only valid for Inbound SMS trigger rules"
			return p
		}
		targetSlot := resolveReconnectTargetSlot(slotMode, incomingSlot, snap.CurrentSimSlot)
		p.Slot = targetSlot
		if snap.Available && (snap.CurrentSimSlot == 1 || snap.CurrentSimSlot == 2) {
			if targetSlot != snap.CurrentSimSlot {
				p.Status = "skipped_not_active_slot"
				p.Detail = fmt.Sprintf("Slot %d is not the active data slot (Slot %d holds active data)", targetSlot, snap.CurrentSimSlot)
			} else if !isSlotRegistered(snap, targetSlot) {
				p.Status = "skipped_target_unregistered"
				p.Detail = "target SIM slot is empty or unregistered"
			} else {
				p.Detail = fmt.Sprintf("would tear down and reconnect cellular data session on active Slot %d", targetSlot)
			}
		} else {
			p.Detail = fmt.Sprintf("would reconnect cellular data session (slot mode: %s)", slotMode)
		}

	case "switch_sim":
		target := resolveSwitchTargetSlot(act.SwitchTarget, snap.CurrentSimSlot)
		p.Slot = target
		if !isSlotRegistered(snap, target) {
			p.Status = "skipped_target_unregistered"
			p.Detail = "target SIM slot is empty or unregistered"
		} else {
			p.Detail = "would switch active data to Slot " + strconv.Itoa(target)
		}

	case "exec_shell":
		tgt := act.Target
		if tgt == "" {
			tgt = TargetRouter
		}
		p.ShellTarget = tgt
		switch tgt {
		case TargetRouter:
			if e.runner != nil && e.runner.connector != nil {
				_, sh, _ := e.runner.connector.ActiveCredentialShell()
				if sh == "" {
					sh = "sh"
				}
				p.ShellInterp = sh + " -s"
			} else {
				p.ShellInterp = "sh -s"
			}
		case TargetContainer:
			sh := act.ContainerShell
			if sh == "" {
				sh = "sh"
			}
			p.ShellInterp = sh + " -s"
		case TargetExternalSSH:
			if e.creds != nil {
				if dc, err := e.creds.GetDecrypted(act.CredentialID); err == nil && dc.SSHConfig != nil {
					p.ShellInterp = dc.SSHConfig.Shell
				}
			}
		}
		p.Detail = "would stream stdin prologue and isolated script"

	case "webhook":
		for _, id := range act.WebhookIDs {
			if e.webhooks == nil {
				p.Webhooks = append(p.Webhooks, DryRunWebhookPreview{
					WebhookID:    id,
					CredentialID: id,
					URLPreview:   "unavailable",
				})
				continue
			}
			dw, err := e.webhooks.GetOutboundDecrypted(id)
			if err != nil || dw == nil {
				p.Webhooks = append(p.Webhooks, DryRunWebhookPreview{
					WebhookID:    id,
					CredentialID: id,
					URLPreview:   "unavailable",
				})
				continue
			}
			headerNames := make([]string, 0, len(dw.Config.Headers))
			for k := range dw.Config.Headers {
				headerNames = append(headerNames, k)
			}
			sort.Strings(headerNames)
			p.Webhooks = append(p.Webhooks, DryRunWebhookPreview{
				WebhookID:      dw.ID,
				WebhookName:    dw.Name,
				RuleID:         dw.RuleID,
				CredentialID:   dw.ID,
				CredentialName: dw.Name,
				Method:         dw.Config.Method,
				URLPreview:     dw.SecretMeta.URLPreview,
				HeaderNames:    headerNames,
				BodyPreview:    RenderWebhookBody(dw.Config.BodyTemplate, ev),
			})
		}
	}
	return p
}

func (e *Engine) allowRateLimit(ruleID string, maxCount int, windowSec int) bool {
	if maxCount == 0 {
		return true // explicitly disabled
	}
	if maxCount < 0 {
		maxCount = 5
	}
	if windowSec <= 0 {
		windowSec = 300
	}
	now := time.Now()
	cutoff := now.Add(-time.Duration(windowSec) * time.Second)

	e.rateMu.Lock()
	defer e.rateMu.Unlock()

	hits := e.ruleHits[ruleID]
	var valid []time.Time
	for _, t := range hits {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	if len(valid) >= maxCount {
		e.ruleHits[ruleID] = valid
		return false
	}
	valid = append(valid, now)
	e.ruleHits[ruleID] = valid
	return true
}

// isSlot2ESIMMode determines Slot 2 eSIM mode using authoritative precedence:
// 1. Failover.SlotType[2] (authoritative over stale SIM_STATUS.type)
// 2. Failover.ESim2Enable
// 3. Fallback to Slots[slot==2].Type == 1
func isSlot2ESIMMode(snap cellular.Snapshot) bool {
	return cellular.IsSlot2ESIMMode(snap)
}

func esimFresh(esim *cellular.ESIMStatus, maxAge time.Duration) bool {
	if esim == nil || esim.UpdatedAt == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, esim.UpdatedAt)
	if err != nil {
		return false
	}
	return time.Since(ts) <= maxAge
}

type cellularAvail struct {
	slot1SIM  bool
	slot2SIM  bool
	esimAvail bool
	slot1Reg  bool
	slot2Reg  bool
	slot1Data bool
	slot2Data bool
}

func deriveCellularAvailability(snap cellular.Snapshot) cellularAvail {
	var a cellularAvail
	a.esimAvail = snap.ESIM != nil && len(snap.ESIM.Profiles) > 0

	var s1, s2 *cellular.SIMSlotSnapshot
	for i := range snap.Slots {
		if snap.Slots[i].Slot == 1 {
			s1 = &snap.Slots[i]
		} else if snap.Slots[i].Slot == 2 {
			s2 = &snap.Slots[i]
		}
	}

	if s1 != nil {
		a.slot1SIM = s1.ICCID != ""
		a.slot1Reg = s1.ICCID != "" && s1.SIMStatus == 7
	}
	if isSlot2ESIMMode(snap) {
		a.slot2SIM = a.esimAvail
	} else if s2 != nil {
		a.slot2SIM = s2.ICCID != ""
	}
	if s2 != nil {
		a.slot2Reg = s2.ICCID != "" && s2.SIMStatus == 7
	}

	netReady := snap.Network != nil && snap.Network.Up && (len(snap.Network.IPv4) > 0 || len(snap.Network.IPv6) > 0)
	if netReady && snap.CurrentSimSlot == 1 && s1 != nil && s1.CMStatus == 7 {
		a.slot1Data = true
	}
	if netReady && snap.CurrentSimSlot == 2 && s2 != nil && s2.CMStatus == 7 {
		a.slot2Data = true
	}
	return a
}

func buildContextForTrigger(
	triggerType string,
	smsMsg *sms.Message,
	whEv *webhooks.InboundWebhookEvent,
	monEv *monitors.MonitorEvent,
	cronExpr string,
	firedAt time.Time,
	snap cellular.Snapshot,
	captures []string,
) (dsl.EvalContext, EventValues) {
	failoverEnabled := false
	if snap.Failover != nil {
		failoverEnabled = snap.Failover.EnableSwitch
	}
	activeSlot := snap.CurrentSimSlot
	rat := ""
	if snap.QoS != nil && snap.QoS.RAT != "" {
		rat = snap.QoS.RAT
	} else {
		for _, sl := range snap.Slots {
			if sl.ActiveData && sl.TechnologyLabel != "" {
				rat = sl.TechnologyLabel
				break
			}
		}
	}

	avail := deriveCellularAvailability(snap)
	ctx := dsl.EvalContext{
		CellularActiveSlot:         activeSlot,
		CellularFailoverEnabled:    failoverEnabled,
		CellularRAT:                rat,
		CellularSlot1SIMAvailable:  avail.slot1SIM,
		CellularSlot2SIMAvailable:  avail.slot2SIM,
		CellularESIMAvailable:      avail.esimAvail,
		CellularSlot1Registered:    avail.slot1Reg,
		CellularSlot2Registered:    avail.slot2Reg,
		CellularSlot1DataAvailable: avail.slot1Data,
		CellularSlot2DataAvailable: avail.slot2Data,
	}
	ev := EventValues{
		TriggerType:        triggerType,
		CellularActiveSlot: activeSlot,
		CellularRAT:        rat,
		Captures:           captures,
	}

	switch triggerType {
	case TriggerTypeInboundSMS:
		if smsMsg != nil {
			verifiedSlot := 0
			simName := ""
			if !smsMsg.SlotUnverified {
				verifiedSlot = smsMsg.Slot
				simName = smsMsg.SimName
				if simName == "" {
					for _, sl := range snap.Slots {
						if sl.Slot == smsMsg.Slot && sl.FriendlyName != "" {
							simName = sl.FriendlyName
							break
						}
					}
				}
			}
			ctx.SMSBody = smsMsg.Body
			ctx.SMSSender = smsMsg.Sender
			ctx.SMSSenderTOA = smsMsg.SenderTOA
			ctx.SMSSlot = verifiedSlot
			ctx.SMSSimName = simName
			ctx.SMSLength = utf8.RuneCountInString(smsMsg.Body)

			ev.SMSID = smsMsg.ID
			ev.SMSSlot = verifiedSlot
			ev.SMSSimName = simName
			ev.SMSSender = smsMsg.Sender
			ev.SMSSenderTOA = smsMsg.SenderTOA
			ev.SMSBody = smsMsg.Body
			ev.SMSTimestamp = smsMsg.RouterTimestamp
		}

	case TriggerTypeInboundWebhook:
		if whEv != nil {
			ctx.WebhookRuleID = whEv.RuleID
			ctx.WebhookName = whEv.Name
			ctx.WebhookMethod = whEv.Method
			ctx.WebhookBody = whEv.Body
			ctx.WebhookQuery = whEv.Query
			ctx.WebhookContentType = whEv.ContentType
			ctx.WebhookQueryParams = whEv.QueryParams
			ctx.WebhookHeaders = whEv.Headers

			ev.WebhookRuleID = whEv.RuleID
			ev.WebhookName = whEv.Name
			ev.WebhookMethod = whEv.Method
			ev.WebhookBody = whEv.Body
			ev.WebhookQuery = whEv.Query
			ev.WebhookContentType = whEv.ContentType
		}

	case TriggerTypeSchedule:
		ev.ScheduleCron = cronExpr
		if !firedAt.IsZero() {
			ev.ScheduleFiredAt = firedAt.Format(time.RFC3339)
		}

	case TriggerTypeNetworkMonitor:
		if monEv != nil {
			ctx.MonitorRuleID = monEv.RuleID
			ctx.MonitorName = monEv.Name
			ctx.MonitorStatus = monEv.Status
			ctx.MonitorPrevStatus = monEv.PrevStatus
			ctx.MonitorReason = monEv.Reason
			ctx.MonitorSlot = monEv.Slot
			ctx.MonitorInterface = monEv.Interface
			ctx.MonitorConsecutiveFailures = monEv.ConsecutiveFailures
			ctx.MonitorFailedCount = monEv.FailedCount
			ctx.MonitorPassedCount = monEv.PassedCount
			ctx.MonitorLatencyMS = monEv.LatencyMS
			ctx.MonitorPacketLossPct = monEv.PacketLossPct

			ev.MonitorRuleID = monEv.RuleID
			ev.MonitorName = monEv.Name
			ev.MonitorStatus = monEv.Status
			ev.MonitorPrevStatus = monEv.PrevStatus
			ev.MonitorReason = monEv.Reason
			ev.MonitorSlot = monEv.Slot
			ev.MonitorInterface = monEv.Interface
			ev.MonitorConsecutiveFailures = monEv.ConsecutiveFailures
			ev.MonitorFailedCount = monEv.FailedCount
			ev.MonitorPassedCount = monEv.PassedCount
			ev.MonitorLatencyMS = monEv.LatencyMS
			ev.MonitorPacketLossPct = monEv.PacketLossPct
		}
	}

	return ctx, ev
}

func isSelfMSISDN(dest string, snap cellular.Snapshot) bool {
	norm := strings.TrimPrefix(strings.TrimSpace(dest), "+")
	if norm == "" {
		return false
	}
	for _, sl := range snap.Slots {
		own := strings.TrimPrefix(strings.TrimSpace(sl.MSISDN), "+")
		if own != "" && own == norm {
			return true
		}
	}
	return false
}

func isSlotRegistered(snap cellular.Snapshot, slot int) bool {
	for _, sl := range snap.Slots {
		if sl.Slot == slot {
			return sl.ICCID != "" && sl.SIMStatus == 7
		}
	}
	return false
}

func resolveSMSSlot(mode string, incomingSlot, activeDataSlot int) int {
	switch mode {
	case "slot_1":
		return 1
	case "slot_2":
		return 2
	case "active_data_slot":
		if activeDataSlot == 1 || activeDataSlot == 2 {
			return activeDataSlot
		}
	case "same_as_incoming", "":
		if incomingSlot == 1 || incomingSlot == 2 {
			return incomingSlot
		}
	}
	return 1
}

func resolveReconnectTargetSlot(mode string, incomingSlot, activeDataSlot int) int {
	switch mode {
	case "slot_1":
		return 1
	case "slot_2":
		return 2
	case "same_as_incoming":
		if incomingSlot == 1 || incomingSlot == 2 {
			return incomingSlot
		}
		return 0
	case "active_data_slot", "":
		if activeDataSlot == 1 || activeDataSlot == 2 {
			return activeDataSlot
		}
		return 0
	default:
		return 0
	}
}

func resolveSwitchTargetSlot(target string, activeSlot int) int {
	switch target {
	case "slot_1":
		return 1
	case "slot_2":
		return 2
	default:
		if activeSlot == 1 {
			return 2
		}
		return 1
	}
}
