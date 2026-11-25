package rules

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/sms"
)

// DryRunRequest tests an expression + actions against an existing SMS ID or synthetic sample input.
type DryRunRequest struct {
	Expression   string         `json:"expression"`
	Actions      []ActionConfig `json:"actions"`
	SMSID        string         `json:"sms_id,omitempty"`
	Sample       *DryRunSample  `json:"sample,omitempty"`
}

type DryRunSample struct {
	Sender    string `json:"sender"`
	SenderTOA string `json:"sender_toa"`
	Slot      int    `json:"slot"`
	SimName   string `json:"sim_name"`
	Body      string `json:"body"`
	Timestamp string `json:"timestamp"`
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
	CredentialID   string            `json:"credential_id"`
	CredentialName string            `json:"credential_name"`
	Method         string            `json:"method"`
	URLPreview     string            `json:"url_preview"`
	HeaderNames    []string          `json:"header_names"`
	BodyPreview    string            `json:"body_preview"`
}

// DryRunResponse returns evaluation trace, regex captures, and secret-safe action previews.
type DryRunResponse struct {
	Valid       bool                  `json:"valid"`
	Diagnostic  *dsl.Diagnostic       `json:"diagnostic,omitempty"`
	Matched     bool                  `json:"matched"`
	Captures    []string              `json:"captures"`
	Trace       []dsl.ClauseTrace     `json:"trace"`
	ActionPreviews []DryRunActionPreview `json:"action_previews"`
}

// Engine evaluates incoming SMS messages against ordered automation rules and executes actions.
type Engine struct {
	store    *Store
	smsStore *sms.Store
	creds    *credentials.Service
	cellular *cellular.Collector
	sender   *sms.Sender
	runner   *ShellRunner
	broker   *events.Broker
	redactor *redact.Redactor
	logger   *slog.Logger

	rateMu      sync.Mutex
	ruleHits    map[string][]time.Time
	httpClient  *http.Client
	snapshotAge time.Duration
}

// NewEngine constructs an SMS Automation Engine.
func NewEngine(
	store *Store,
	smsStore *sms.Store,
	creds *credentials.Service,
	cell *cellular.Collector,
	sender *sms.Sender,
	runner *ShellRunner,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
) *Engine {
	return &Engine{
		store:       store,
		smsStore:    smsStore,
		creds:       creds,
		cellular:    cell,
		sender:      sender,
		runner:      runner,
		broker:      broker,
		redactor:    redactor,
		logger:      logger,
		ruleHits:    make(map[string][]time.Time),
		httpClient:  &http.Client{Timeout: 10 * time.Second},
		snapshotAge: 5 * time.Second,
	}
}

// RecordStaleSkip logs an audit record when an inbound SMS exceeds AUTOMATION_MAX_SMS_AGE.
func (e *Engine) RecordStaleSkip(_ context.Context, msg sms.Message) {
	_ = e.store.InsertAudit(AuditEntry{
		SMSID:      msg.ID,
		RuleID:     "",
		RuleName:   "stale_cutoff",
		ActionType: "rule_evaluation",
		Status:     "skipped_stale",
		ErrorCode:  "skipped_stale",
	})
	if e.logger != nil {
		e.logger.Info("skipped stale inbound sms", "sms_id", msg.ID, "slot", msg.Slot, "status", "skipped_stale")
	}
}

// EvaluateInbound runs all enabled rules in priority order once for a newly arrived non-stale SMS.
func (e *Engine) EvaluateInbound(ctx context.Context, msg sms.Message) {
	if msg.AutomationEvaluated {
		return
	}
	defer func() {
		_ = e.smsStore.MarkAutomationEvaluated(msg.ID, "")
	}()

	rules, err := e.store.ListRules()
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("failed to load automation rules", "sms_id", msg.ID, "error", err)
		}
		return
	}

	var snap cellular.Snapshot
	var snapOK bool
	refreshSnap := func() {
		if e.cellular == nil {
			snapOK = true
			return
		}
		if fresh, fErr := e.cellular.EnsureFresh(ctx, e.snapshotAge); fErr == nil && fresh != nil && fresh.Available {
			snap = *fresh
			snapOK = true
		} else {
			snap = cellular.Snapshot{}
			snapOK = false
		}
	}
	refreshSnap()

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		ast, diag := dsl.Parse(rule.Expression)
		if diag != nil {
			continue
		}

		// Re-ensure snapshot if missing, stale, or invalidated by a prior rule's switch_sim action
		if e.cellular != nil {
			refreshSnap()
		}

		if e.cellular != nil && !snapOK {
			_ = e.store.InsertAudit(AuditEntry{
				SMSID:      msg.ID,
				RuleID:     rule.ID,
				RuleName:   rule.Name,
				ActionType: "rule_evaluation",
				Status:     "failed",
				ErrorCode:  "cellular_snapshot_unavailable",
			})
			if e.logger != nil {
				e.logger.Warn("automation rule failed: cellular snapshot unavailable", "sms_id", msg.ID, "rule_id", rule.ID, "status", "failed", "error_code", "cellular_snapshot_unavailable")
			}
			if e.broker != nil {
				e.broker.Publish("automation.executed", map[string]any{"rule_id": rule.ID, "sms_id": msg.ID, "status": "failed", "error_code": "cellular_snapshot_unavailable"})
			}
			continue
		}

		evalCtx, ev := buildEvalContext(msg, snap, nil)
		res := dsl.Eval(ast, evalCtx, rule.Expression)
		if !res.Matched {
			if e.logger != nil {
				e.logger.Debug("automation rule did not match", "sms_id", msg.ID, "rule_id", rule.ID, "matched", false)
			}
			continue
		}
		ev.Captures = res.Captures

		if !e.allowRateLimit(rule.ID, rule.RateLimitCount, rule.RateLimitWindowSeconds) {
			_ = e.store.InsertAudit(AuditEntry{
				SMSID:      msg.ID,
				RuleID:     rule.ID,
				RuleName:   rule.Name,
				ActionType: "rate_limit",
				Status:     "rate_limited",
				ErrorCode:  "rate_limited",
			})
			if e.logger != nil {
				e.logger.Warn("automation rule rate limited", "sms_id", msg.ID, "rule_id", rule.ID, "status", "rate_limited")
			}
			if e.broker != nil {
				e.broker.Publish("automation.executed", map[string]any{"rule_id": rule.ID, "sms_id": msg.ID, "status": "rate_limited"})
			}
			if rule.StopOnMatch {
				break
			}
			continue
		}

		for idx, act := range rule.Actions {
			var entry AuditEntry
			if e.cellular != nil && !snap.Available {
				entry = AuditEntry{
					SMSID:       msg.ID,
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					ActionIndex: idx,
					ActionType:  act.Type,
					Status:      "failed",
					ErrorCode:   "cellular_snapshot_unavailable",
				}
			} else {
				entry = e.executeAction(ctx, msg, &snap, rule, idx, act, &ev)
			}
			_ = e.store.InsertAudit(entry)
			if e.logger != nil {
				e.logger.Info("automation action executed",
					"sms_id", msg.ID,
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
			e.broker.Publish("automation.executed", map[string]any{"rule_id": rule.ID, "sms_id": msg.ID})
		}
		if rule.StopOnMatch {
			break
		}
	}
}

func (e *Engine) executeAction(
	ctx context.Context,
	msg sms.Message,
	snap *cellular.Snapshot,
	rule Rule,
	idx int,
	act ActionConfig,
	ev *EventValues,
) AuditEntry {
	start := time.Now()
	base := AuditEntry{
		SMSID:       msg.ID,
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
		if act.SlotMode == "active_data_slot" && (!snap.Available || (snap.CurrentSimSlot != 1 && snap.CurrentSimSlot != 2)) {
			base.Status = "failed"
			base.ErrorCode = "cellular_snapshot_unavailable"
			base.DurationMS = time.Since(start).Milliseconds()
			return base
		}
		slot := resolveSMSSlot(act.SlotMode, msg.Slot, snap.CurrentSimSlot)
		body := RenderPlainTemplate(act.Template, *ev)
		_, sendErr := e.sender.Send(ctx, sms.SendRequest{
			Slot:      slot,
			Recipient: normDest,
			Body:      body,
			Confirmed: true,
		})
		base.DurationMS = time.Since(start).Milliseconds()
		if sendErr != nil {
			base.Status = "failed"
			base.ErrorCode = "send_failed"
			return base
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

		// Invalidate pre-switch snapshot & template context immediately after dispatch so timeout,
		// supersession, or dispatch errors never leave subsequent actions acting on stale slot state.
		*snap = cellular.Snapshot{}
		_, emptyEV := buildEvalContext(msg, *snap, ev.Captures)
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
			_, refreshedEV := buildEvalContext(msg, *snap, ev.Captures)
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
		go func(idx int, credID string) {
			defer wg.Done()
			dc, err := e.creds.GetDecrypted(credID)
			if err != nil || dc.Type != credentials.TypeWebhook || dc.WebhookConfig == nil || dc.WebhookSecret == nil {
				results[idx] = whOutcome{errCode: "invalid_webhook_credential"}
				return
			}
			targetURL := RenderWebhookURL(dc.WebhookSecret.URL, dc.WebhookSecret.Token, ev)
			var bodyReader io.Reader
			if dc.WebhookConfig.Method != http.MethodGet {
				body := RenderWebhookBody(dc.WebhookConfig.BodyTemplate, ev)
				bodyReader = strings.NewReader(body)
			}
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, dc.WebhookConfig.Method, targetURL, bodyReader)
			if err != nil {
				results[idx] = whOutcome{errCode: "invalid_webhook_url"}
				return
			}
			if dc.WebhookConfig.Method != http.MethodGet {
				req.Header.Set("Content-Type", "application/json")
			}
			credentials.ApplyWebhookHeaders(req, dc.WebhookConfig, dc.WebhookSecret)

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

// DryRun simulates expression matching and renders secret-safe action previews without side effects.
func (e *Engine) DryRun(_ context.Context, req DryRunRequest) DryRunResponse {
	ast, diag := dsl.Parse(req.Expression)
	if diag != nil {
		return DryRunResponse{Valid: false, Diagnostic: diag, Captures: []string{}, Trace: []dsl.ClauseTrace{}, ActionPreviews: []DryRunActionPreview{}}
	}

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

	var snap cellular.Snapshot
	if e.cellular != nil {
		snap = e.cellular.CurrentSnapshot(24)
	}

	evalCtx, ev := buildEvalContext(msg, snap, nil)
	res := dsl.Eval(ast, evalCtx, req.Expression)
	ev.Captures = res.Captures

	previews := make([]DryRunActionPreview, 0, len(req.Actions))
	for idx, act := range req.Actions {
		previews = append(previews, e.previewAction(idx, act, msg, snap, ev))
	}

	return DryRunResponse{
		Valid:          true,
		Matched:        res.Matched,
		Captures:       res.Captures,
		Trace:          res.Trace,
		ActionPreviews: previews,
	}
}

func (e *Engine) previewAction(idx int, act ActionConfig, msg sms.Message, snap cellular.Snapshot, ev EventValues) DryRunActionPreview {
	p := DryRunActionPreview{
		ActionIndex: idx,
		ActionType:  act.Type,
		Status:      "ready",
	}
	switch act.Type {
	case "send_sms":
		dest := strings.TrimSpace(RenderPlainTemplate(act.Recipient, ev))
		norm, _, err := sms.ValidateRecipient(dest)
		p.Recipient = dest
		p.Slot = resolveSMSSlot(act.SlotMode, msg.Slot, snap.CurrentSimSlot)
		p.BodyPreview = RenderPlainTemplate(act.Template, ev)
		if err != nil {
			p.Status = "invalid_recipient"
			p.Detail = err.Error()
		} else if isSelfMSISDN(norm, snap) {
			p.Status = "blocked_self_msisdn"
			p.Detail = "destination matches known router SIM MSISDN"
		}

	case "switch_sim":
		target := resolveSwitchTargetSlot(act.SwitchTarget, snap.CurrentSimSlot)
		p.Slot = target
		if !isSlotRegistered(snap, target) {
			p.Status = "skipped_target_unregistered"
			p.Detail = "target SIM slot is empty or unregistered"
		} else {
			p.Detail = "would switch active data to Slot " + itoa(target)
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
			if dc, err := e.creds.GetDecrypted(act.CredentialID); err == nil && dc.SSHConfig != nil {
				p.ShellInterp = dc.SSHConfig.Shell
			}
		}
		p.Detail = "would stream stdin prologue and isolated script"

	case "webhook":
		for _, id := range act.WebhookIDs {
			dc, err := e.creds.GetDecrypted(id)
			if err != nil || dc.Type != credentials.TypeWebhook {
				p.Webhooks = append(p.Webhooks, DryRunWebhookPreview{
					CredentialID: id,
					URLPreview:   "unavailable",
				})
				continue
			}
			headerNames := make([]string, 0, len(dc.WebhookConfig.Headers))
			for k := range dc.WebhookConfig.Headers {
				headerNames = append(headerNames, k)
			}
			sort.Strings(headerNames)
			p.Webhooks = append(p.Webhooks, DryRunWebhookPreview{
				CredentialID:   dc.ID,
				CredentialName: dc.Name,
				Method:         dc.WebhookConfig.Method,
				URLPreview:     dc.SecretMeta.URLPreview,
				HeaderNames:    headerNames,
				BodyPreview:    RenderWebhookBody(dc.WebhookConfig.BodyTemplate, ev),
			})
		}
	}
	return p
}

func (e *Engine) allowRateLimit(ruleID string, maxCount int, windowSec int) bool {
	if maxCount <= 0 {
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

func buildEvalContext(msg sms.Message, snap cellular.Snapshot, captures []string) (dsl.EvalContext, EventValues) {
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

	simName := msg.SimName
	if simName == "" {
		for _, sl := range snap.Slots {
			if sl.Slot == msg.Slot && sl.FriendlyName != "" {
				simName = sl.FriendlyName
				break
			}
		}
	}

	ctx := dsl.EvalContext{
		SMSBody:                 msg.Body,
		SMSSender:               msg.Sender,
		SMSSenderTOA:            msg.SenderTOA,
		SMSSlot:                 msg.Slot,
		SMSSimName:              simName,
		SMSLength:               utf8.RuneCountInString(msg.Body),
		CellularActiveSlot:      activeSlot,
		CellularFailoverEnabled: failoverEnabled,
		CellularRAT:             rat,
	}
	ev := EventValues{
		SMSID:              msg.ID,
		SMSSlot:            msg.Slot,
		SMSSimName:         simName,
		SMSSender:          msg.Sender,
		SMSSenderTOA:       msg.SenderTOA,
		SMSBody:            msg.Body,
		SMSTimestamp:       msg.RouterTimestamp,
		CellularActiveSlot: activeSlot,
		CellularRAT:        rat,
		Captures:           captures,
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

func itoa(v int) string {
	if v == 1 {
		return "1"
	}
	if v == 2 {
		return "2"
	}
	return "0"
}
