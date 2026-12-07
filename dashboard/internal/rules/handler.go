package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/rules/dsl"
	"zero-mudi7/dashboard/internal/webhooks"
)

// Handler exposes HTTP REST endpoints for Automation Overview, rules, DSL parsing/DNF sync,
// cron validation, dry-run, and filterable audit logs.
type Handler struct {
	store     *Store
	engine    *Engine
	webhooks  *webhooks.Service
	monitors  MonitorLookup
	cronSched *CronScheduler
	refMu     *sync.Mutex
}

// NewHandler creates a rules Handler.
func NewHandler(store *Store, engine *Engine, whSvc *webhooks.Service, cronSched *CronScheduler) *Handler {
	return &Handler{
		store:     store,
		engine:    engine,
		webhooks:  whSvc,
		cronSched: cronSched,
		refMu:     &sync.Mutex{},
	}
}

// SetMonitorLookup attaches a read-only Network Monitor lookup for rule validation and Overview counts.
func (h *Handler) SetMonitorLookup(lookup MonitorLookup) {
	h.monitors = lookup
}

// SetMutationLock injects a shared mutex used to serialize rule validation/saves with
// concurrent webhook/credential deletions and rule_id renames.
func (h *Handler) SetMutationLock(mu *sync.Mutex) {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	h.refMu = mu
}

// Register mounts automation routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/automation/overview", h.handleOverview)
	apiMux.HandleFunc("GET /api/rules", h.handleList)
	apiMux.HandleFunc("POST /api/rules", h.handleCreate)
	apiMux.HandleFunc("PUT /api/rules/{id}", h.handleUpdate)
	apiMux.HandleFunc("DELETE /api/rules/{id}", h.handleDelete)
	apiMux.HandleFunc("PUT /api/rules/reorder", h.handleReorder)
	apiMux.HandleFunc("POST /api/rules/parse", h.handleParse)
	apiMux.HandleFunc("POST /api/rules/cron/validate", h.handleCronValidate)
	apiMux.HandleFunc("POST /api/rules/dry-run", h.handleDryRun)
	apiMux.HandleFunc("GET /api/rules/audit", h.handleAudit)
}

type ruleSavePayload struct {
	Name                   string         `json:"name"`
	Enabled                bool           `json:"enabled"`
	Priority               int            `json:"priority"`
	Kind                   string         `json:"kind"`
	TriggerSource          string         `json:"trigger_source"`
	InboundWebhookID       string         `json:"inbound_webhook_id"`
	NetworkMonitorID       string         `json:"network_monitor_id"`
	SchedulePreset         string         `json:"schedule_preset"`
	CronExpression         string         `json:"cron_expression"`
	Expression             string         `json:"expression"`
	StopOnMatch            bool           `json:"stop_on_match"`
	RateLimitCount         *int           `json:"rate_limit_count"`
	RateLimitWindowSeconds int            `json:"rate_limit_window_seconds"`
	Actions                []ActionConfig `json:"actions"`
}

func (p ruleSavePayload) toRule() Rule {
	r := Rule{
		Name:                   p.Name,
		Enabled:                p.Enabled,
		Priority:               p.Priority,
		Kind:                   p.Kind,
		TriggerSource:          p.TriggerSource,
		InboundWebhookID:       p.InboundWebhookID,
		NetworkMonitorID:       p.NetworkMonitorID,
		SchedulePreset:         p.SchedulePreset,
		CronExpression:         p.CronExpression,
		Expression:             p.Expression,
		StopOnMatch:            p.StopOnMatch,
		RateLimitWindowSeconds: p.RateLimitWindowSeconds,
		Actions:                p.Actions,
	}
	if p.RateLimitCount != nil {
		r.RateLimitCount = *p.RateLimitCount
		r.RateLimitCountSet = true
	}
	return r
}

func (h *Handler) handleOverview(w http.ResponseWriter, _ *http.Request) {
	totalRules, enabledCount, triggeredCount, scheduledCount, err := h.store.OverviewRuleCounts()
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var outboundCount, inboundCount, inboundEnabled int
	if h.webhooks != nil {
		if o, in, inEn, wErr := h.webhooks.OverviewCounts(); wErr == nil {
			outboundCount, inboundCount, inboundEnabled = o, in, inEn
		}
	}

	execStats, err := h.store.ExecutionStatsSince(time.Now().UTC().Add(-24 * time.Hour))
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	recentAudit, err := h.store.ListAuditLogsFiltered(AuditFilter{Limit: 10})
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	monCounts := monitors.OverviewCounts{}
	if h.monitors != nil {
		monCounts = h.monitors.OverviewCounts()
	}

	common.WriteJSON(w, http.StatusOK, map[string]any{
		"rules": map[string]int{
			"total":     totalRules,
			"enabled":   enabledCount,
			"triggered": triggeredCount,
			"scheduled": scheduledCount,
		},
		"monitors": monCounts,
		"webhooks": map[string]int{
			"outbound":        outboundCount,
			"inbound":         inboundCount,
			"inbound_enabled": inboundEnabled,
		},
		"executions_24h": execStats,
		"recent_audit":   recentAudit,
	})
}

func (h *Handler) handleList(w http.ResponseWriter, _ *http.Request) {
	items, err := h.store.ListRules()
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"rules": items})
}

func (h *Handler) validateRuleCredentials(req Rule) error {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	triggerSource := strings.ToLower(strings.TrimSpace(req.TriggerSource))
	if kind == "" || kind == dsl.KindTrigger {
		if triggerSource == dsl.TriggerSourceInboundWebhook && strings.TrimSpace(req.InboundWebhookID) != "" {
			if h.webhooks != nil {
				if exists, err := h.webhooks.InboundExists(strings.TrimSpace(req.InboundWebhookID)); err != nil || !exists {
					return &RuleValidationError{Message: fmt.Sprintf("inbound_webhook_id %q not found", req.InboundWebhookID)}
				}
			}
		}
		if triggerSource == dsl.TriggerSourceNetworkMonitor && strings.TrimSpace(req.NetworkMonitorID) != "" {
			if h.monitors != nil {
				if _, _, err := h.monitors.GetMonitorMeta(strings.TrimSpace(req.NetworkMonitorID)); err != nil {
					return &RuleValidationError{Message: "selected Network Monitor does not exist"}
				}
			}
		}
	}

	for i, a := range req.Actions {
		switch a.Type {
		case "exec_shell":
			if a.Target == TargetExternalSSH && a.CredentialID != "" && h.engine != nil && h.engine.creds != nil {
				name, cType, err := h.engine.creds.GetTypeAndName(a.CredentialID)
				if err != nil {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): credential %q not found", i+1, a.CredentialID)}
				}
				if cType != credentials.TypeSSH {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): credential %q must be of type ssh (got %s)", i+1, name, cType)}
				}
			}
		case "webhook":
			if h.webhooks != nil {
				for _, id := range a.WebhookIDs {
					if exists, err := h.webhooks.OutboundExists(id); err != nil || !exists {
						return &RuleValidationError{Message: fmt.Sprintf("action %d (webhook): outbound webhook %q not found", i+1, id)}
					}
				}
			}
		}
	}
	return nil
}

func (h *Handler) outboundRuleIDSet() (map[string]struct{}, bool, error) {
	if h.webhooks == nil {
		return nil, true, nil
	}
	ids, err := h.webhooks.ListOutboundRuleIDs()
	if err != nil {
		return nil, false, err
	}
	return ids, false, nil
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	h.handleSave(w, r, "", http.StatusCreated)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	h.handleSave(w, r, r.PathValue("id"), http.StatusOK)
}

func (h *Handler) handleSave(w http.ResponseWriter, r *http.Request, id string, status int) {
	var payload ruleSavePayload
	if err := common.DecodeJSON(w, r, &payload, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	req := payload.toRule()

	h.refMu.Lock()
	if err := h.validateRuleCredentials(req); err != nil {
		h.refMu.Unlock()
		h.writeRuleError(w, err)
		return
	}
	outboundIDs, skipLookup, err := h.outboundRuleIDSet()
	if err != nil {
		h.refMu.Unlock()
		common.WriteJSONError(w, http.StatusInternalServerError, "failed to load outbound webhook IDs")
		return
	}
	saved, err := h.store.SaveRuleWithOutboundIDs(id, req, outboundIDs, skipLookup)
	h.refMu.Unlock()
	if err != nil {
		h.writeRuleError(w, err)
		return
	}
	if h.cronSched != nil {
		h.cronSched.Reload()
	}
	common.WriteJSON(w, status, saved)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	h.refMu.Lock()
	err := h.store.DeleteRule(r.PathValue("id"))
	h.refMu.Unlock()
	if err != nil {
		h.writeRuleError(w, err)
		return
	}
	if h.cronSched != nil {
		h.cronSched.Reload()
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleReorder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RuleIDs []string `json:"rule_ids"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.store.ReorderRules(req.RuleIDs); err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	items, _ := h.store.ListRules()
	common.WriteJSON(w, http.StatusOK, map[string]any{"rules": items})
}

func (h *Handler) handleParse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind          string        `json:"kind"`
		TriggerSource string        `json:"trigger_source"`
		Expression    string        `json:"expression"`
		DNF           *dsl.DNFModel `json:"dnf"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	outboundIDs, skipLookup, err := h.outboundRuleIDSet()
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, "failed to load outbound webhook IDs")
		return
	}
	pctx := dsl.ParseContext{
		Kind:                 strings.ToLower(strings.TrimSpace(req.Kind)),
		TriggerSource:        strings.ToLower(strings.TrimSpace(req.TriggerSource)),
		OutboundRuleIDs:      outboundIDs,
		SkipOutboundIDLookup: skipLookup,
	}

	if req.DNF != nil {
		expr, diag := dsl.FromDNFForContext(*req.DNF, pctx)
		if diag != nil {
			common.WriteJSON(w, http.StatusOK, dsl.ParseResponse{Valid: false, Diagnostic: diag})
			return
		}
		ast, pDiag := dsl.ParseForContext(expr, pctx)
		if pDiag != nil {
			common.WriteJSON(w, http.StatusOK, dsl.ParseResponse{Valid: false, Diagnostic: pDiag})
			return
		}
		dnfOut, isDNF := dsl.ToDNF(ast)
		common.WriteJSON(w, http.StatusOK, dsl.ParseResponse{
			Valid:                true,
			IsDNF:                isDNF,
			NormalizedExpression: expr,
			DNF:                  dnfOut,
		})
		return
	}

	ast, diag := dsl.ParseForContext(req.Expression, pctx)
	if diag != nil {
		common.WriteJSON(w, http.StatusOK, dsl.ParseResponse{Valid: false, Diagnostic: diag})
		return
	}
	dnfModel, isDNF := dsl.ToDNF(ast)
	resp := dsl.ParseResponse{
		Valid:                true,
		IsDNF:                isDNF,
		NormalizedExpression: req.Expression,
		DNF:                  dnfModel,
	}
	if isDNF && dnfModel != nil {
		if norm, d2 := dsl.FromDNFForContext(*dnfModel, pctx); d2 == nil {
			resp.NormalizedExpression = norm
		}
	}
	common.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleCronValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Expression string `json:"expression"`
	}
	if err := common.DecodeJSON(w, r, &req, 16*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	common.WriteJSON(w, http.StatusOK, ValidateAndPreviewCron(req.Expression, time.Now(), 5))
}

func (h *Handler) handleDryRun(w http.ResponseWriter, r *http.Request) {
	var req DryRunRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	common.WriteJSON(w, http.StatusOK, h.engine.DryRun(r.Context(), req))
}

func (h *Handler) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	logs, err := h.store.ListAuditLogsFiltered(AuditFilter{
		Limit:       limit,
		TriggerType: q.Get("trigger_type"),
		Status:      q.Get("status"),
		RuleID:      q.Get("rule_id"),
	})
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (h *Handler) writeRuleError(w http.ResponseWriter, err error) {
	var rvErr *RuleValidationError
	switch {
	case errors.Is(err, ErrRuleNotFound):
		common.WriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.As(err, &rvErr):
		common.WriteJSON(w, http.StatusBadRequest, rvErr)
	default:
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
	}
}
