package router

import (
	"context"
	"errors"
	"net/http"
	"time"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/redact"
)

const hookOperationTimeout = 15 * time.Second

// Handler exposes HTTP REST endpoints for multi-path router configuration and inbound webhooks.
type Handler struct {
	connector *Connector
	webhook   *InboundWebhook
	hooks     *HookManager
}

// NewHandler creates a Router Handler.
func NewHandler(connector *Connector, webhook *InboundWebhook) *Handler {
	var red *redact.Redactor
	if connector != nil {
		red = connector.redactor
	}
	return &Handler{
		connector: connector,
		webhook:   webhook,
		hooks:     NewHookManager(connector, webhook, red),
	}
}

// Register mounts protected router management endpoints onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/router/status", h.handleStatus)
	apiMux.HandleFunc("PUT /api/router/endpoints", h.handleSetEndpoints)
	apiMux.HandleFunc("POST /api/router/probe", h.handleProbe)
	apiMux.HandleFunc("GET /api/router/webhook", h.handleGetWebhook)
	apiMux.HandleFunc("POST /api/router/webhook/rotate", h.handleRotateWebhook)
	apiMux.HandleFunc("GET /api/router/webhook/status", h.handleWebhookStatus)
	apiMux.HandleFunc("POST /api/router/webhook/check", h.handleCheckWebhook)
	apiMux.HandleFunc("POST /api/router/webhook/deploy", h.handleDeployWebhook)
	apiMux.HandleFunc("POST /api/router/webhook/restore", h.handleRestoreWebhook)
}

func (h *Handler) handleStatus(w http.ResponseWriter, _ *http.Request) {
	common.WriteJSON(w, http.StatusOK, h.connector.Status())
}

func (h *Handler) handleSetEndpoints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoints []EndpointInput `json:"endpoints"`
	}
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	st, err := h.connector.SetEndpoints(r.Context(), req.Endpoints)
	if err != nil {
		switch {
		case errors.Is(err, credentials.ErrNotFound):
			common.WriteJSONError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, credentials.ErrValidation):
			common.WriteJSONError(w, http.StatusBadRequest, err.Error())
		default:
			common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	common.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) handleProbe(w http.ResponseWriter, r *http.Request) {
	h.connector.ProbeAll(r.Context())
	common.WriteJSON(w, http.StatusOK, h.connector.Status())
}

func (h *Handler) handleGetWebhook(w http.ResponseWriter, _ *http.Request) {
	urls := h.webhook.SavedURLs()
	if urls == nil {
		urls = []string{}
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{
		"secret": h.webhook.Secret(),
		"urls":   urls,
	})
}

func (h *Handler) handleRotateWebhook(w http.ResponseWriter, _ *http.Request) {
	sec, err := h.webhook.Rotate()
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"secret": sec})
}

func (h *Handler) handleWebhookStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), hookOperationTimeout)
	defer cancel()
	st, err := h.hooks.Inspect(ctx)
	if err != nil {
		common.WriteJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, st)
}

func hookTimeoutForURLs(urlCount int) time.Duration {
	if urlCount <= 0 {
		return hookOperationTimeout
	}
	d := hookOperationTimeout + time.Duration(urlCount)*6*time.Second
	if d > 60*time.Second {
		return 60 * time.Second
	}
	return d
}

func (h *Handler) handleCheckWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs []string `json:"urls"`
	}
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hookTimeoutForURLs(len(req.URLs)))
	defer cancel()
	report, err := h.hooks.CheckReachability(ctx, req.URLs)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, report)
}

func (h *Handler) handleDeployWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs []string `json:"urls"`
	}
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hookTimeoutForURLs(len(req.URLs)))
	defer cancel()
	st, err := h.hooks.Deploy(ctx, req.URLs)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) handleRestoreWebhook(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), hookOperationTimeout)
	defer cancel()
	st, err := h.hooks.Restore(ctx)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) writeHookError(w http.ResponseWriter, err error) {
	var valErr *HookValidationError
	var stateErr *HookStateError
	var reachErr *HookReachabilityError
	switch {
	case errors.As(err, &valErr):
		common.WriteJSONError(w, http.StatusBadRequest, valErr.Error())
	case errors.As(err, &stateErr):
		common.WriteJSON(w, http.StatusConflict, map[string]any{
			"error":  stateErr.Error(),
			"status": stateErr.Status,
		})
	case errors.As(err, &reachErr):
		common.WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":        reachErr.Error(),
			"reachability": reachErr.Reachability,
			"status":       reachErr.Status,
		})
	default:
		common.WriteJSONError(w, http.StatusBadGateway, err.Error())
	}
}
