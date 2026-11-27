package router

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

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
	writeJSON(w, http.StatusOK, h.connector.Status())
}

func (h *Handler) handleSetEndpoints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoints []EndpointInput `json:"endpoints"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	st, err := h.connector.SetEndpoints(r.Context(), req.Endpoints)
	if err != nil {
		switch {
		case errors.Is(err, credentials.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, credentials.ErrValidation):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleProbe(w http.ResponseWriter, r *http.Request) {
	h.connector.ProbeAll(r.Context())
	writeJSON(w, http.StatusOK, h.connector.Status())
}

func (h *Handler) handleGetWebhook(w http.ResponseWriter, _ *http.Request) {
	urls := h.webhook.SavedURLs()
	if urls == nil {
		urls = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": h.webhook.Secret(),
		"urls":   urls,
	})
}

func (h *Handler) handleRotateWebhook(w http.ResponseWriter, _ *http.Request) {
	sec, err := h.webhook.Rotate()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": sec,
	})
}

func (h *Handler) handleWebhookStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), hookOperationTimeout)
	defer cancel()
	st, err := h.hooks.Inspect(ctx)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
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
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hookTimeoutForURLs(len(req.URLs)))
	defer cancel()
	report, err := h.hooks.CheckReachability(ctx, req.URLs)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (h *Handler) handleDeployWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs []string `json:"urls"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hookTimeoutForURLs(len(req.URLs)))
	defer cancel()
	st, err := h.hooks.Deploy(ctx, req.URLs)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleRestoreWebhook(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), hookOperationTimeout)
	defer cancel()
	st, err := h.hooks.Restore(ctx)
	if err != nil {
		h.writeHookError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) writeHookError(w http.ResponseWriter, err error) {
	var valErr *HookValidationError
	var stateErr *HookStateError
	var reachErr *HookReachabilityError
	switch {
	case errors.As(err, &valErr):
		writeJSONError(w, http.StatusBadRequest, valErr.Error())
	case errors.As(err, &stateErr):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  stateErr.Error(),
			"status": stateErr.Status,
		})
	case errors.As(err, &reachErr):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":        reachErr.Error(),
			"reachability": reachErr.Reachability,
			"status":       reachErr.Status,
		})
	default:
		writeJSONError(w, http.StatusBadGateway, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
