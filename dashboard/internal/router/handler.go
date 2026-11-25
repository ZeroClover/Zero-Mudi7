package router

import (
	"encoding/json"
	"errors"
	"net/http"

	"zero-mudi7/dashboard/internal/credentials"
)

// Handler exposes HTTP REST endpoints for multi-path router configuration and inbound webhooks.
type Handler struct {
	connector *Connector
	webhook   *InboundWebhook
}

// NewHandler creates a Router Handler.
func NewHandler(connector *Connector, webhook *InboundWebhook) *Handler {
	return &Handler{connector: connector, webhook: webhook}
}

// Register mounts protected router management endpoints onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/router/status", h.handleStatus)
	apiMux.HandleFunc("PUT /api/router/endpoints", h.handleSetEndpoints)
	apiMux.HandleFunc("POST /api/router/probe", h.handleProbe)
	apiMux.HandleFunc("GET /api/router/webhook", h.handleGetWebhook)
	apiMux.HandleFunc("POST /api/router/webhook/rotate", h.handleRotateWebhook)
	apiMux.HandleFunc("POST /api/router/webhook/hook-script", h.handleHookScript)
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
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": h.webhook.Secret(),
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

func (h *Handler) handleHookScript(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs []string `json:"urls"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	artifacts := GenerateHookArtifacts(req.URLs, h.webhook.Secret())
	writeJSON(w, http.StatusOK, artifacts)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
