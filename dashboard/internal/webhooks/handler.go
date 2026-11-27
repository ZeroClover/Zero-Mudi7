package webhooks

import (
	"encoding/json"
	"errors"
	"net/http"

	"zero-mudi7/dashboard/internal/redact"
)

// Handler exposes authenticated REST endpoints under /api/automation/webhooks/*
// and the external Bearer-authenticated receiver /api/webhooks/inbound/{rule_id}.
type Handler struct {
	svc      *Service
	redactor *redact.Redactor
}

// NewHandler creates a Webhooks HTTP Handler.
func NewHandler(svc *Service, redactor *redact.Redactor) *Handler {
	return &Handler{svc: svc, redactor: redactor}
}

// Register mounts authenticated management routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	// Outbound Webhooks
	apiMux.HandleFunc("GET /api/automation/webhooks/outbound", h.handleListOutbound)
	apiMux.HandleFunc("POST /api/automation/webhooks/outbound", h.handleCreateOutbound)
	apiMux.HandleFunc("GET /api/automation/webhooks/outbound/{id}", h.handleGetOutbound)
	apiMux.HandleFunc("PUT /api/automation/webhooks/outbound/{id}", h.handleUpdateOutbound)
	apiMux.HandleFunc("DELETE /api/automation/webhooks/outbound/{id}", h.handleDeleteOutbound)
	apiMux.HandleFunc("POST /api/automation/webhooks/outbound/{id}/test", h.handleTestOutbound)

	// Inbound Webhooks
	apiMux.HandleFunc("GET /api/automation/webhooks/inbound", h.handleListInbound)
	apiMux.HandleFunc("POST /api/automation/webhooks/inbound", h.handleCreateInbound)
	apiMux.HandleFunc("GET /api/automation/webhooks/inbound/{id}", h.handleGetInbound)
	apiMux.HandleFunc("PUT /api/automation/webhooks/inbound/{id}", h.handleUpdateInbound)
	apiMux.HandleFunc("GET /api/automation/webhooks/inbound/{id}/token", h.handleRevealInboundToken)
	apiMux.HandleFunc("POST /api/automation/webhooks/inbound/{id}/rotate", h.handleRotateInboundToken)
	apiMux.HandleFunc("DELETE /api/automation/webhooks/inbound/{id}", h.handleDeleteInbound)
}

// HandleInboundTrigger delegates to Service.HandleInboundTrigger for root mux mounting.
func (h *Handler) HandleInboundTrigger(w http.ResponseWriter, r *http.Request) {
	h.svc.HandleInboundTrigger(w, r)
}

func (h *Handler) handleListOutbound(w http.ResponseWriter, _ *http.Request) {
	items, err := h.svc.ListOutbound()
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": items})
}

func (h *Handler) handleGetOutbound(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.GetOutbound(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (h *Handler) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	var req OutboundSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	created, err := h.svc.CreateOutbound(req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	var req OutboundSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	updated, err := h.svc.UpdateOutbound(r.PathValue("id"), req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteOutbound(r.PathValue("id")); err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.TestOutbound(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleListInbound(w http.ResponseWriter, _ *http.Request) {
	items, err := h.svc.ListInbound()
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": items})
}

func (h *Handler) handleGetInbound(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.GetInbound(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (h *Handler) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var req InboundSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	created, err := h.svc.CreateInbound(req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	var req InboundSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	updated, err := h.svc.UpdateInbound(r.PathValue("id"), req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleRevealInboundToken(w http.ResponseWriter, r *http.Request) {
	tok, err := h.svc.RevealInboundToken(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (h *Handler) handleRotateInboundToken(w http.ResponseWriter, r *http.Request) {
	tok, err := h.svc.RotateInboundToken(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (h *Handler) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteInbound(r.PathValue("id")); err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) writeSvcError(w http.ResponseWriter, err error) {
	var conflictErr *ConflictError
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrValidation):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.As(err, &conflictErr):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   conflictErr.Error(),
			"used_by": conflictErr.UsedBy,
		})
	default:
		msg := err.Error()
		if h.redactor != nil {
			msg = h.redactor.ScrubString(msg)
		}
		writeJSONError(w, http.StatusInternalServerError, msg)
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
