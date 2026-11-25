package credentials

import (
	"encoding/json"
	"errors"
	"net/http"

	"zero-mudi7/dashboard/internal/redact"
)

// Handler exposes HTTP REST endpoints for /api/credentials.
type Handler struct {
	svc      *Service
	redactor *redact.Redactor
}

// NewHandler creates a Credential Vault HTTP Handler.
func NewHandler(svc *Service, redactor *redact.Redactor) *Handler {
	return &Handler{svc: svc, redactor: redactor}
}

// Register mounts credential routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/credentials", h.handleList)
	apiMux.HandleFunc("POST /api/credentials", h.handleCreate)
	apiMux.HandleFunc("GET /api/credentials/{id}", h.handleGet)
	apiMux.HandleFunc("PUT /api/credentials/{id}", h.handleUpdate)
	apiMux.HandleFunc("DELETE /api/credentials/{id}", h.handleDelete)
	apiMux.HandleFunc("POST /api/credentials/{id}/reset-host-key", h.handleResetHostKey)
	apiMux.HandleFunc("POST /api/credentials/{id}/test", h.handleTest)
}

func (h *Handler) handleList(w http.ResponseWriter, _ *http.Request) {
	items, err := h.svc.List()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.Get(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	created, err := h.svc.Create(req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	updated, err := h.svc.Update(r.PathValue("id"), req)
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.Delete(r.PathValue("id")); err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleResetHostKey(w http.ResponseWriter, r *http.Request) {
	updated, err := h.svc.ResetHostKey(r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleTest(w http.ResponseWriter, r *http.Request) {
	res, err := TestCredential(r.Context(), h.svc, h.redactor, r.PathValue("id"))
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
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
		writeJSONError(w, http.StatusInternalServerError, h.redactor.ScrubString(err.Error()))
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
