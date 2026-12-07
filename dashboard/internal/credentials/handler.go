package credentials

import (
	"errors"
	"net/http"

	"zero-mudi7/dashboard/internal/common"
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
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.Get(r.PathValue("id"))
	h.writeResult(w, http.StatusOK, item, err)
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	created, err := h.svc.Create(req)
	h.writeResult(w, http.StatusCreated, created, err)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	updated, err := h.svc.Update(r.PathValue("id"), req)
	h.writeResult(w, http.StatusOK, updated, err)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	h.writeResult(w, http.StatusOK, map[string]any{"ok": true}, h.svc.Delete(r.PathValue("id")))
}

func (h *Handler) handleResetHostKey(w http.ResponseWriter, r *http.Request) {
	updated, err := h.svc.ResetHostKey(r.PathValue("id"))
	h.writeResult(w, http.StatusOK, updated, err)
}

func (h *Handler) handleTest(w http.ResponseWriter, r *http.Request) {
	res, err := TestCredential(r.Context(), h.svc, h.redactor, r.PathValue("id"))
	h.writeResult(w, http.StatusOK, res, err)
}

func (h *Handler) writeResult(w http.ResponseWriter, status int, payload any, err error) {
	if err != nil {
		h.writeSvcError(w, err)
		return
	}
	common.WriteJSON(w, status, payload)
}

func (h *Handler) writeSvcError(w http.ResponseWriter, err error) {
	var conflictErr *ConflictError
	switch {
	case errors.Is(err, ErrNotFound):
		common.WriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrValidation):
		common.WriteJSONError(w, http.StatusBadRequest, err.Error())
	case errors.As(err, &conflictErr):
		common.WriteJSON(w, http.StatusConflict, map[string]any{
			"error":   conflictErr.Error(),
			"used_by": conflictErr.UsedBy,
		})
	default:
		common.WriteJSONError(w, http.StatusInternalServerError, h.redactor.ScrubString(err.Error()))
	}
}
