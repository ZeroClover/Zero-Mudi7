package monitors

import (
	"errors"
	"net/http"

	"zero-mudi7/dashboard/internal/common"
)

// Handler exposes HTTP REST endpoints for Network Monitors under /api/automation/monitors.
type Handler struct {
	store *Store
	mgr   *Manager
}

// NewHandler creates a monitors HTTP handler.
func NewHandler(store *Store, mgr *Manager) *Handler {
	return &Handler{store: store, mgr: mgr}
}

// Register mounts Network Monitor routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/automation/monitors", h.handleList)
	apiMux.HandleFunc("POST /api/automation/monitors", h.handleCreate)
	apiMux.HandleFunc("POST /api/automation/monitors/test", h.handleTestDraft)
	apiMux.HandleFunc("PUT /api/automation/monitors/{id}", h.handleUpdate)
	apiMux.HandleFunc("POST /api/automation/monitors/{id}/duplicate", h.handleDuplicate)
	apiMux.HandleFunc("DELETE /api/automation/monitors/{id}", h.handleDelete)
	apiMux.HandleFunc("POST /api/automation/monitors/{id}/test", h.handleTestSaved)
}

func (h *Handler) handleList(w http.ResponseWriter, _ *http.Request) {
	views, err := h.mgr.ListViews()
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"monitors": views})
}

func (h *Handler) writeSavedView(w http.ResponseWriter, status int, action string, mon *Monitor) {
	h.mgr.PublishMonitorUpdated(action, mon.ID)
	if view, err := h.mgr.GetView(mon.ID); err == nil {
		common.WriteJSON(w, status, view)
		return
	}
	common.WriteJSON(w, status, mon)
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Create(req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeSavedView(w, http.StatusCreated, "created", mon)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Update(r.PathValue("id"), req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeSavedView(w, http.StatusOK, "updated", mon)
}

func (h *Handler) handleDuplicate(w http.ResponseWriter, r *http.Request) {
	var req DuplicateRequest
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Duplicate(r.PathValue("id"), req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeSavedView(w, http.StatusCreated, "created", mon)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.store.Delete(id); err != nil {
		h.writeError(w, err)
		return
	}
	h.mgr.PublishMonitorUpdated("deleted", id)
	common.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleTestSaved(w http.ResponseWriter, r *http.Request) {
	res, err := h.mgr.TestSaved(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeError(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTestDraft(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := common.DecodeJSON(w, r, &req, 256*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	res, err := h.mgr.TestDraft(r.Context(), req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var valErr *ValidationError
	var confErr *ConflictError
	switch {
	case errors.Is(err, ErrNotFound):
		common.WriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.As(err, &valErr):
		common.WriteJSONError(w, http.StatusBadRequest, valErr.Message)
	case errors.As(err, &confErr):
		usedBy := confErr.UsedBy
		if usedBy == nil {
			usedBy = []Reference{}
		}
		common.WriteJSON(w, http.StatusConflict, map[string]any{
			"error":   confErr.Message,
			"used_by": usedBy,
		})
	default:
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
	}
}
