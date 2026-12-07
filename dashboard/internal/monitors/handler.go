package monitors

import (
	"encoding/json"
	"errors"
	"net/http"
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitors": views})
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Create(req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.mgr.PublishMonitorUpdated("created", mon.ID)
	view, err := h.mgr.GetView(mon.ID)
	if err != nil {
		writeJSON(w, http.StatusCreated, mon)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req SaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Update(id, req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.mgr.PublishMonitorUpdated("updated", mon.ID)
	view, err := h.mgr.GetView(mon.ID)
	if err != nil {
		writeJSON(w, http.StatusOK, mon)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (h *Handler) handleDuplicate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req DuplicateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	mon, err := h.store.Duplicate(id, req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.mgr.PublishMonitorUpdated("created", mon.ID)
	view, err := h.mgr.GetView(mon.ID)
	if err != nil {
		writeJSON(w, http.StatusCreated, mon)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.store.Delete(id); err != nil {
		h.writeError(w, err)
		return
	}
	h.mgr.PublishMonitorUpdated("deleted", id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleTestSaved(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := h.mgr.TestSaved(r.Context(), id)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTestDraft(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	res, err := h.mgr.TestDraft(r.Context(), req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var valErr *ValidationError
	var confErr *ConflictError
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.As(err, &valErr):
		writeJSONError(w, http.StatusBadRequest, valErr.Message)
	case errors.As(err, &confErr):
		usedBy := confErr.UsedBy
		if usedBy == nil {
			usedBy = []Reference{}
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   confErr.Message,
			"used_by": usedBy,
		})
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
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
