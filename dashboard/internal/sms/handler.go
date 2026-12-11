package sms

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zero-mudi7/dashboard/internal/common"
)

// Handler exposes HTTP REST endpoints for dual-slot SMS listing, reading, sending, and deletion.
type Handler struct {
	store  *Store
	syncer *Syncer
	sender *Sender
}

// NewHandler creates an SMS Center HTTP Handler.
func NewHandler(store *Store, syncer *Syncer, sender *Sender) *Handler {
	return &Handler{store: store, syncer: syncer, sender: sender}
}

// Register mounts SMS routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/sms", h.handleList)
	apiMux.HandleFunc("POST /api/sms/sync", h.handleSync)
	apiMux.HandleFunc("POST /api/sms/send", h.handleSend)
	apiMux.HandleFunc("PATCH /api/sms/read", h.handleMarkReadBatch)
	apiMux.HandleFunc("PATCH /api/sms/{id}/read", h.handleMarkRead)
	apiMux.HandleFunc("DELETE /api/sms/{id}", h.handleDelete)
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	slot, _ := strconv.Atoi(q.Get("slot"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	items, err := h.store.List(ListFilter{
		Slot:      slot,
		Direction: q.Get("direction"),
		Unread:    q.Get("unread") == "true",
		Query:     q.Get("q"),
		Limit:     limit + 1,
		Offset:    offset,
	})
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{
		"messages": items,
		"has_more": hasMore,
		"offset":   offset,
		"limit":    limit,
	})
}

func (h *Handler) handleSync(w http.ResponseWriter, r *http.Request) {
	if err := h.syncer.SyncManual(r.Context()); err != nil {
		common.WriteJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleSend(w http.ResponseWriter, r *http.Request) {
	var req SendRequest
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	msg, err := h.sender.Send(r.Context(), req)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrInvalidRecipient) {
			status = http.StatusBadRequest
		}
		common.WriteJSONError(w, status, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusCreated, msg)
}

func (h *Handler) handleMarkReadBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs    []string `json:"ids"`
		IsRead bool     `json:"is_read"`
	}
	if err := common.DecodeJSON(w, r, &req, 64*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > 500 {
		common.WriteJSONError(w, http.StatusBadRequest, "ids must contain between 1 and 500 message IDs")
		return
	}
	updated, err := h.store.MarkReadBatch(req.IDs, req.IsRead)
	if err != nil {
		common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"messages": updated})
}

func (h *Handler) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IsRead bool `json:"is_read"`
	}
	if err := common.DecodeJSON(w, r, &req, 4096); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	msg, err := h.store.MarkRead(r.PathValue("id"), req.IsRead)
	if err != nil {
		h.writeNotFoundOr500(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, msg)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	deleteSpool := r.URL.Query().Get("delete_spool") == "true"
	id := r.PathValue("id")
	msg, err := h.store.Get(id)
	if err != nil {
		h.writeNotFoundOr500(w, err)
		return
	}
	if msg.DeletedAt != "" {
		common.WriteJSONError(w, http.StatusNotFound, ErrNotFound.Error())
		return
	}
	deletedSpool := false
	if deleteSpool && h.syncer != nil && !isLegacyGhostMessage(msg) {
		shared, sharedErr := h.store.HasOtherActiveWithBasename(id, msg.Direction, msg.SpoolBasename)
		if sharedErr != nil {
			common.WriteJSONError(w, http.StatusInternalServerError, sharedErr.Error())
			return
		}
		if !shared {
			var spoolErr error
			deletedSpool, spoolErr = h.syncer.DeleteFromRouterSpool(r.Context(), msg.SpoolDir, msg.SpoolBasename)
			if spoolErr != nil {
				common.WriteJSON(w, http.StatusBadGateway, map[string]any{
					"error":         spoolErr.Error(),
					"deleted_spool": false,
				})
				return
			}
		}
	}
	if _, err := h.store.SoftDelete(id); err != nil {
		h.writeNotFoundOr500(w, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted_spool": deletedSpool})
}

func (h *Handler) writeNotFoundOr500(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		common.WriteJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	common.WriteJSONError(w, http.StatusInternalServerError, err.Error())
}

// isLegacyGhostMessage identifies pre-fix inbound ghost rows with both empty sender and empty
// body; such rows must never trigger physical spool removal on the router.
func isLegacyGhostMessage(m *Message) bool {
	return m.Direction == "inbound" && strings.TrimSpace(m.Sender) == "" && strings.TrimSpace(m.Body) == ""
}
