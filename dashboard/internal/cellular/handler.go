package cellular

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
)

// Handler exposes HTTP REST endpoints for cellular telemetry and confirmation-gated controls.
type Handler struct {
	collector *Collector
}

// NewHandler creates a Cellular HTTP Handler.
func NewHandler(collector *Collector) *Handler {
	return &Handler{collector: collector}
}

// Register mounts cellular routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/cellular/snapshot", h.handleSnapshot)
	apiMux.HandleFunc("POST /api/cellular/refresh", h.handleRefresh)
	apiMux.HandleFunc("POST /api/cellular/switch-sim", h.handleSwitchSIM)
	apiMux.HandleFunc("POST /api/cellular/slot-type", h.handleSlotType)
}

func (h *Handler) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	gnbBits := 24
	if raw := r.URL.Query().Get("gnb_bits"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 22 && parsed <= 32 {
			gnbBits = parsed
		}
	}
	writeJSON(w, http.StatusOK, h.collector.CurrentSnapshot(gnbBits))
}

func (h *Handler) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if _, err := h.collector.PollFast(r.Context()); err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if h.collector.scheduler != nil {
		_ = h.collector.scheduler.TriggerSlowCoalesced(r.Context(), func(sctx context.Context) error {
			_, err := h.collector.PollSlowQoS(sctx)
			return err
		})
	}
	snap := h.collector.CurrentSnapshot(24)
	if snap.Failover != nil && snap.Failover.ESim2Enable {
		_, _ = h.collector.RefreshESIM(r.Context())
	}
	writeJSON(w, http.StatusOK, h.collector.CurrentSnapshot(24))
}

func (h *Handler) handleSwitchSIM(w http.ResponseWriter, r *http.Request) {
	var req SwitchSIMRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.collector.SwitchDataSIM(r.Context(), req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"target_slot": req.TargetSlot,
		"state":       "reconnecting_after_switch",
	})
}

func (h *Handler) handleSlotType(w http.ResponseWriter, r *http.Request) {
	var req SlotTypeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.collector.SetSlotType(r.Context(), req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"slot":        req.Slot,
		"target_type": req.Type,
		"state":       "reconnecting_after_switch",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
