package cellular

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"zero-mudi7/dashboard/internal/common"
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
	apiMux.HandleFunc("POST /api/cellular/reconnect", h.handleReconnectData)
	apiMux.HandleFunc("POST /api/cellular/slot-type", h.handleSlotType)
}

func (h *Handler) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	gnbBits := 24
	if raw := r.URL.Query().Get("gnb_bits"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 22 && parsed <= 32 {
			gnbBits = parsed
		}
	}
	common.WriteJSON(w, http.StatusOK, h.collector.CurrentSnapshot(gnbBits))
}

func (h *Handler) handleRefresh(w http.ResponseWriter, r *http.Request) {
	snap, err := h.collector.PollFast(r.Context())
	if err != nil {
		common.WriteJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	var wg sync.WaitGroup
	if h.collector.scheduler != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.collector.scheduler.TriggerSlowCoalesced(r.Context(), func(sctx context.Context) error {
				_, err := h.collector.PollSlowQoS(sctx)
				return err
			})
		}()
	}
	if snap != nil && snap.Failover != nil && snap.Failover.ESim2Enable {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.collector.RefreshESIM(r.Context())
		}()
	}
	wg.Wait()
	common.WriteJSON(w, http.StatusOK, h.collector.CurrentSnapshot(24))
}

func (h *Handler) handleSwitchSIM(w http.ResponseWriter, r *http.Request) {
	var req SwitchSIMRequest
	if err := common.DecodeJSON(w, r, &req, 16*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.collector.SwitchDataSIM(r.Context(), req); err != nil {
		if errors.Is(err, ErrTransitionInProgress) {
			common.WriteJSONError(w, http.StatusConflict, err.Error())
			return
		}
		common.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"target_slot": req.TargetSlot,
		"state":       "reconnecting_after_switch",
	})
}

func (h *Handler) handleReconnectData(w http.ResponseWriter, r *http.Request) {
	var req ReconnectDataRequest
	if err := common.DecodeJSON(w, r, &req, 16*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	slot, err := h.collector.ReconnectData(r.Context(), req)
	if err != nil {
		if errors.Is(err, ErrSlotNotActive) || errors.Is(err, ErrTransitionInProgress) {
			common.WriteJSONError(w, http.StatusConflict, err.Error())
			return
		}
		common.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"target_slot": slot,
		"state":       "reconnecting_after_switch",
	})
}

func (h *Handler) handleSlotType(w http.ResponseWriter, r *http.Request) {
	var req SlotTypeRequest
	if err := common.DecodeJSON(w, r, &req, 16*1024); err != nil {
		common.WriteJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.collector.SetSlotType(r.Context(), req); err != nil {
		if errors.Is(err, ErrTransitionInProgress) {
			common.WriteJSONError(w, http.StatusConflict, err.Error())
			return
		}
		common.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	common.WriteJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"slot":        req.Slot,
		"target_type": req.Type,
		"state":       "reconnecting_after_switch",
	})
}
