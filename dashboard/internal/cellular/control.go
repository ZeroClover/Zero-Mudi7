package cellular

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/router"
)

// ErrSlotNotActive indicates a reconnect request targeted a SIM slot that is not currently active.
var ErrSlotNotActive = errors.New("requested SIM slot is not the active data slot")

// ErrTransitionInProgress indicates a cellular SIM switch or data reconnect is already running.
var ErrTransitionInProgress = errors.New("cellular transition already in progress")

// SwitchSIMRequest triggers a confirmation-gated manual data SIM switch.
type SwitchSIMRequest struct {
	TargetSlot  int  `json:"target_slot"`
	PinPriority bool `json:"pin_priority"`
	Confirmed   bool `json:"confirmed"`
}

// ReconnectDataRequest triggers a confirmation-gated active cellular data session reconnect.
type ReconnectDataRequest struct {
	Slot      int  `json:"slot,omitempty"` // optional: 0 = active slot; 1 or 2 = require active slot to match
	Confirmed bool `json:"confirmed"`
}

// SlotTypeRequest triggers a confirmation-gated Slot 2 physical/eSIM mode toggle.
type SlotTypeRequest struct {
	Slot      int  `json:"slot"` // must be 2
	Type      int  `json:"type"` // 0 = physical, 1 = eSIM
	Confirmed bool `json:"confirmed"`
}

// SwitchOutcome reports the terminal result of a SIM slot switch or slot-type grace window.
type SwitchOutcome struct {
	OK         bool
	Superseded bool
	DurationMS int64
	ErrorCode  string
	ErrMsg     string
}

func isSwitchTransportUncertain(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, router.ErrNoRouterEndpoint) || errors.Is(err, context.Canceled) {
		return false
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return false
	}
	return true
}

// SwitchDataSIM manually switches the active data SIM slot (even when Failover is active)
// and optionally pins slot_priority to [target, other].
func (c *Collector) SwitchDataSIM(ctx context.Context, req SwitchSIMRequest) error {
	_, err := c.startSwitchDataSIM(ctx, req, true)
	return err
}

// SwitchDataSIMAndWait triggers a data SIM switch and waits for the reconnect grace window to resolve.
func (c *Collector) SwitchDataSIMAndWait(ctx context.Context, req SwitchSIMRequest) (SwitchOutcome, error) {
	ch, err := c.startSwitchDataSIM(ctx, req, false)
	if err != nil {
		return SwitchOutcome{}, err
	}
	select {
	case out := <-ch:
		return out, nil
	case <-ctx.Done():
		return SwitchOutcome{OK: false, ErrorCode: "switch_timeout", ErrMsg: ctx.Err().Error()}, nil
	}
}

// ReconnectData tears down and re-dials the active cellular data session without switching SIM slots.
func (c *Collector) ReconnectData(ctx context.Context, req ReconnectDataRequest) (int, error) {
	slot, _, err := c.startReconnectData(ctx, req, true)
	return slot, err
}

// ReconnectDataAndWait tears down and re-dials the active cellular data session and waits for the reconnect grace window.
func (c *Collector) ReconnectDataAndWait(ctx context.Context, req ReconnectDataRequest) (SwitchOutcome, error) {
	_, ch, err := c.startReconnectData(ctx, req, false)
	if err != nil {
		return SwitchOutcome{}, err
	}
	select {
	case out := <-ch:
		return out, nil
	case <-ctx.Done():
		return SwitchOutcome{OK: false, ErrorCode: "reconnect_timeout", ErrMsg: ctx.Err().Error()}, nil
	}
}

func extractRPCError(raw []byte) string {
	body := strings.TrimSpace(string(raw))
	if body == "" {
		return ""
	}
	idx := strings.IndexByte(body, '{')
	if idx < 0 {
		return ""
	}
	var env struct {
		OK    *bool           `json:"ok"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(body[idx:]), &env); err != nil {
		return ""
	}
	if errRaw := strings.TrimSpace(string(env.Error)); errRaw != "" && errRaw != "null" && errRaw != `""` {
		var s string
		if json.Unmarshal(env.Error, &s) == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		var obj struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(env.Error, &obj) == nil && strings.TrimSpace(obj.Message) != "" {
			return fmt.Sprintf("%s (code %d)", strings.TrimSpace(obj.Message), obj.Code)
		}
		return errRaw
	}
	if env.OK != nil && !*env.OK {
		return "command returned ok=false"
	}
	return ""
}

func isSafeLocationID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func shellSingleQuote(s string) string {
	return common.PosixQuote(s)
}

// findFailoverLocationID extracts the modem-level failover location_id (e.g. "bcpu_p0133_v2c7c")
// from `ubus call cellular.modem get_all_config '{"bus":"cpu"}'`.
// Each slot_feature value is decoded independently so a non-object sibling never aborts discovery.
func findFailoverLocationID(raw string) string {
	var cfg struct {
		SlotFeature map[string]json.RawMessage `json:"slot_feature"`
	}
	if err := parseSectionJSON(raw, &cfg); err != nil || len(cfg.SlotFeature) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cfg.SlotFeature))
	for k := range cfg.SlotFeature {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !strings.HasPrefix(k, "bcpu_") || !isSafeLocationID(k) {
			continue
		}
		var entry map[string]json.RawMessage
		if json.Unmarshal(cfg.SlotFeature[k], &entry) != nil {
			continue
		}
		if _, ok := entry["failover"]; ok {
			return k
		}
	}
	return ""
}

func buildSetCurrentSimCmd(locationID string, targetSlot int) (string, error) {
	if !isSafeLocationID(locationID) {
		return "", fmt.Errorf("invalid failover location_id %q", locationID)
	}
	type failoverPatch struct {
		CurrentSim int `json:"current_sim"`
	}
	type featureData struct {
		Failover failoverPatch `json:"failover"`
	}
	payload := struct {
		LocationID string      `json:"location_id"`
		Bus        string      `json:"bus"`
		Data       featureData `json:"data"`
	}{
		LocationID: locationID,
		Bus:        "cpu",
		Data:       featureData{Failover: failoverPatch{CurrentSim: targetSlot}},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "ubus call cellular.modem set_feature_config " + shellSingleQuote(string(b)), nil
}

func (c *Collector) resolveFailoverLocationID(ctx context.Context) (string, error) {
	c.mu.RLock()
	locID := c.failoverLocationID
	c.mu.RUnlock()
	if locID != "" {
		return locID, nil
	}

	const cmd = `ubus call cellular.modem get_all_config '{"bus":"cpu"}'`
	// Read-only, idempotent query: use RunCommand so multi-path failover can retry on a healthy path.
	out, errOut, err := c.connector.RunCommand(ctx, cmd, nil)
	if err != nil {
		return "", fmt.Errorf("get_all_config failed (%s): %w", string(errOut), err)
	}
	locID = findFailoverLocationID(string(out))
	if locID == "" {
		return "", fmt.Errorf("failover location_id not found in cellular.modem get_all_config")
	}
	c.mu.Lock()
	c.failoverLocationID = locID
	c.mu.Unlock()
	return locID, nil
}

func (c *Collector) startSwitchDataSIM(ctx context.Context, req SwitchSIMRequest, emitManualAudit bool) (<-chan SwitchOutcome, error) {
	if !req.Confirmed {
		return nil, fmt.Errorf("explicit confirmation is required before switching SIM slot")
	}
	if req.TargetSlot != 1 && req.TargetSlot != 2 {
		return nil, fmt.Errorf("target_slot must be 1 or 2")
	}
	if c.connector == nil || c.scheduler == nil {
		return nil, router.ErrNoRouterEndpoint
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if c.IsReconnectInFlight() {
		return nil, ErrTransitionInProgress
	}

	otherSlot := 1
	if req.TargetSlot == 1 {
		otherSlot = 2
	}

	startedAt := time.Now()
	c.mu.RLock()
	logger := c.logger
	auditHook := c.switchAuditHook
	c.mu.RUnlock()

	var doneCh chan SwitchOutcome
	err := c.scheduler.WithModemMutex(func() error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if c.IsReconnectInFlight() {
			return ErrTransitionInProgress
		}
		dispatchErr := func() error {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			preflightCtx, preflightCancel := context.WithTimeout(baseCtx, c.dispatchTimeout())
			defer preflightCancel()

			// Resolve location_id before any router mutation so a discovery error cannot leave
			// slot_priority partially modified.
			locID, locErr := c.resolveFailoverLocationID(preflightCtx)
			if locErr != nil {
				return locErr
			}

			// Deep-merge only failover.current_sim via cellular.modem set_feature_config.
			// This works identically whether automatic failover (enable_switch) is enabled or disabled
			// without overwriting enable_switch, esim2_enable, slot_type, or timing settings.
			switchCmd, marshalErr := buildSetCurrentSimCmd(locID, req.TargetSlot)
			if marshalErr != nil {
				return fmt.Errorf("build set_feature_config command: %w", marshalErr)
			}

			// Abort side-effect free if the caller canceled before the first mutating command;
			// once mutation begins, detach from caller cancellation so ownership & grace window always register.
			if baseCtx.Err() != nil {
				return baseCtx.Err()
			}
			mutCtx, mutCancel := context.WithTimeout(context.WithoutCancel(baseCtx), c.dispatchTimeout())
			defer mutCancel()

			if req.PinPriority {
				prioCmd := fmt.Sprintf(`ubus call cellular.modem set_slot_priority_config '{"bus":"cpu","slot_priority":[%d,%d]}'`,
					req.TargetSlot, otherSlot)
				prioOut, errOut, err := c.connector.RunCommandNoRetry(mutCtx, prioCmd, nil)
				if err != nil {
					if isSwitchTransportUncertain(err) {
						if logger != nil {
							logger.Warn("set_slot_priority_config lost ssh transport; entering reconnect grace window", "target_slot", req.TargetSlot)
						}
						return nil
					}
					return fmt.Errorf("set_slot_priority_config failed (%s): %w", string(errOut), err)
				}
				if rpcErr := extractRPCError(prioOut); rpcErr != "" {
					return fmt.Errorf("set_slot_priority_config failed: %s", rpcErr)
				}
				// Check whether priority pinning already switched active data bearer before dispatching set_feature_config.
				checkCmd := fmt.Sprintf(`echo "===MS==="; ubus call cellular.modem status "{}"; echo "===CM==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":%d}'`, req.TargetSlot)
				checkOut, _, checkErr := c.connector.RunCommandNoRetry(mutCtx, checkCmd, nil)
				if checkErr != nil {
					if isSwitchTransportUncertain(checkErr) {
						if logger != nil {
							logger.Warn("post-priority status check lost ssh transport; entering reconnect grace window", "target_slot", req.TargetSlot)
						}
						return nil
					}
				} else {
					secs := splitSections(string(checkOut))
					var ms struct {
						Modems []struct {
							CurrentSimSlot int `json:"current_sim_slot"`
						} `json:"modems"`
					}
					var cm struct {
						CMs []struct {
							Status int `json:"status"`
						} `json:"cms"`
					}
					_ = parseSectionJSON(secs["MS"], &ms)
					_ = parseSectionJSON(secs["CM"], &cm)
					if len(ms.Modems) > 0 && len(cm.CMs) > 0 &&
						ms.Modems[0].CurrentSimSlot == req.TargetSlot && cm.CMs[0].Status == 7 {
						if logger != nil {
							logger.Info("priority pinning already switched active slot; skipping redundant SIM switch", "target_slot", req.TargetSlot)
						}
						return nil
					}
				}
			}

			out, errOut, err := c.connector.RunCommandNoRetry(mutCtx, switchCmd, nil)
			if err != nil {
				if isSwitchTransportUncertain(err) {
					// WAN disconnects before SSH exit status returns still enter the reconnect grace window.
					if logger != nil {
						logger.Warn("set_feature_config SIM switch lost ssh transport; entering reconnect grace window", "target_slot", req.TargetSlot)
					}
					return nil
				}
				return fmt.Errorf("set_feature_config SIM switch failed (%s): %w", string(errOut), err)
			}
			if rpcErr := extractRPCError(out); rpcErr != "" {
				c.mu.Lock()
				c.failoverLocationID = ""
				c.mu.Unlock()
				return fmt.Errorf("set_feature_config SIM switch failed: %s", rpcErr)
			}
			return nil
		}()
		if dispatchErr != nil {
			return dispatchErr
		}

		// Commit transition counters and EnterSwitchWindow before releasing WithModemMutex
		// so queued ReconnectData calls observe IsSwitchReconnecting() == true without TOCTOU.
		c.Invalidate()
		if logger != nil {
			logger.Info("dispatched data SIM switch", "target_slot", req.TargetSlot, "pin_priority", req.PinPriority)
		}

		c.mu.Lock()
		c.switchInFlight++
		c.switchReconnecting++
		c.switchEpoch++
		prevSlot := c.lastSlot
		if prevSlot == 0 && c.snapshot != nil {
			prevSlot = c.snapshot.CurrentSimSlot
		}
		c.mu.Unlock()
		c.notifySwitchLifecycle(SwitchLifecycleEvent{
			Phase:    "started",
			Kind:     router.SwitchKindManual,
			Slot:     req.TargetSlot,
			PrevSlot: prevSlot,
		})

		doneCh = make(chan SwitchOutcome, 1)
		c.connector.EnterSwitchWindow(
			context.Background(),
			router.SwitchKindManual,
			req.TargetSlot,
			0,
			false,
			func(pollCtx context.Context) (bool, error) {
				cmd := fmt.Sprintf(`echo "===MS==="; ubus call cellular.modem status "{}"; echo "===CM==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":%d}'`, req.TargetSlot)
				out, _, err := c.connector.RunCommand(pollCtx, cmd, nil)
				if err != nil {
					return false, err
				}
				sections := splitSections(string(out))
				var ms struct {
					Modems []struct {
						CurrentSimSlot int `json:"current_sim_slot"`
					} `json:"modems"`
				}
				var cm struct {
					CMs []struct {
						Status int `json:"status"`
					} `json:"cms"`
				}
				_ = parseSectionJSON(sections["MS"], &ms)
				_ = parseSectionJSON(sections["CM"], &cm)
				if len(ms.Modems) > 0 && len(cm.CMs) > 0 {
					return ms.Modems[0].CurrentSimSlot == req.TargetSlot && cm.CMs[0].Status == 7, nil
				}
				return false, nil
			},
			func(ok bool, errMsg string) {
				doneCh <- c.finalizeSwitch(ok, errMsg, router.SwitchKindManual, prevSlot, req.TargetSlot, 0, req.TargetSlot, startedAt, emitManualAudit, auditHook, nil)
			},
		)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return doneCh, nil
}

func buildReconnectDataCmd(slot int) string {
	return fmt.Sprintf(`sh -c '
slot=%d
reconnected=0
ensure_connect() {
  trap "" EXIT INT TERM HUP
  [ "$reconnected" = "1" ] && return 0
  reconnected=1
  ubus -t 5 call gl-session call "{\"module\":\"modem\",\"func\":\"set_connect\",\"params\":{\"bus\":\"cpu\",\"slot\":$slot}}" >/dev/null 2>&1 || true
}
trap "" HUP
trap "exit 1" INT TERM
trap ensure_connect EXIT
ubus -t 5 call gl-session call "{\"module\":\"modem\",\"func\":\"disconnect\",\"params\":{\"bus\":\"cpu\",\"slot\":$slot}}" >/dev/null 2>&1 || true
i=0
while [ "$i" -lt 8 ]; do
  phase=$(ubus -t 2 call cellular.cm cm_get_dial_runtime_status "{\"bus\":\"cpu\",\"slot\":$slot}" 2>/dev/null | jsonfilter -e "@.phase" 2>/dev/null || true)
  [ "$phase" = "0" ] && break
  sleep 1
  i=$((i + 1))
done
' </dev/null >/dev/null 2>&1 &`, slot)
}

type dialRuntimeStatus struct {
	Exists        *bool  `json:"exists"`
	Phase         *int   `json:"phase"`
	ActiveReqType *int   `json:"active_req_type"`
	Epoch         *int64 `json:"epoch"`
	DialStartSec  *int64 `json:"dial_start_sec"`
}

func (d dialRuntimeStatus) valid() bool {
	return d.Exists != nil && *d.Exists && d.Phase != nil && d.ActiveReqType != nil && d.Epoch != nil && d.DialStartSec != nil
}

type ifaceAddrMinimal struct {
	Address string `json:"address"`
}

type ifaceModemMinimal struct {
	Up          *bool              `json:"up"`
	Uptime      *int64             `json:"uptime"`
	IPv4Address []ifaceAddrMinimal `json:"ipv4-address"`
	IPv6Address []ifaceAddrMinimal `json:"ipv6-address"`
}

func (i ifaceModemMinimal) valid() bool {
	return i.Up != nil && (!*i.Up || i.Uptime != nil)
}

func (i ifaceModemMinimal) hasAssignedIP() bool {
	for _, a := range i.IPv4Address {
		if strings.TrimSpace(a.Address) != "" {
			return true
		}
	}
	for _, a := range i.IPv6Address {
		if strings.TrimSpace(a.Address) != "" {
			return true
		}
	}
	return false
}

func (c *Collector) startReconnectData(ctx context.Context, req ReconnectDataRequest, emitManualAudit bool) (int, <-chan SwitchOutcome, error) {
	if !req.Confirmed {
		return 0, nil, fmt.Errorf("explicit confirmation is required before reconnecting cellular data")
	}
	if req.Slot != 0 && req.Slot != 1 && req.Slot != 2 {
		return 0, nil, fmt.Errorf("slot must be 0, 1, or 2")
	}
	if c.connector == nil || c.scheduler == nil {
		return 0, nil, router.ErrNoRouterEndpoint
	}
	if ctx != nil && ctx.Err() != nil {
		return 0, nil, ctx.Err()
	}
	if c.IsSwitchReconnecting() || c.IsReconnectInFlight() {
		return 0, nil, ErrTransitionInProgress
	}

	startedAt := time.Now()
	c.mu.RLock()
	logger := c.logger
	auditHook := c.switchAuditHook
	c.mu.RUnlock()

	var (
		activeSlot      int
		preIFValid      bool
		preUp           bool
		preUptime       int64
		preRTValid      bool
		prePhase        int
		preEpoch        int64
		preDialStartSec int64
		doneCh          chan SwitchOutcome
	)

	err := c.scheduler.WithModemMutex(func() error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if c.IsSwitchReconnecting() || c.IsReconnectInFlight() {
			return ErrTransitionInProgress
		}
		dispatchErr := func() error {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			preflightCtx, preflightCancel := context.WithTimeout(baseCtx, c.dispatchTimeout())
			defer preflightCancel()

			const preflightCmd = `echo "===MS==="; ubus call cellular.modem status "{}"; echo "===IF==="; ubus call network.interface.modem_cpu status "{}" 2>/dev/null || true; echo "===RT1==="; ubus call cellular.cm cm_get_dial_runtime_status '{"bus":"cpu","slot":1}' 2>/dev/null || true; echo "===RT2==="; ubus call cellular.cm cm_get_dial_runtime_status '{"bus":"cpu","slot":2}' 2>/dev/null || true`
			out, errOut, err := c.connector.RunCommand(preflightCtx, preflightCmd, nil)
			if err != nil {
				return fmt.Errorf("cellular preflight failed (%s): %w", string(errOut), err)
			}
			sections := splitSections(string(out))
			var ms struct {
				Modems []struct {
					CurrentSimSlot *int `json:"current_sim_slot"`
				} `json:"modems"`
			}
			_ = parseSectionJSON(sections["MS"], &ms)
			if len(ms.Modems) > 0 && ms.Modems[0].CurrentSimSlot != nil {
				activeSlot = *ms.Modems[0].CurrentSimSlot
			}
			if activeSlot != 1 && activeSlot != 2 {
				return fmt.Errorf("active cellular SIM slot unavailable")
			}
			if req.Slot != 0 && req.Slot != activeSlot {
				return fmt.Errorf("%w: slot %d is not active (active slot is %d)", ErrSlotNotActive, req.Slot, activeSlot)
			}

			var iface ifaceModemMinimal
			if parseSectionJSON(sections["IF"], &iface) == nil && iface.valid() {
				preIFValid = true
				preUp = *iface.Up
				if iface.Uptime != nil {
					preUptime = *iface.Uptime
				}
			}
			rtKey := fmt.Sprintf("RT%d", activeSlot)
			var rt dialRuntimeStatus
			if parseSectionJSON(sections[rtKey], &rt) == nil && rt.valid() {
				preRTValid = true
				prePhase = *rt.Phase
				preEpoch = *rt.Epoch
				preDialStartSec = *rt.DialStartSec
			}

			// Abort side-effect free if the caller canceled before dispatching the detached helper;
			// once dispatch begins, detach from caller cancellation so ownership & helper guard always register.
			if baseCtx.Err() != nil {
				return baseCtx.Err()
			}
			mutCtx, mutCancel := context.WithTimeout(context.WithoutCancel(baseCtx), c.dispatchTimeout())
			defer mutCancel()

			reconnectCmd := buildReconnectDataCmd(activeSlot)
			if _, errOut, err := c.connector.RunCommandNoRetry(mutCtx, reconnectCmd, nil); err != nil {
				if isSwitchTransportUncertain(err) {
					if logger != nil {
						logger.Warn("reconnect_data lost ssh transport; entering reconnect grace window", "slot", activeSlot)
					}
					return nil
				}
				return fmt.Errorf("reconnect_data dispatch failed (%s): %w", string(errOut), err)
			}
			return nil
		}()
		if dispatchErr != nil {
			return dispatchErr
		}

		// Commit transition counters, helper guard window, and EnterSwitchWindow before releasing WithModemMutex
		// so concurrent ReconnectData/SwitchDataSIM/SetSlotType calls observe ErrTransitionInProgress atomically.
		c.Invalidate()
		if logger != nil {
			logger.Info("dispatched cellular data reconnect", "slot", activeSlot)
		}

		helperDur := c.helperMaxDuration()
		c.mu.Lock()
		c.bearerEpoch++
		c.qos = nil
		c.qosSlot = 0
		if c.snapshot != nil {
			next := cloneSnapshotLocked(c.snapshot, 24)
			next.QoS = nil
			c.snapshot = &next
		}
		c.switchInFlight++
		c.switchReconnecting++
		c.reconnectReconnecting++
		c.reconnectGuardUntil = time.Now().Add(helperDur)
		c.switchEpoch++
		prevSlot := c.lastSlot
		if prevSlot == 0 && c.snapshot != nil {
			prevSlot = c.snapshot.CurrentSimSlot
		}
		if prevSlot == 0 {
			prevSlot = activeSlot
		}
		c.mu.Unlock()
		c.notifySwitchLifecycle(SwitchLifecycleEvent{
			Phase:    "started",
			Kind:     router.SwitchKindReconnect,
			Slot:     activeSlot,
			PrevSlot: prevSlot,
		})

		preAlreadyDisconnected := preIFValid && !preUp && (!preRTValid || prePhase != 7)
		sawTransition := preAlreadyDisconnected
		doneCh = make(chan SwitchOutcome, 1)
		c.connector.EnterSwitchWindow(
			context.Background(),
			router.SwitchKindReconnect,
			activeSlot,
			0,
			false,
			func(pollCtx context.Context) (bool, error) {
				cmd := fmt.Sprintf(
					`echo "===MS==="; ubus call cellular.modem status "{}"; echo "===CM==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":%d}'; echo "===RT==="; ubus call cellular.cm cm_get_dial_runtime_status '{"bus":"cpu","slot":%d}' 2>/dev/null || true; echo "===IF==="; ubus call network.interface.modem_cpu status "{}" 2>/dev/null || true`,
					activeSlot, activeSlot,
				)
				out, _, err := c.connector.RunCommand(pollCtx, cmd, nil)
				if err != nil {
					return false, err
				}
				sections := splitSections(string(out))
				var ms struct {
					Modems []struct {
						CurrentSimSlot *int `json:"current_sim_slot"`
					} `json:"modems"`
				}
				var cm struct {
					CMs []struct {
						Status *int `json:"status"`
					} `json:"cms"`
				}
				var rt dialRuntimeStatus
				var iface ifaceModemMinimal
				msValid := parseSectionJSON(sections["MS"], &ms) == nil && len(ms.Modems) > 0 && ms.Modems[0].CurrentSimSlot != nil
				cmValid := parseSectionJSON(sections["CM"], &cm) == nil && len(cm.CMs) > 0 && cm.CMs[0].Status != nil
				rtValid := parseSectionJSON(sections["RT"], &rt) == nil && rt.valid()
				ifValid := parseSectionJSON(sections["IF"], &iface) == nil && iface.valid()

				if cmValid && *cm.CMs[0].Status != 7 {
					sawTransition = true
				}
				if ifValid && !*iface.Up {
					sawTransition = true
				}
				if preIFValid && preUp && ifValid && *iface.Up && iface.Uptime != nil && *iface.Uptime < preUptime {
					sawTransition = true
				}
				if rtValid && *rt.Phase != 7 {
					sawTransition = true
				}
				if preRTValid && rtValid && ((preEpoch > 0 && *rt.Epoch != preEpoch) || (preDialStartSec > 0 && *rt.DialStartSec != preDialStartSec)) {
					sawTransition = true
				}

				if !sawTransition || !msValid || !cmValid || !ifValid {
					return false, nil
				}
				ipReady := *iface.Up && iface.hasAssignedIP()
				if *ms.Modems[0].CurrentSimSlot != activeSlot || *cm.CMs[0].Status != 7 || !ipReady {
					return false, nil
				}
				if preRTValid && !rtValid {
					return false, nil
				}
				if rtValid {
					if *rt.Phase != 7 || *rt.ActiveReqType != 0 {
						return false, nil
					}
					if !preAlreadyDisconnected && preRTValid && (preEpoch > 0 || preDialStartSec > 0) &&
						*rt.Epoch == preEpoch && *rt.DialStartSec == preDialStartSec {
						return false, nil
					}
				}
				return true, nil
			},
			func(ok bool, errMsg string) {
				doneCh <- c.finalizeSwitch(ok, errMsg, router.SwitchKindReconnect, prevSlot, activeSlot, 0, activeSlot, startedAt, emitManualAudit, auditHook, nil)
			},
		)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return activeSlot, doneCh, nil
}

// SetSlotType toggles Slot 2 between Physical SIM (0) and Built-In eSIM (1).
// When Slot 1 holds active data, completion is confirmed via slot_type without requiring Slot 2 cm_get_status == 7.
func (c *Collector) SetSlotType(ctx context.Context, req SlotTypeRequest) error {
	if !req.Confirmed {
		return fmt.Errorf("explicit confirmation is required before changing slot mode")
	}
	if req.Slot != 2 {
		return fmt.Errorf("only slot 2 supports eSIM mode switching")
	}
	if req.Type != 0 && req.Type != 1 {
		return fmt.Errorf("type must be 0 (physical) or 1 (eSIM)")
	}
	if c.connector == nil || c.scheduler == nil {
		return router.ErrNoRouterEndpoint
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if c.IsReconnectInFlight() {
		return ErrTransitionInProgress
	}

	c.mu.RLock()
	slot2WasActive := c.snapshot != nil && c.snapshot.CurrentSimSlot == 2
	logger := c.logger
	auditHook := c.switchAuditHook
	c.mu.RUnlock()

	startedAt := time.Now()
	err := c.scheduler.WithModemMutex(func() error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if c.IsReconnectInFlight() {
			return ErrTransitionInProgress
		}
		dispatchErr := func() error {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			mutCtx, mutCancel := context.WithTimeout(context.WithoutCancel(baseCtx), c.dispatchTimeout())
			defer mutCancel()
			cmd := fmt.Sprintf(`ubus call gl-session call '{"module":"modem","func":"set_slot_type","params":{"bus":"cpu","slot":2,"type":%d}}'`, req.Type)
			if _, errOut, err := c.connector.RunCommandNoRetry(mutCtx, cmd, nil); err != nil {
				if isSwitchTransportUncertain(err) {
					if logger != nil {
						logger.Warn("set_slot_type lost ssh transport; entering reconnect grace window", "target_type", req.Type)
					}
					return nil
				}
				return fmt.Errorf("set_slot_type failed (%s): %w", string(errOut), err)
			}
			return nil
		}()
		if dispatchErr != nil {
			return dispatchErr
		}

		c.Invalidate()
		if logger != nil {
			logger.Info("dispatched slot type switch", "slot", 2, "target_type", req.Type, "slot2_was_active", slot2WasActive)
		}

		c.mu.Lock()
		c.switchInFlight++
		c.switchReconnecting++
		c.switchEpoch++
		prevSlot := c.lastSlot
		if prevSlot == 0 && c.snapshot != nil {
			prevSlot = c.snapshot.CurrentSimSlot
		}
		c.mu.Unlock()
		c.notifySwitchLifecycle(SwitchLifecycleEvent{
			Phase:    "started",
			Kind:     router.SwitchKindSlotType,
			Slot:     prevSlot,
			PrevSlot: prevSlot,
		})

		c.connector.EnterSwitchWindow(
			context.Background(),
			router.SwitchKindSlotType,
			2,
			req.Type,
			slot2WasActive,
			func(pollCtx context.Context) (bool, error) {
				cmd := `echo "===FAILOVER==="; ubus call gl-session call '{"module":"modem","func":"get_slot_failover_config","params":{"bus":"cpu"}}'`
				if slot2WasActive {
					cmd += `; echo "===CM2==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":2}'`
				}
				out, _, err := c.connector.RunCommand(pollCtx, cmd, nil)
				if err != nil {
					return false, err
				}
				sections := splitSections(string(out))
				var fw struct {
					Result struct {
						SlotType []struct {
							Slot int `json:"slot"`
							Type int `json:"type"`
						} `json:"slot_type"`
					} `json:"result"`
				}
				if err := parseSectionJSON(sections["FAILOVER"], &fw); err != nil {
					return false, nil
				}
				typeMatched := false
				for _, st := range fw.Result.SlotType {
					if st.Slot == 2 && st.Type == req.Type {
						typeMatched = true
						break
					}
				}
				if !typeMatched {
					return false, nil
				}
				if !slot2WasActive {
					return true, nil
				}
				var cm struct {
					CMs []struct {
						Status int `json:"status"`
					} `json:"cms"`
				}
				if err := parseSectionJSON(sections["CM2"], &cm); err == nil && len(cm.CMs) > 0 {
					return cm.CMs[0].Status == 7, nil
				}
				return false, nil
			},
			func(ok bool, errMsg string) {
				c.finalizeSwitch(ok, errMsg, router.SwitchKindSlotType, prevSlot, 2, req.Type, 0, startedAt, true, auditHook, func() {
					if req.Type == 1 {
						_, _ = c.RefreshESIM(context.Background())
						return
					}
					c.mu.Lock()
					c.esim = nil
					if c.snapshot != nil {
						next := cloneSnapshotLocked(c.snapshot, 24)
						next.ESIM = nil
						c.snapshot = &next
					}
					c.mu.Unlock()
				})
			},
		)
		return nil
	})
	return err
}

func (c *Collector) finalizeSwitch(
	ok bool,
	errMsg string,
	kind string,
	prevSlot int,
	targetSlot int,
	targetType int,
	fallbackSlot int,
	startedAt time.Time,
	emitAudit bool,
	auditHook func(kind string, targetSlot int, targetType int, outcome SwitchOutcome),
	postPoll func(),
) SwitchOutcome {
	superseded := errMsg == "switch_superseded"
	c.Invalidate()
	var (
		snap    *Snapshot
		pollErr error
	)
	c.mu.Lock()
	c.switchEpoch++
	prePollSeq := c.snapSeq
	if kind == router.SwitchKindReconnect {
		c.bearerEpoch++
		c.qos = nil
		c.qosSlot = 0
		if c.snapshot != nil {
			next := cloneSnapshotLocked(c.snapshot, 24)
			next.QoS = nil
			c.snapshot = &next
		}
	}
	c.mu.Unlock()
	if ok && !superseded {
		snap, pollErr = c.pollFast(context.Background(), false)
		if postPoll != nil {
			postPoll()
		}
	}
	observedSlot := 0
	if ok && !superseded {
		if pollErr == nil && snap != nil && (snap.CurrentSimSlot == 1 || snap.CurrentSimSlot == 2) {
			observedSlot = snap.CurrentSimSlot
		} else if fallbackSlot != 0 {
			observedSlot = fallbackSlot
		}
	}
	bearerReady := ok && !superseded && pollErr == nil && isBearerReady(snap)

	c.mu.Lock()
	if c.switchReconnecting > 0 {
		c.switchReconnecting--
	}
	if kind == router.SwitchKindReconnect {
		if c.reconnectReconnecting > 0 {
			c.reconnectReconnecting--
		}
		if ok && !superseded {
			c.reconnectGuardUntil = time.Time{}
		}
	}
	if ok && !superseded && !bearerReady && c.snapSeq > prePollSeq && c.snapshot != nil &&
		(observedSlot == 0 || c.snapshot.CurrentSimSlot == observedSlot) && isBearerReady(c.snapshot) {
		bearerReady = true
	}
	if ok && !superseded && observedSlot > 0 {
		c.lastSlot = observedSlot
	}
	if !superseded {
		c.lastBearerReady = bearerReady
	}
	c.mu.Unlock()

	c.notifySwitchLifecycle(SwitchLifecycleEvent{
		Phase:       "completed",
		Kind:        kind,
		Slot:        observedSlot,
		PrevSlot:    prevSlot,
		BearerReady: bearerReady,
		OK:          ok,
		Superseded:  superseded,
	})

	c.mu.Lock()
	if c.switchInFlight > 0 {
		c.switchInFlight--
	}
	emitCatchupBearer := false
	catchupSlot := 0
	if ok && !superseded && c.switchInFlight == 0 && !c.lastBearerReady && c.snapSeq > prePollSeq &&
		c.lastSlot != 0 && c.snapshot != nil && c.snapshot.CurrentSimSlot == c.lastSlot && isBearerReady(c.snapshot) {
		c.lastBearerReady = true
		emitCatchupBearer = true
		catchupSlot = c.lastSlot
	}
	c.mu.Unlock()
	if emitCatchupBearer {
		c.notifySwitchLifecycle(SwitchLifecycleEvent{
			Phase:       "bearer_ready",
			Kind:        "poll_fast",
			Slot:        catchupSlot,
			PrevSlot:    prevSlot,
			BearerReady: true,
			OK:          true,
		})
	}

	outcome := SwitchOutcome{
		OK:         ok,
		Superseded: superseded,
		DurationMS: time.Since(startedAt).Milliseconds(),
		ErrMsg:     errMsg,
	}
	if superseded {
		outcome.ErrorCode = "switch_superseded"
	} else if !ok {
		if kind == router.SwitchKindReconnect {
			outcome.ErrorCode = "reconnect_timeout"
		} else {
			outcome.ErrorCode = "switch_timeout"
		}
	}
	if !superseded && emitAudit && auditHook != nil {
		auditHook(kind, targetSlot, targetType, outcome)
	}
	if c.broker != nil && !superseded {
		payload := map[string]any{
			"kind":        kind,
			"target_slot": targetSlot,
			"ok":          ok,
			"error":       errMsg,
		}
		if kind == router.SwitchKindSlotType {
			payload["target_type"] = targetType
		}
		c.broker.Publish("cellular.switch", payload)
	}
	return outcome
}
