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

	"zero-mudi7/dashboard/internal/router"
)

// SwitchSIMRequest triggers a confirmation-gated manual data SIM switch.
type SwitchSIMRequest struct {
	TargetSlot  int  `json:"target_slot"`
	PinPriority bool `json:"pin_priority"`
	Confirmed   bool `json:"confirmed"`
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
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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

	otherSlot := 1
	if req.TargetSlot == 1 {
		otherSlot = 2
	}

	startedAt := time.Now()
	c.mu.RLock()
	logger := c.logger
	auditHook := c.switchAuditHook
	c.mu.RUnlock()

	err := c.scheduler.WithModemMutex(func() error {
		dispatchCtx, dispatchCancel := context.WithTimeout(ctx, c.dispatchTimeout())
		defer dispatchCancel()

		// Resolve location_id before any router mutation so a discovery error cannot leave
		// slot_priority partially modified.
		locID, locErr := c.resolveFailoverLocationID(dispatchCtx)
		if locErr != nil {
			return locErr
		}

		if req.PinPriority {
			prioCmd := fmt.Sprintf(`ubus call cellular.modem set_slot_priority_config '{"bus":"cpu","slot_priority":[%d,%d]}'`,
				req.TargetSlot, otherSlot)
			prioOut, errOut, err := c.connector.RunCommandNoRetry(dispatchCtx, prioCmd, nil)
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
			checkOut, _, checkErr := c.connector.RunCommandNoRetry(dispatchCtx, checkCmd, nil)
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

		// Deep-merge only failover.current_sim via cellular.modem set_feature_config.
		// This works identically whether automatic failover (enable_switch) is enabled or disabled
		// without overwriting enable_switch, esim2_enable, slot_type, or timing settings.
		switchCmd, marshalErr := buildSetCurrentSimCmd(locID, req.TargetSlot)
		if marshalErr != nil {
			return fmt.Errorf("build set_feature_config command: %w", marshalErr)
		}
		out, errOut, err := c.connector.RunCommandNoRetry(dispatchCtx, switchCmd, nil)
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
	})
	if err != nil {
		return nil, err
	}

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

	doneCh := make(chan SwitchOutcome, 1)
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
			superseded := errMsg == "switch_superseded"
			c.Invalidate()
			var (
				snap    *Snapshot
				pollErr error
			)
			c.mu.Lock()
			c.switchEpoch++
			prePollSeq := c.snapSeq
			c.mu.Unlock()
			if ok && !superseded {
				snap, pollErr = c.pollFast(context.Background(), false)
			}
			observedSlot := 0
			if ok && !superseded {
				if pollErr == nil && snap != nil && (snap.CurrentSimSlot == 1 || snap.CurrentSimSlot == 2) {
					observedSlot = snap.CurrentSimSlot
				} else {
					observedSlot = req.TargetSlot
				}
			}
			bearerReady := ok && !superseded && pollErr == nil && isBearerReady(snap)

			c.mu.Lock()
			if c.switchReconnecting > 0 {
				c.switchReconnecting--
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
				Kind:        router.SwitchKindManual,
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
				outcome.ErrorCode = "switch_timeout"
			}
			if !superseded && emitManualAudit && auditHook != nil {
				auditHook(router.SwitchKindManual, req.TargetSlot, 0, outcome)
			}
			if c.broker != nil && !superseded {
				c.broker.Publish("cellular.switch", map[string]any{
					"kind":        router.SwitchKindManual,
					"target_slot": req.TargetSlot,
					"ok":          ok,
					"error":       errMsg,
				})
			}
			doneCh <- outcome
		},
	)
	return doneCh, nil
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

	c.mu.RLock()
	slot2WasActive := c.snapshot != nil && c.snapshot.CurrentSimSlot == 2
	logger := c.logger
	auditHook := c.switchAuditHook
	c.mu.RUnlock()

	startedAt := time.Now()
	err := c.scheduler.WithModemMutex(func() error {
		dispatchCtx, dispatchCancel := context.WithTimeout(ctx, c.dispatchTimeout())
		defer dispatchCancel()
		cmd := fmt.Sprintf(`ubus call gl-session call '{"module":"modem","func":"set_slot_type","params":{"bus":"cpu","slot":2,"type":%d}}'`, req.Type)
		if _, errOut, err := c.connector.RunCommandNoRetry(dispatchCtx, cmd, nil); err != nil {
			if isSwitchTransportUncertain(err) {
				if logger != nil {
					logger.Warn("set_slot_type lost ssh transport; entering reconnect grace window", "target_type", req.Type)
				}
				return nil
			}
			return fmt.Errorf("set_slot_type failed (%s): %w", string(errOut), err)
		}
		return nil
	})
	if err != nil {
		return err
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
			superseded := errMsg == "switch_superseded"
			c.Invalidate()
			var (
				snap    *Snapshot
				pollErr error
			)
			c.mu.Lock()
			c.switchEpoch++
			prePollSeq := c.snapSeq
			c.mu.Unlock()
			if ok && !superseded {
				snap, pollErr = c.pollFast(context.Background(), false)
				if req.Type == 1 {
					_, _ = c.RefreshESIM(context.Background())
				} else {
					c.mu.Lock()
					c.esim = nil
					if c.snapshot != nil {
						next := cloneSnapshotLocked(c.snapshot, 24)
						next.ESIM = nil
						c.snapshot = &next
					}
					c.mu.Unlock()
				}
			}
			observedSlot := 0
			if ok && !superseded && pollErr == nil && snap != nil && (snap.CurrentSimSlot == 1 || snap.CurrentSimSlot == 2) {
				observedSlot = snap.CurrentSimSlot
			}
			bearerReady := ok && !superseded && pollErr == nil && isBearerReady(snap)

			c.mu.Lock()
			if c.switchReconnecting > 0 {
				c.switchReconnecting--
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
				Kind:        router.SwitchKindSlotType,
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

			if !superseded && auditHook != nil {
				outcome := SwitchOutcome{
					OK:         ok,
					DurationMS: time.Since(startedAt).Milliseconds(),
					ErrMsg:     errMsg,
				}
				if !ok {
					outcome.ErrorCode = "switch_timeout"
				}
				auditHook(router.SwitchKindSlotType, 2, req.Type, outcome)
			}
			if c.broker != nil && !superseded {
				c.broker.Publish("cellular.switch", map[string]any{
					"kind":        router.SwitchKindSlotType,
					"target_slot": 2,
					"target_type": req.Type,
					"ok":          ok,
					"error":       errMsg,
				})
			}
		},
	)

	return nil
}
