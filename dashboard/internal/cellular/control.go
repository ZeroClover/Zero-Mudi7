package cellular

import (
	"context"
	"errors"
	"fmt"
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

		if req.PinPriority {
			prioCmd := fmt.Sprintf(`ubus call cellular.modem set_slot_priority_config '{"bus":"cpu","slot_priority":[%d,%d]}'`,
				req.TargetSlot, otherSlot)
			if _, errOut, err := c.connector.RunCommandNoRetry(dispatchCtx, prioCmd, nil); err != nil {
				if isSwitchTransportUncertain(err) {
					if logger != nil {
						logger.Warn("set_slot_priority_config lost ssh transport; entering reconnect grace window", "target_slot", req.TargetSlot)
					}
					return nil
				}
				return fmt.Errorf("set_slot_priority_config failed (%s): %w", string(errOut), err)
			}
			// Check whether priority pinning already switched active data bearer before dispatching MANUAL_SWITCH.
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
						logger.Info("priority pinning already switched active slot; skipping redundant MANUAL_SWITCH", "target_slot", req.TargetSlot)
					}
					return nil
				}
			}
		}
		switchCmd := fmt.Sprintf(`ubus call cellular.failover switch_event '{"event":"MANUAL_SWITCH","slot":%d,"bus":"cpu"}'`, req.TargetSlot)
		if _, errOut, err := c.connector.RunCommandNoRetry(dispatchCtx, switchCmd, nil); err != nil {
			if isSwitchTransportUncertain(err) {
				// WAN disconnects before SSH exit status returns still enter the reconnect grace window.
				if logger != nil {
					logger.Warn("manual switch command lost ssh transport; entering reconnect grace window", "target_slot", req.TargetSlot)
				}
				return nil
			}
			return fmt.Errorf("MANUAL_SWITCH failed (%s): %w", string(errOut), err)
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
			if ok {
				_, _ = c.PollFast(context.Background())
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
			if ok {
				_, _ = c.PollFast(context.Background())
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
