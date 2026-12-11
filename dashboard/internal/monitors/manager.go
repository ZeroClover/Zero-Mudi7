package monitors

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

// CellularStateSource abstracts the cellular Collector methods used by Manager.
type CellularStateSource interface {
	LiveSnapshot(maxAge time.Duration) (cellular.Snapshot, bool)
	SwitchGraceWindow() time.Duration
	SwitchState() string
}

type realCellularSource struct {
	col  *cellular.Collector
	conn *router.Connector
}

func (r realCellularSource) LiveSnapshot(maxAge time.Duration) (cellular.Snapshot, bool) {
	if r.col == nil {
		return cellular.Snapshot{}, false
	}
	return r.col.LiveSnapshot(maxAge)
}

func (r realCellularSource) SwitchGraceWindow() time.Duration {
	if r.conn != nil {
		return r.conn.SwitchGraceWindow()
	}
	return 60 * time.Second
}

// NewCellularStateSource constructs the production CellularStateSource backed by Collector and Connector.
func NewCellularStateSource(col *cellular.Collector, conn *router.Connector) CellularStateSource {
	return realCellularSource{col: col, conn: conn}
}

func (r realCellularSource) SwitchState() string {
	if r.col != nil && (r.col.IsSwitchReconnecting() || r.col.IsReconnectInFlight()) {
		return router.SwitchReconnecting
	}
	if r.conn != nil {
		return r.conn.Status().SwitchStatus.State
	}
	return router.SwitchIdle
}

type monitorRuntime struct {
	config                   Monitor
	status                   string
	baselineStatus           string
	pausedReason             string
	reason                   string
	slot                     int
	iface                    string
	lastSlot                 int
	configEpoch              uint64
	consecutiveFailures      int
	consecutiveUnhealthy     int
	consecutiveDegradedRecov int
	consecutiveSuccesses     int
	failedCount              int
	passedCount              int
	latencyMS                int
	packetLossPct            int
	lastCheckedAt            time.Time
	lastTransitionAt         time.Time
	lastEmittedAt            time.Time
	graceUntil               time.Time
	awaitingBearerForGrace   bool
	bearerWaitUntil          time.Time
	roundInFlight            bool
	probes                   []ProbeDiagnostic
	pendingEvent             *MonitorEvent
	cancelTicker             context.CancelFunc
}

// Manager schedules Monitor probe rounds, runs hysteresis state machines, handles switch-grace anchoring,
// and dispatches coalesced MonitorEvents sequentially without holding locks.
type Manager struct {
	store    *Store
	runner   BatchRunner
	cell     CellularStateSource
	broker   *events.Broker
	redactor *redact.Redactor
	logger   *slog.Logger

	nowFn   func() time.Time
	baseCtx context.Context

	mu               sync.Mutex
	runtimes         map[string]*monitorRuntime
	dispatchQueue    []string // ordered monitor IDs with pendingEvent != nil
	dispatchNotify   chan struct{}
	onMonitorEvent   func(ctx context.Context, ev MonitorEvent)
	started          bool
	activeSwitches   int
	activeRecoveries int
	runRoundFn       func(ctx context.Context, mon Monitor) BatchExecution
}

// NewManager constructs a Monitor Manager backed by Store, Connector/BatchRunner, Cellular Collector, and Broker.
func NewManager(
	store *Store,
	conn *router.Connector,
	cell *cellular.Collector,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
) *Manager {
	return NewManagerWithDeps(store, conn, NewCellularStateSource(cell, conn), broker, redactor, logger)
}

// NewManagerWithDeps constructs a Manager with injectable BatchRunner and CellularStateSource (for tests).
func NewManagerWithDeps(
	store *Store,
	runner BatchRunner,
	cell CellularStateSource,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
) *Manager {
	m := &Manager{
		store:          store,
		runner:         runner,
		cell:           cell,
		broker:         broker,
		redactor:       redactor,
		logger:         logger,
		nowFn:          func() time.Time { return time.Now().UTC() },
		baseCtx:        context.Background(),
		runtimes:       make(map[string]*monitorRuntime),
		dispatchNotify: make(chan struct{}, 1),
	}
	m.runRoundFn = func(ctx context.Context, mon Monitor) BatchExecution {
		return RunMonitorRound(ctx, m.runner, mon)
	}
	if store != nil {
		store.SetCommitHook(m.applyCommitHook)
	}
	return m
}

// SetOnMonitorEvent registers the serialized downstream handler invoked on Monitor state transitions/repeats.
func (m *Manager) SetOnMonitorEvent(fn func(ctx context.Context, ev MonitorEvent)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onMonitorEvent = fn
}

// Start loads persisted monitors, launches ticker goroutines for enabled monitors, and starts dispatchLoop.
func (m *Manager) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.baseCtx = ctx
	m.started = true
	m.mu.Unlock()

	go m.dispatchLoop(ctx)
	return m.Reload()
}

// Reload synchronizes in-memory monitor runtimes and scheduler goroutines with SQLite.
func (m *Manager) Reload() error {
	mons, err := m.store.List()
	if err != nil {
		return err
	}

	m.mu.Lock()
	desired := make(map[string]Monitor, len(mons))
	for _, mon := range mons {
		desired[mon.ID] = mon
	}

	// Remove deleted monitors
	for id, rt := range m.runtimes {
		if _, ok := desired[id]; !ok {
			if rt.cancelTicker != nil {
				rt.cancelTicker()
			}
			rt.configEpoch++
			rt.pendingEvent = nil
			delete(m.runtimes, id)
		}
	}

	// Add or reconcile existing monitors
	for _, mon := range mons {
		rt, exists := m.runtimes[mon.ID]
		if !exists {
			rt = &monitorRuntime{
				config:         mon,
				status:         StatusUnknown,
				baselineStatus: StatusUnknown,
				reason:         ReasonNone,
				probes:         []ProbeDiagnostic{},
			}
			m.runtimes[mon.ID] = rt
		} else {
			prevCfg := rt.config
			rt.config = mon
			// If config/enabled changed via Reload without OnUpdate/OnCreate, ensure ticker matches.
			if prevCfg.UpdatedAt != mon.UpdatedAt || prevCfg.Enabled != mon.Enabled {
				m.resetRuntimeForConfigChangeLocked(rt, prevCfg, mon)
			}
		}

		if m.started {
			if mon.Enabled && rt.cancelTicker == nil {
				m.startTickerLocked(rt)
			} else if !mon.Enabled && rt.cancelTicker != nil {
				rt.cancelTicker()
				rt.cancelTicker = nil
			}
		}
	}
	m.mu.Unlock()

	m.publishMonitorUpdated("reloaded", "")
	return nil
}

func (m *Manager) applyCommitHook(action string, mon *Monitor, deletedID string) {
	m.mu.Lock()
	switch action {
	case "created":
		if mon != nil {
			m.applyCreatedLocked(*mon)
		}
	case "updated":
		if mon != nil {
			m.applyUpdatedLocked(*mon)
		}
	case "deleted":
		if deletedID != "" {
			m.applyDeletedLocked(deletedID)
		}
	}
	m.mu.Unlock()
}

// PublishMonitorUpdated emits a monitor.updated SSE event with refreshed overview counts.
func (m *Manager) PublishMonitorUpdated(action, monitorID string) {
	m.publishMonitorUpdated(action, monitorID)
}

func (m *Manager) applyCreatedLocked(mon Monitor) {
	if existing, ok := m.runtimes[mon.ID]; ok && existing.cancelTicker != nil {
		existing.cancelTicker()
		existing.cancelTicker = nil
	}
	rt := &monitorRuntime{
		config:         mon,
		status:         StatusUnknown,
		baselineStatus: StatusUnknown,
		reason:         ReasonNone,
		probes:         []ProbeDiagnostic{},
	}
	m.runtimes[mon.ID] = rt
	if m.started && mon.Enabled {
		m.startTickerLocked(rt)
	}
}

func (m *Manager) applyUpdatedLocked(mon Monitor) {
	rt, exists := m.runtimes[mon.ID]
	if !exists {
		rt = &monitorRuntime{
			config:         mon,
			status:         StatusUnknown,
			baselineStatus: StatusUnknown,
			reason:         ReasonNone,
			probes:         []ProbeDiagnostic{},
		}
		m.runtimes[mon.ID] = rt
	} else {
		prev := rt.config
		rt.config = mon
		m.resetRuntimeForConfigChangeLocked(rt, prev, mon)
	}
	if rt.cancelTicker != nil {
		rt.cancelTicker()
		rt.cancelTicker = nil
	}
	if m.started && mon.Enabled {
		m.startTickerLocked(rt)
	}
}

func (m *Manager) applyDeletedLocked(id string) {
	if rt, ok := m.runtimes[id]; ok {
		if rt.cancelTicker != nil {
			rt.cancelTicker()
			rt.cancelTicker = nil
		}
		rt.configEpoch++
		rt.pendingEvent = nil
		delete(m.runtimes, id)
	}
}

func resetRuntimeStatsLocked(rt *monitorRuntime) {
	rt.configEpoch++
	rt.status = StatusUnknown
	rt.baselineStatus = StatusUnknown
	rt.reason = ReasonNone
	rt.consecutiveFailures = 0
	rt.consecutiveUnhealthy = 0
	rt.consecutiveDegradedRecov = 0
	rt.consecutiveSuccesses = 0
	rt.failedCount = 0
	rt.passedCount = 0
	rt.latencyMS = 0
	rt.packetLossPct = 0
	rt.lastEmittedAt = time.Time{}
	rt.pendingEvent = nil
}

func (m *Manager) resetRuntimeForConfigChangeLocked(rt *monitorRuntime, prevCfg, nextCfg Monitor) {
	resetRuntimeStatsLocked(rt)
	rt.probes = []ProbeDiagnostic{}

	now := m.nowFn()
	keepSwitchProtection := nextCfg.Enabled &&
		prevCfg.Config.Executor == ExecutorRouterCellular &&
		nextCfg.Config.Executor == ExecutorRouterCellular &&
		((rt.awaitingBearerForGrace && now.Before(rt.bearerWaitUntil)) ||
			(!rt.graceUntil.IsZero() && now.Before(rt.graceUntil)) ||
			rt.pausedReason == PausedSwitching ||
			rt.pausedReason == PausedCellularRecovery)

	if !keepSwitchProtection {
		rt.pausedReason = ""
		rt.awaitingBearerForGrace = false
		rt.bearerWaitUntil = time.Time{}
		rt.graceUntil = time.Time{}
	}
}

func (m *Manager) startTickerLocked(rt *monitorRuntime) {
	tctx, cancel := context.WithCancel(m.baseCtx)
	rt.cancelTicker = cancel
	monID := rt.config.ID
	interval := time.Duration(rt.config.Config.IntervalSec) * time.Second
	if interval <= 0 {
		interval = 10 * time.Second
	}

	go func() {
		// Trigger an initial round shortly after start/enable, then every interval.
		m.ExecuteMonitorRound(tctx, monID)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-tctx.Done():
				return
			case <-ticker.C:
				m.ExecuteMonitorRound(tctx, monID)
				// Discard any single buffered overlap tick if this round spanned an interval.
				select {
				case <-ticker.C:
				default:
				}
			}
		}
	}()
}

func (m *Manager) isSwitchActiveLocked() bool {
	return m.activeSwitches > 0 || (m.cell != nil && m.cell.SwitchState() == router.SwitchReconnecting)
}

func (m *Manager) clearExpiredSwitchPauseLocked(rt *monitorRuntime) {
	if rt.pausedReason == PausedSwitching && !rt.awaitingBearerForGrace && !m.isSwitchActiveLocked() {
		rt.pausedReason = ""
	}
}

// ExecuteMonitorRound runs one scheduled probe round for monID, skipping overlapping ticks.
func (m *Manager) ExecuteMonitorRound(ctx context.Context, monID string) {
	m.mu.Lock()
	rt, ok := m.runtimes[monID]
	if !ok || !rt.config.Enabled || rt.roundInFlight {
		m.mu.Unlock()
		return
	}
	now := m.nowFn()
	if m.isSwitchActiveLocked() {
		if rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace {
			m.enterSwitchStartedLocked(rt)
		}
		m.mu.Unlock()
		return
	}
	m.clearExpiredSwitchPauseLocked(rt)
	if rt.pausedReason == PausedPostSwitchGrace {
		if !rt.graceUntil.IsZero() && now.Before(rt.graceUntil) {
			m.mu.Unlock()
			return
		}
		rt.graceUntil = time.Time{}
		rt.pausedReason = ""
	}
	if m.activeRecoveries > 0 && rt.config.Config.Executor == ExecutorRouterCellular {
		changed := false
		if rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace && rt.pausedReason != PausedCellularRecovery && !rt.awaitingBearerForGrace {
			resetRuntimeStatsLocked(rt)
			rt.pausedReason = PausedCellularRecovery
			rt.awaitingBearerForGrace = false
			rt.bearerWaitUntil = time.Time{}
			rt.graceUntil = time.Time{}
			changed = true
		}
		m.mu.Unlock()
		if changed {
			m.publishMonitorUpdated("recovery_started", monID)
		}
		return
	}
	// If awaiting bearer IP readiness and deadline has not passed, promote to Phase B if snapshot is ready.
	if rt.awaitingBearerForGrace {
		if !m.expirePhaseAIfDueLocked(rt, now) && m.tryAdvanceBearerWaitFromSnapshotLocked(rt, now) && rt.pausedReason == PausedPostSwitchGrace {
			m.mu.Unlock()
			return
		}
	}

	rt.roundInFlight = true
	monCfg := rt.config
	startEpoch := rt.configEpoch
	m.mu.Unlock()

	execRes := m.runRoundFn(ctx, monCfg)
	if errors.Is(execRes.Err, context.Canceled) {
		m.mu.Lock()
		if cur, exists := m.runtimes[monID]; exists {
			cur.roundInFlight = false
		}
		m.mu.Unlock()
		return
	}

	m.mu.Lock()
	cur, exists := m.runtimes[monID]
	if !exists {
		m.mu.Unlock()
		return
	}
	cur.roundInFlight = false
	changed := m.applyRoundOutcomeLocked(cur, startEpoch, execRes, m.nowFn())
	m.mu.Unlock()

	if changed {
		m.publishMonitorUpdated("round", monID)
	}
}

func (m *Manager) expirePhaseAIfDueLocked(rt *monitorRuntime, now time.Time) bool {
	if !rt.awaitingBearerForGrace || now.Before(rt.bearerWaitUntil) {
		return false
	}
	rt.awaitingBearerForGrace = false
	rt.bearerWaitUntil = time.Time{}
	if rt.pausedReason == PausedSwitching {
		rt.pausedReason = ""
	}
	return true
}

func (m *Manager) tryAdvanceBearerWaitFromSnapshotLocked(rt *monitorRuntime, now time.Time) bool {
	if m.expirePhaseAIfDueLocked(rt, now) {
		return false
	}
	if !rt.awaitingBearerForGrace || rt.config.Config.Executor != ExecutorRouterCellular {
		return false
	}
	if m.cell == nil {
		return false
	}
	snap, ok := m.cell.LiveSnapshot(5 * time.Second)
	if ok && (snap.CurrentSimSlot == rt.lastSlot || rt.lastSlot == 0) &&
		snap.Network != nil && snap.Network.Up && (len(snap.Network.IPv4) > 0 || len(snap.Network.IPv6) > 0) {
		if rt.lastSlot == 0 && (snap.CurrentSimSlot == 1 || snap.CurrentSimSlot == 2) {
			rt.lastSlot = snap.CurrentSimSlot
		}
		m.enterPostSwitchPhaseBLocked(rt, now)
		return true
	}
	return false
}

func (m *Manager) enterPostSwitchPhaseALocked(rt *monitorRuntime, now time.Time) {
	waitDur := 60 * time.Second
	if m.cell != nil {
		if w := m.cell.SwitchGraceWindow(); w > 0 {
			waitDur = w
		}
	}
	rt.awaitingBearerForGrace = true
	rt.bearerWaitUntil = now.Add(waitDur)
	rt.graceUntil = time.Time{}
	rt.pausedReason = PausedSwitching
}

func (m *Manager) enterPostSwitchPhaseBLocked(rt *monitorRuntime, now time.Time) {
	// Bump configEpoch so any in-flight pre-readiness probe round started during Phase A is discarded on return.
	rt.configEpoch++
	rt.awaitingBearerForGrace = false
	rt.bearerWaitUntil = time.Time{}
	graceSec := rt.config.Config.PostSwitchGraceSec
	if graceSec > 0 {
		rt.graceUntil = now.Add(time.Duration(graceSec) * time.Second)
		rt.pausedReason = PausedPostSwitchGrace
	} else {
		rt.graceUntil = time.Time{}
		rt.pausedReason = ""
	}
}

func (m *Manager) enterSwitchStartedLocked(rt *monitorRuntime) {
	resetRuntimeStatsLocked(rt)
	rt.pausedReason = PausedSwitching
	rt.awaitingBearerForGrace = false
	rt.bearerWaitUntil = time.Time{}
	rt.graceUntil = time.Time{}
	// Preserve rt.lastSlot across switch start!
}

// HandleSwitchLifecycle processes Collector switch start, completion, bearer readiness, and external slot changes.
func (m *Manager) HandleSwitchLifecycle(ev cellular.SwitchLifecycleEvent) {
	m.mu.Lock()
	now := m.nowFn()
	switch ev.Phase {
	case "started":
		m.activeSwitches++
	case "completed":
		if m.activeSwitches > 0 {
			m.activeSwitches--
		}
		if ev.Superseded {
			changed := false
			if !m.isSwitchActiveLocked() {
				for _, rt := range m.runtimes {
					if rt.config.Enabled && rt.pausedReason == PausedSwitching && !rt.awaitingBearerForGrace {
						rt.pausedReason = ""
						changed = true
					}
				}
			}
			m.mu.Unlock()
			if changed {
				m.publishMonitorUpdated("switch_completed", "")
			}
			return
		}
	}
	for _, rt := range m.runtimes {
		if !rt.config.Enabled {
			continue
		}
		switch ev.Phase {
		case "started":
			m.enterSwitchStartedLocked(rt)

		case "completed":
			if ev.Superseded {
				continue
			}
			if !ev.OK && m.isSwitchActiveLocked() {
				m.enterSwitchStartedLocked(rt)
				continue
			}
			resetRuntimeStatsLocked(rt)
			rt.pausedReason = ""
			rt.awaitingBearerForGrace = false
			rt.bearerWaitUntil = time.Time{}
			rt.graceUntil = time.Time{}

			if ev.OK && (ev.Slot == 1 || ev.Slot == 2) {
				rt.lastSlot = ev.Slot
				rt.slot = ev.Slot
			}
			if rt.config.Config.Executor == ExecutorRouterCellular && ev.OK {
				if ev.BearerReady {
					m.enterPostSwitchPhaseBLocked(rt, now)
				} else {
					m.enterPostSwitchPhaseALocked(rt, now)
					m.tryAdvanceBearerWaitFromSnapshotLocked(rt, now)
				}
			}

		case "bearer_ready":
			if rt.config.Config.Executor != ExecutorRouterCellular || !rt.awaitingBearerForGrace {
				continue
			}
			if m.expirePhaseAIfDueLocked(rt, now) {
				continue
			}
			if ev.Slot == 0 || rt.lastSlot == 0 || ev.Slot == rt.lastSlot {
				if ev.Slot == 1 || ev.Slot == 2 {
					rt.lastSlot = ev.Slot
					rt.slot = ev.Slot
				}
				m.enterPostSwitchPhaseBLocked(rt, now)
			}

		case "slot_changed":
			if rt.config.Config.Executor != ExecutorRouterCellular {
				continue
			}
			// Deduplicate when a probe META sample already observed and transitioned to this slot first.
			if (ev.Slot == 1 || ev.Slot == 2) && rt.lastSlot == ev.Slot {
				if rt.awaitingBearerForGrace && !m.expirePhaseAIfDueLocked(rt, now) && ev.BearerReady {
					m.enterPostSwitchPhaseBLocked(rt, now)
				}
				continue
			}
			if ev.Slot == 1 || ev.Slot == 2 {
				rt.lastSlot = ev.Slot
				rt.slot = ev.Slot
			}
			resetRuntimeStatsLocked(rt)
			if ev.BearerReady {
				m.enterPostSwitchPhaseBLocked(rt, now)
			} else {
				m.enterPostSwitchPhaseALocked(rt, now)
			}
		}
	}
	m.mu.Unlock()
	m.publishMonitorUpdated("switch_"+ev.Phase, "")
}

// BeginCellularRecovery temporarily pauses router_cellular monitors and resets accumulating failure streaks
// while a multi-step automation rule (e.g. wait_for_sent + delay + reconnect_data) is executing recovery.
// The returned release function is idempotent and preserves any Switching or PostSwitchGrace state entered meanwhile.
func (m *Manager) BeginCellularRecovery() func() {
	m.mu.Lock()
	m.activeRecoveries++
	changed := false
	for _, rt := range m.runtimes {
		if !rt.config.Enabled || rt.config.Config.Executor != ExecutorRouterCellular {
			continue
		}
		if rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace && rt.pausedReason != PausedCellularRecovery && !rt.awaitingBearerForGrace {
			resetRuntimeStatsLocked(rt)
			rt.pausedReason = PausedCellularRecovery
			rt.awaitingBearerForGrace = false
			rt.bearerWaitUntil = time.Time{}
			rt.graceUntil = time.Time{}
			changed = true
		}
	}
	m.mu.Unlock()
	if changed {
		m.publishMonitorUpdated("recovery_started", "")
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			if m.activeRecoveries > 0 {
				m.activeRecoveries--
			}
			released := false
			if m.activeRecoveries == 0 && m.activeSwitches == 0 {
				for _, rt := range m.runtimes {
					if rt.config.Enabled && rt.pausedReason == PausedCellularRecovery {
						rt.pausedReason = ""
						released = true
					}
				}
			}
			m.mu.Unlock()
			if released {
				m.publishMonitorUpdated("recovery_ended", "")
			}
		})
	}
}

func (m *Manager) applyRoundOutcomeLocked(rt *monitorRuntime, startEpoch uint64, exec BatchExecution, now time.Time) bool {
	if !rt.config.Enabled || rt.configEpoch != startEpoch {
		return false
	}

	// Guard against rounds finishing while a SIM switch, data reconnect, or post-timeout helper guard is active.
	if m.isSwitchActiveLocked() {
		if rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace {
			m.enterSwitchStartedLocked(rt)
		}
		rt.lastCheckedAt = now
		return true
	}
	m.clearExpiredSwitchPauseLocked(rt)

	// 1. Transport or telemetry failure isolation
	if exec.PausedReason == PausedRouterUnreachable || exec.PausedReason == PausedTelemetryUnavailable {
		m.expirePhaseAIfDueLocked(rt, now)
		if rt.pausedReason == PausedPostSwitchGrace && !rt.graceUntil.IsZero() && !now.Before(rt.graceUntil) {
			rt.graceUntil = time.Time{}
			rt.pausedReason = ""
		}
		if !rt.awaitingBearerForGrace && rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace && rt.pausedReason != PausedCellularRecovery {
			rt.pausedReason = exec.PausedReason
		}
		rt.lastCheckedAt = now
		return true
	}

	// Guard against rounds finishing while a multi-step cellular recovery workflow is paused ahead of reconnect/switch.
	if m.activeRecoveries > 0 && rt.config.Config.Executor == ExecutorRouterCellular {
		if rt.pausedReason != PausedSwitching && rt.pausedReason != PausedPostSwitchGrace && rt.pausedReason != PausedCellularRecovery && !rt.awaitingBearerForGrace {
			resetRuntimeStatsLocked(rt)
			rt.pausedReason = PausedCellularRecovery
			rt.awaitingBearerForGrace = false
			rt.bearerWaitUntil = time.Time{}
			rt.graceUntil = time.Time{}
		}
		rt.lastCheckedAt = now
		return true
	}

	// 2. Cellular slot seeding & external slot-change detection
	if rt.config.Config.Executor == ExecutorRouterCellular {
		if exec.Meta.Slot == 1 || exec.Meta.Slot == 2 {
			if rt.lastSlot == 0 {
				// First-sample seeding: initialize without resetting or entering switch grace.
				rt.lastSlot = exec.Meta.Slot
			} else if rt.lastSlot != exec.Meta.Slot {
				// Externally observed slot switch via META
				rt.lastSlot = exec.Meta.Slot
				rt.slot = exec.Meta.Slot
				resetRuntimeStatsLocked(rt)
				bearerReady := exec.Meta.Up && (exec.Meta.IPv4 != "" || exec.Meta.IPv6 != "")
				if bearerReady {
					m.enterPostSwitchPhaseBLocked(rt, now)
				} else {
					m.enterPostSwitchPhaseALocked(rt, now)
				}
				rt.lastCheckedAt = now
				return true
			}
		}

		// Phase A bearer-IP wait handling: enforce bounded deadline BEFORE checking bearer readiness.
		if rt.awaitingBearerForGrace {
			if m.expirePhaseAIfDueLocked(rt, now) {
				// Bounded Phase A expired without IP before this round: skip Phase B and evaluate immediately.
			} else {
				bearerReady := exec.Meta.Up && exec.Meta.Interface != "" && (exec.Meta.IPv4 != "" || exec.Meta.IPv6 != "")
				if bearerReady {
					m.enterPostSwitchPhaseBLocked(rt, now)
					if rt.pausedReason == PausedPostSwitchGrace {
						// Phase B active: discard this round until grace elapses
						rt.lastCheckedAt = now
						return true
					}
					// post_switch_grace_sec == 0 -> fall through and evaluate this ready round immediately!
				} else {
					rt.pausedReason = PausedSwitching
					rt.lastCheckedAt = now
					return true
				}
			}
		}

		if rt.pausedReason == PausedPostSwitchGrace {
			if !rt.graceUntil.IsZero() && now.Before(rt.graceUntil) {
				rt.lastCheckedAt = now
				return true
			}
			rt.graceUntil = time.Time{}
			rt.pausedReason = ""
		}
	}

	// Clear any transient pause reason (e.g. router_unreachable / telemetry_unavailable)
	rt.pausedReason = ""
	rt.lastCheckedAt = now

	// Update live slot/interface and per-probe diagnostics
	if exec.Meta.Slot == 1 || exec.Meta.Slot == 2 {
		rt.slot = exec.Meta.Slot
	} else {
		rt.slot = 0
	}
	if rt.config.Config.Executor == ExecutorRouterCellular {
		rt.iface = exec.Meta.Interface
	} else {
		rt.iface = ""
	}

	agg := AggregateRound(rt.config.Config, exec.Probes, exec.Meta)
	rt.reason = agg.Reason
	rt.passedCount = agg.PassedCount
	rt.failedCount = agg.FailedCount
	rt.latencyMS = agg.LatencyMS
	rt.packetLossPct = agg.PacketLossPct
	rt.probes = agg.Diagnostics

	// 3. Complete Hysteresis State Machine
	var emitted bool
	prevStatus := rt.status
	switch agg.Outcome {
	case "healthy":
		rt.consecutiveSuccesses++
		rt.consecutiveFailures = 0
		rt.consecutiveUnhealthy = 0
		rt.consecutiveDegradedRecov = 0
		if rt.status != StatusOnline && rt.consecutiveSuccesses >= rt.config.Config.RecoverThreshold {
			rt.status = StatusOnline
			rt.lastTransitionAt = now
			if prevStatus == StatusUnknown {
				rt.baselineStatus = StatusOnline
			} else {
				m.enqueueTransitionEventLocked(rt, StatusOnline, false, now)
				emitted = true
			}
		}

	case "degraded":
		rt.consecutiveUnhealthy++
		rt.consecutiveFailures = 0
		rt.consecutiveSuccesses = 0
		if rt.status == StatusOffline {
			rt.consecutiveDegradedRecov++
			if rt.consecutiveDegradedRecov >= rt.config.Config.RecoverThreshold {
				rt.status = StatusDegraded
				rt.consecutiveDegradedRecov = 0
				rt.lastTransitionAt = now
				m.enqueueTransitionEventLocked(rt, StatusDegraded, false, now)
				emitted = true
			}
		} else if rt.status != StatusDegraded && rt.consecutiveUnhealthy >= rt.config.Config.FailThreshold {
			rt.status = StatusDegraded
			rt.lastTransitionAt = now
			m.enqueueTransitionEventLocked(rt, StatusDegraded, false, now)
			emitted = true
		}

	case "failed":
		rt.consecutiveFailures++
		rt.consecutiveUnhealthy++
		rt.consecutiveSuccesses = 0
		rt.consecutiveDegradedRecov = 0
		if rt.status != StatusOffline && rt.consecutiveFailures >= rt.config.Config.FailThreshold {
			rt.status = StatusOffline
			rt.lastTransitionAt = now
			rt.lastEmittedAt = now
			m.enqueueTransitionEventLocked(rt, StatusOffline, false, now)
			emitted = true
		} else if rt.status != StatusOffline && rt.status != StatusDegraded && rt.consecutiveUnhealthy >= rt.config.Config.FailThreshold {
			rt.status = StatusDegraded
			rt.lastTransitionAt = now
			m.enqueueTransitionEventLocked(rt, StatusDegraded, false, now)
			emitted = true
		}
	}

	// 4. Sustained-offline repeat check runs after steps 1-3 on EVERY non-paused round while status == offline.
	repSec := rt.config.Config.RepeatIntervalSec
	if !emitted && rt.status == StatusOffline && repSec > 0 {
		if rt.lastEmittedAt.IsZero() || now.Sub(rt.lastEmittedAt) >= time.Duration(repSec)*time.Second {
			rt.lastEmittedAt = now
			m.enqueueTransitionEventLocked(rt, StatusOffline, true, now)
		}
	}

	return true
}

func (m *Manager) enqueueTransitionEventLocked(rt *monitorRuntime, status string, isRepeat bool, now time.Time) {
	ev := MonitorEvent{
		EventID:             uuid.NewString(),
		MonitorID:           rt.config.ID,
		RuleID:              rt.config.RuleID,
		Name:                rt.config.Name,
		Status:              status,
		Reason:              rt.reason,
		Slot:                rt.slot,
		Interface:           rt.iface,
		ConsecutiveFailures: rt.consecutiveFailures,
		FailedCount:         rt.failedCount,
		PassedCount:         rt.passedCount,
		LatencyMS:           rt.latencyMS,
		PacketLossPct:       rt.packetLossPct,
		Epoch:               rt.configEpoch,
		IsRepeat:            isRepeat,
	}

	if rt.pendingEvent == nil {
		if isRepeat {
			ev.PrevStatus = StatusOffline
		} else {
			ev.PrevStatus = rt.baselineStatus
		}
		rt.pendingEvent = &ev
		m.scheduleDispatchLocked(rt.config.ID)
		return
	}

	// Coalesce onto existing queued event without losing true baseline PrevStatus.
	if isRepeat {
		// Preserve queued Status & PrevStatus (never overwrite an un-dispatched online->offline edge with offline->offline).
		prev := rt.pendingEvent.PrevStatus
		curStatus := rt.pendingEvent.Status
		ev.PrevStatus = prev
		ev.Status = curStatus
		ev.IsRepeat = rt.pendingEvent.IsRepeat
		rt.pendingEvent = &ev
		return
	}

	if rt.baselineStatus == StatusUnknown && status == StatusOnline {
		rt.baselineStatus = StatusOnline
		rt.pendingEvent = nil
		return
	}
	if status == rt.baselineStatus {
		rt.pendingEvent = nil
		return
	}

	ev.PrevStatus = rt.baselineStatus
	rt.pendingEvent = &ev
}

func (m *Manager) scheduleDispatchLocked(monID string) {
	for _, id := range m.dispatchQueue {
		if id == monID {
			goto notify
		}
	}
	m.dispatchQueue = append(m.dispatchQueue, monID)
notify:
	select {
	case m.dispatchNotify <- struct{}{}:
	default:
	}
}

func (m *Manager) dispatchLoop(ctx context.Context) {
	for {
		if !m.dispatchOne(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-m.dispatchNotify:
			}
		}
	}
}

// dispatchOne pops and dispatches at most one queued MonitorEvent. Exposed to tests for deterministic synchronous dispatch.
func (m *Manager) dispatchOne(ctx context.Context) bool {
	m.mu.Lock()
	var (
		ev      *MonitorEvent
		handler func(context.Context, MonitorEvent)
	)
	for len(m.dispatchQueue) > 0 {
		id := m.dispatchQueue[0]
		m.dispatchQueue = m.dispatchQueue[1:]
		rt, ok := m.runtimes[id]
		if !ok || rt.pendingEvent == nil {
			continue
		}
		cand := *rt.pendingEvent
		rt.pendingEvent = nil

		if cand.Epoch != rt.configEpoch || !rt.config.Enabled {
			continue
		}
		if rt.config.Config.Executor == ExecutorRouterCellular {
			if m.isSwitchActiveLocked() {
				continue
			}
			if cand.Slot != 0 && rt.lastSlot != 0 && cand.Slot != rt.lastSlot {
				continue
			}
			if m.cell != nil {
				if snap, ok := m.cell.LiveSnapshot(5 * time.Second); ok && cand.Slot != 0 && snap.CurrentSimSlot != 0 && cand.Slot != snap.CurrentSimSlot {
					continue
				}
			}
		}
		// Commit baselineStatus BEFORE releasing Manager.mu so concurrent rounds compare against the in-flight transition.
		rt.baselineStatus = cand.Status
		ev = &cand
		handler = m.onMonitorEvent
		break
	}
	m.mu.Unlock()

	if ev == nil {
		return false
	}
	if handler != nil {
		handler(ctx, *ev)
	}
	return true
}

// RoundAggregation holds the deterministic outcome, reason, and metrics for one round.
type RoundAggregation struct {
	Outcome       string // healthy | degraded | failed
	Reason        string
	PassedCount   int
	FailedCount   int
	LatencyMS     int
	PacketLossPct int
	Diagnostics   []ProbeDiagnostic
}

// AggregateRound computes deterministic round classification and metrics per design.md.
func AggregateRound(cfg MonitorConfig, outcomes []BatchProbeOutcome, meta BatchMetadata) RoundAggregation {
	n := len(cfg.Probes)
	diags := make([]ProbeDiagnostic, n)
	var (
		passCnt      int
		degCnt       int
		failCnt      int
		maxLat       int
		maxLoss      int
		hasICMP      bool
		allFailedIF  = true
		failedProtos = make(map[string]struct{})
		degHasLoss   bool
	)

	for i, p := range cfg.Probes {
		var o BatchProbeOutcome
		if i < len(outcomes) {
			o = outcomes[i]
		} else {
			o = BatchProbeOutcome{Index: i, State: "fail", Reason: "timeout"}
		}
		if o.State == "" {
			o.State = "fail"
		}
		if o.Reason == "" {
			if o.State == "pass" {
				o.Reason = "ok"
			} else {
				o.Reason = "failed"
			}
		}

		diags[i] = ProbeDiagnostic{
			Index:      i,
			Type:       p.Type,
			Name:       p.Name,
			Target:     p.TargetDisplay(),
			State:      o.State,
			Reason:     o.Reason,
			LatencyMS:  o.LatencyMS,
			HTTPStatus: o.HTTPStatus,
			LossPct:    o.LossPct,
			ResolvedIP: o.ResolvedIP,
		}

		if p.Type == ProbeTypeICMP {
			hasICMP = true
			if o.LossPct > maxLoss {
				maxLoss = o.LossPct
			}
			if o.State == "fail" && o.Reason == ReasonInterfaceDown {
				maxLoss = 100
				diags[i].LossPct = 100
			}
		}

		switch o.State {
		case "pass":
			passCnt++
			allFailedIF = false
			if o.LatencyMS > maxLat {
				maxLat = o.LatencyMS
			}
		case "degraded":
			degCnt++
			allFailedIF = false
			if o.LatencyMS > maxLat {
				maxLat = o.LatencyMS
			}
			if p.Type == ProbeTypeICMP && o.LossPct > p.MaxLossPct {
				degHasLoss = true
			}
		default:
			failCnt++
			if o.Reason != ReasonInterfaceDown {
				allFailedIF = false
			}
			failedProtos[p.Type] = struct{}{}
		}
	}

	if cfg.Executor == ExecutorRouterCellular && (!meta.Up || meta.Interface == "" || (meta.IPv4 == "" && meta.IPv6 == "")) {
		if hasICMP {
			maxLoss = 100
		} else {
			maxLoss = 0
		}
		return RoundAggregation{
			Outcome:       "failed",
			Reason:        ReasonInterfaceDown,
			PassedCount:   0,
			FailedCount:   n,
			LatencyMS:     0,
			PacketLossPct: maxLoss,
			Diagnostics:   diags,
		}
	}

	var outcome string
	if cfg.Policy == PolicyAllPass {
		switch {
		case failCnt > 0:
			outcome = "failed"
		case degCnt > 0:
			outcome = "degraded"
		default:
			outcome = "healthy"
		}
	} else {
		switch {
		case passCnt >= 1:
			outcome = "healthy"
		case degCnt >= 1:
			outcome = "degraded"
		default:
			outcome = "failed"
		}
	}

	var reason string
	switch outcome {
	case "healthy":
		reason = ReasonNone
	case "degraded":
		if degHasLoss {
			reason = ReasonPacketLoss
		} else {
			reason = ReasonHighLatency
		}
	default:
		if allFailedIF && failCnt > 0 {
			reason = ReasonInterfaceDown
		} else if len(failedProtos) == 1 {
			for proto := range failedProtos {
				switch proto {
				case ProbeTypeHTTP:
					reason = ReasonHTTPFailed
				case ProbeTypeDNS:
					reason = ReasonDNSFailed
				case ProbeTypeICMP:
					reason = ReasonICMPFailed
				case ProbeTypeTCP:
					reason = ReasonTCPFailed
				default:
					reason = ReasonMultiFailed
				}
			}
		} else {
			reason = ReasonMultiFailed
		}
	}

	return RoundAggregation{
		Outcome:       outcome,
		Reason:        reason,
		PassedCount:   passCnt + degCnt,
		FailedCount:   failCnt,
		LatencyMS:     maxLat,
		PacketLossPct: maxLoss,
		Diagnostics:   diags,
	}
}

// ListViews returns persisted monitor configs combined with live runtime snapshots and referencing rules.
func (m *Manager) ListViews() ([]MonitorView, error) {
	mons, err := m.store.List()
	if err != nil {
		return nil, err
	}
	refsMap, err := m.store.ReferencesByMonitor(mons)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	views := make([]MonitorView, 0, len(mons))
	for _, mon := range mons {
		rtSnap := MonitorRuntimeStatus{
			Status: StatusUnknown,
			Reason: ReasonNone,
			Probes: []ProbeDiagnostic{},
		}
		if rt, ok := m.runtimes[mon.ID]; ok {
			m.clearExpiredSwitchPauseLocked(rt)
			rtSnap = snapshotRuntimeLocked(rt)
		}
		usedBy := refsMap[mon.ID]
		if usedBy == nil {
			usedBy = []Reference{}
		}
		views = append(views, MonitorView{
			Monitor: mon,
			Runtime: rtSnap,
			UsedBy:  usedBy,
		})
	}
	return views, nil
}

// GetView returns a single Monitor combined with live runtime snapshot and referencing rules.
func (m *Manager) GetView(id string) (*MonitorView, error) {
	mon, err := m.store.Get(id)
	if err != nil {
		return nil, err
	}
	refsMap, err := m.store.ReferencesByMonitor([]Monitor{*mon})
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	rtSnap := MonitorRuntimeStatus{
		Status: StatusUnknown,
		Reason: ReasonNone,
		Probes: []ProbeDiagnostic{},
	}
	if rt, ok := m.runtimes[mon.ID]; ok {
		m.clearExpiredSwitchPauseLocked(rt)
		rtSnap = snapshotRuntimeLocked(rt)
	}
	m.mu.Unlock()
	usedBy := refsMap[mon.ID]
	if usedBy == nil {
		usedBy = []Reference{}
	}
	return &MonitorView{
		Monitor: *mon,
		Runtime: rtSnap,
		UsedBy:  usedBy,
	}, nil
}

// GetMonitorMeta implements rules.MonitorLookup for fast UUID -> (rule_id, name) resolution.
func (m *Manager) GetMonitorMeta(id string) (ruleID, name string, err error) {
	m.mu.Lock()
	if rt, ok := m.runtimes[id]; ok {
		ruleID, name = rt.config.RuleID, rt.config.Name
		m.mu.Unlock()
		return ruleID, name, nil
	}
	m.mu.Unlock()
	mon, err := m.store.Get(id)
	if err != nil {
		return "", "", err
	}
	return mon.RuleID, mon.Name, nil
}

// OverviewCounts returns exhaustive live monitor buckets guaranteeing enabled == online+degraded+offline+unknown+paused.
func (m *Manager) OverviewCounts() OverviewCounts {
	m.mu.Lock()
	if m.started || len(m.runtimes) > 0 {
		var counts OverviewCounts
		counts.Total = len(m.runtimes)
		for _, rt := range m.runtimes {
			if !rt.config.Enabled {
				continue
			}
			counts.Enabled++
			m.clearExpiredSwitchPauseLocked(rt)
			countRuntimeBucketLocked(rt, &counts)
		}
		m.mu.Unlock()
		return counts
	}
	m.mu.Unlock()

	mons, err := m.store.List()
	if err != nil {
		return OverviewCounts{}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var counts OverviewCounts
	counts.Total = len(mons)
	for _, mon := range mons {
		if !mon.Enabled {
			continue
		}
		counts.Enabled++
		rt, ok := m.runtimes[mon.ID]
		if !ok {
			counts.Unknown++
			continue
		}
		countRuntimeBucketLocked(rt, &counts)
	}
	return counts
}

func countRuntimeBucketLocked(rt *monitorRuntime, counts *OverviewCounts) {
	if rt.pausedReason != "" {
		counts.Paused++
		return
	}
	switch rt.status {
	case StatusOnline:
		counts.Online++
	case StatusDegraded:
		counts.Degraded++
	case StatusOffline:
		counts.Offline++
	default:
		counts.Unknown++
	}
}

// TestSaved executes a non-mutating single-round test for an existing Monitor.
func (m *Manager) TestSaved(ctx context.Context, id string) (*TestResult, error) {
	mon, err := m.store.Get(id)
	if err != nil {
		return nil, err
	}
	return m.runNonMutatingTest(ctx, *mon), nil
}

// TestDraft validates a draft SaveRequest and executes a non-mutating single-round test.
func (m *Manager) TestDraft(ctx context.Context, req SaveRequest) (*TestResult, error) {
	name, rid, enabled, cfg, err := NormalizeAndValidateSave(req, true)
	if err != nil {
		return nil, err
	}
	return m.runNonMutatingTest(ctx, Monitor{
		Name:    name,
		RuleID:  rid,
		Enabled: enabled,
		Config:  cfg,
	}), nil
}

func (m *Manager) runNonMutatingTest(ctx context.Context, mon Monitor) *TestResult {
	start := time.Now()
	exec := m.runRoundFn(ctx, mon)
	dur := time.Since(start).Milliseconds()

	if exec.PausedReason == PausedRouterUnreachable {
		msg := "Router SSH endpoint unavailable"
		if exec.Err != nil {
			msg = exec.Err.Error()
			if m.redactor != nil {
				msg = m.redactor.ScrubString(msg)
			}
		}
		return &TestResult{
			Outcome:    PausedRouterUnreachable,
			Reason:     PausedRouterUnreachable,
			DurationMS: dur,
			Probes:     []ProbeDiagnostic{},
			Message:    msg,
		}
	}
	if exec.PausedReason == PausedTelemetryUnavailable {
		return &TestResult{
			Outcome:    PausedTelemetryUnavailable,
			Reason:     PausedTelemetryUnavailable,
			DurationMS: dur,
			Probes:     []ProbeDiagnostic{},
			Message:    "Cellular modem/interface ubus telemetry unavailable",
		}
	}

	agg := AggregateRound(mon.Config, exec.Probes, exec.Meta)
	outcome := agg.Outcome
	if agg.Reason == ReasonInterfaceDown {
		outcome = ReasonInterfaceDown
	}
	iface := ""
	if mon.Config.Executor == ExecutorRouterCellular {
		iface = exec.Meta.Interface
	}
	return &TestResult{
		Outcome:       outcome,
		Reason:        agg.Reason,
		Slot:          exec.Meta.Slot,
		Interface:     iface,
		PassedCount:   agg.PassedCount,
		FailedCount:   agg.FailedCount,
		LatencyMS:     agg.LatencyMS,
		PacketLossPct: agg.PacketLossPct,
		DurationMS:    dur,
		Probes:        agg.Diagnostics,
	}
}

func snapshotRuntimeLocked(rt *monitorRuntime) MonitorRuntimeStatus {
	probes := make([]ProbeDiagnostic, len(rt.probes))
	copy(probes, rt.probes)
	var checkedAt, transAt string
	if !rt.lastCheckedAt.IsZero() {
		checkedAt = rt.lastCheckedAt.Format(time.RFC3339)
	}
	if !rt.lastTransitionAt.IsZero() {
		transAt = rt.lastTransitionAt.Format(time.RFC3339)
	}
	return MonitorRuntimeStatus{
		Status:              rt.status,
		PausedReason:        rt.pausedReason,
		Reason:              rt.reason,
		Slot:                rt.slot,
		Interface:           rt.iface,
		ConsecutiveFailures: rt.consecutiveFailures,
		FailedCount:         rt.failedCount,
		PassedCount:         rt.passedCount,
		LatencyMS:           rt.latencyMS,
		PacketLossPct:       rt.packetLossPct,
		LastCheckedAt:       checkedAt,
		LastTransitionAt:    transAt,
		Probes:              probes,
	}
}

func (m *Manager) publishMonitorUpdated(action, monitorID string) {
	if m.broker == nil {
		return
	}
	m.broker.Publish("monitor.updated", map[string]any{
		"action":     action,
		"monitor_id": monitorID,
		"counts":     m.OverviewCounts(),
	})
}
