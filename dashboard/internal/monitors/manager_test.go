package monitors

import (
	"context"
	"sync"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/router"
)

type fakeCellularSource struct {
	mu         sync.Mutex
	snap       cellular.Snapshot
	hasSnap    bool
	graceWin   time.Duration
	switchStat string
}

func (f *fakeCellularSource) LiveSnapshot(time.Duration) (cellular.Snapshot, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, f.hasSnap
}

func (f *fakeCellularSource) SwitchGraceWindow() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.graceWin <= 0 {
		return 60 * time.Second
	}
	return f.graceWin
}

func (f *fakeCellularSource) SwitchState() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.switchStat == "" {
		return router.SwitchIdle
	}
	return f.switchStat
}

func newTestManager(t *testing.T, cell *fakeCellularSource) (*Store, *Manager, *time.Time, func() BatchExecution, *[]BatchExecution) {
	t.Helper()
	store := openTestDB(t)
	broker := events.NewBroker()
	mgr := NewManagerWithDeps(store, nil, cell, broker, nil, nil)
	now := time.Unix(1700000000, 0).UTC()
	mgr.nowFn = func() time.Time { return now }

	var queue []BatchExecution
	mgr.runRoundFn = func(context.Context, Monitor) BatchExecution {
		if len(queue) == 0 {
			return BatchExecution{
				Meta: BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", DNSv4: "10.0.0.1", TelemetryOK: true},
				Probes: []BatchProbeOutcome{
					{Index: 0, State: "pass", Reason: "ok", LatencyMS: 20, HTTPStatus: 204},
				},
			}
		}
		ev := queue[0]
		queue = queue[1:]
		return ev
	}
	return store, mgr, &now, nil, &queue
}

func createTestHTTPMonitor(t *testing.T, store *Store, mgr *Manager, ruleID string, graceSec int, repeatSec int) Monitor {
	t.Helper()
	m, err := store.Create(SaveRequest{
		Name:               "Mon " + ruleID,
		RuleID:             ruleID,
		FailThreshold:      intPtr(3),
		RecoverThreshold:   intPtr(2),
		PostSwitchGraceSec: intPtr(graceSec),
		RepeatIntervalSec:  intPtr(repeatSec),
		Probes: []ProbeInput{
			{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

func TestManagerHysteresisFreshOfflineRepeatAndMixedTransitions(t *testing.T) {
	cell := &fakeCellularSource{
		hasSnap: true,
		snap:    cellular.Snapshot{Available: true, CurrentSimSlot: 1, Network: &cellular.NetworkSessionInfo{Up: true, IPv4: []string{"10.0.0.2/29"}}},
	}
	store, mgr, now, _, queue := newTestManager(t, cell)

	var dispatched []MonitorEvent
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		dispatched = append(dispatched, ev)
	})

	mon := createTestHTTPMonitor(t, store, mgr, "wan_health", 15, 60)

	metaOK := BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", DNSv4: "10.0.0.1", TelemetryOK: true}
	healthy := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 20, HTTPStatus: 204}}}
	degraded := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "degraded", Reason: ReasonHighLatency, LatencyMS: 950, HTTPStatus: 204}}}
	failed := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "timeout", LatencyMS: 5000}}}

	// 1. Fresh monitor goes straight to offline (fail x3) -> emits unknown -> offline
	*queue = append(*queue, failed, failed, failed)
	for i := 0; i < 3; i++ {
		*now = now.Add(10 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
		mgr.dispatchOne(context.Background())
	}
	if len(dispatched) != 1 || dispatched[0].PrevStatus != StatusUnknown || dispatched[0].Status != StatusOffline || dispatched[0].Slot != 1 {
		t.Fatalf("expected unknown->offline emission on fresh monitor, got %+v", dispatched)
	}

	// 2. Sustained offline with non-recovering healthy round (1 < recover_threshold=2) after 60s still triggers repeat!
	*now = now.Add(60 * time.Second)
	*queue = append(*queue, healthy)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	mgr.dispatchOne(context.Background())
	if len(dispatched) != 2 || dispatched[1].PrevStatus != StatusOffline || dispatched[1].Status != StatusOffline || !dispatched[1].IsRepeat {
		t.Fatalf("expected repeat offline event even on 1 non-recovering healthy round, got %+v", dispatched)
	}

	// 3. Recovery offline -> degraded (2 degraded rounds) -> online (2 healthy rounds)
	*queue = append(*queue, degraded, degraded, healthy, healthy)
	for i := 0; i < 4; i++ {
		*now = now.Add(10 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
		mgr.dispatchOne(context.Background())
	}
	if len(dispatched) != 4 ||
		dispatched[2].PrevStatus != StatusOffline || dispatched[2].Status != StatusDegraded ||
		dispatched[3].PrevStatus != StatusDegraded || dispatched[3].Status != StatusOnline {
		t.Fatalf("expected offline->degraded->online transitions, got %+v", dispatched)
	}

	// 4. Mixed sequence online -> failed, failed, degraded -> transitions to degraded (consecutive_failures == 0)
	*queue = append(*queue, failed, failed, degraded)
	for i := 0; i < 3; i++ {
		*now = now.Add(10 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
		mgr.dispatchOne(context.Background())
	}
	if len(dispatched) != 5 || dispatched[4].PrevStatus != StatusOnline || dispatched[4].Status != StatusDegraded || dispatched[4].ConsecutiveFailures != 0 {
		t.Fatalf("expected online->degraded with consecutive_failures=0, got %+v", dispatched)
	}

	// 5. ubus metadata timeout & SSH disconnect isolate counters without emitting events
	mgr.mu.Lock()
	mgr.runtimes[mon.ID].status = StatusOnline
	mgr.runtimes[mon.ID].baselineStatus = StatusOnline
	mgr.runtimes[mon.ID].consecutiveFailures = 0
	mgr.mu.Unlock()
	*queue = append(*queue,
		BatchExecution{PausedReason: PausedTelemetryUnavailable},
		BatchExecution{PausedReason: PausedRouterUnreachable},
	)
	for i := 0; i < 2; i++ {
		*now = now.Add(10 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
		mgr.dispatchOne(context.Background())
	}
	views, _ := mgr.ListViews()
	if views[0].Runtime.Status != StatusOnline || views[0].Runtime.PausedReason != PausedRouterUnreachable || views[0].Runtime.ConsecutiveFailures != 0 || len(dispatched) != 5 {
		t.Fatalf("expected paused isolation preserving StatusOnline & 0 failures, got runtime=%+v dispatched=%d", views[0].Runtime, len(dispatched))
	}
}

func TestManagerCoalescingInFlightOverlapS1AndS2AndCRUDReset(t *testing.T) {
	cell := &fakeCellularSource{
		hasSnap: true,
		snap:    cellular.Snapshot{Available: true, CurrentSimSlot: 1, Network: &cellular.NetworkSessionInfo{Up: true, IPv4: []string{"10.0.0.2/29"}}},
	}
	store, mgr, now, _, queue := newTestManager(t, cell)
	mon := createTestHTTPMonitor(t, store, mgr, "coalesce_mon", 0, 0)

	metaOK := BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", DNSv4: "10.0.0.1", TelemetryOK: true}
	healthy := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 10, HTTPStatus: 204}}}
	degraded := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "degraded", Reason: ReasonHighLatency, LatencyMS: 900, HTTPStatus: 204}}}
	failed := BatchExecution{Meta: metaOK, Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "timeout", LatencyMS: 5000}}}

	inDispatch := make(chan struct{})
	releaseDispatch := make(chan struct{})
	var mu sync.Mutex
	var got []MonitorEvent
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		mu.Lock()
		got = append(got, ev)
		idx := len(got)
		mu.Unlock()
		if idx == 1 || idx == 3 {
			inDispatch <- struct{}{}
			<-releaseDispatch
		}
	})

	// S1: Start offline, begin dispatching offline->online, and while in flight go online->degraded->offline.
	// Step A: reach offline first (fail x3), dispatch and drain
	*queue = append(*queue, failed, failed, failed)
	for i := 0; i < 3; i++ {
		*now = now.Add(5 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	// Make it go online -> triggers dispatch #1 (blocks inside handler)
	*queue = append(*queue, healthy, healthy)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	// Drain initial offline event first before S1 test!
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	})
	mgr.dispatchOne(context.Background()) // dispatches unknown->offline, baseline=offline
	got = nil

	// Reinstall blocking handler for offline->online (idx==1)
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		mu.Lock()
		got = append(got, ev)
		n := len(got)
		mu.Unlock()
		if n == 1 {
			inDispatch <- struct{}{}
			<-releaseDispatch
		}
	})
	// Now offline -> online (2 healthy rounds -> queues offline->online)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	done1 := make(chan bool, 1)
	go func() { done1 <- mgr.dispatchOne(context.Background()) }()
	<-inDispatch // offline->online is now IN-FLIGHT; baselineStatus committed to "online"!

	// While offline->online is in flight, degrade x3 then fail x3 -> queued as online -> offline
	*queue = append(*queue, degraded, degraded, degraded, failed, failed, failed)
	for i := 0; i < 6; i++ {
		*now = now.Add(5 * time.Second)
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	releaseDispatch <- struct{}{}
	<-done1
	mgr.dispatchOne(context.Background())

	mu.Lock()
	if len(got) != 2 || got[0].Status != StatusOnline || got[1].PrevStatus != StatusOnline || got[1].Status != StatusOffline {
		mu.Unlock()
		t.Fatalf("S1 failed: expected [offline->online, online->offline], got %+v", got)
	}
	got = nil
	mu.Unlock()

	// S2: online -> degraded in flight while degraded -> offline happens, then online -> offline -> online cancels queued event
	mgr.mu.Lock()
	mgr.runtimes[mon.ID].status = StatusOnline
	mgr.runtimes[mon.ID].baselineStatus = StatusOnline
	mgr.runtimes[mon.ID].consecutiveFailures = 0
	mgr.runtimes[mon.ID].consecutiveUnhealthy = 0
	mgr.mu.Unlock()

	*queue = append(*queue, degraded, degraded, degraded)
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	done2 := make(chan bool, 1)
	go func() { done2 <- mgr.dispatchOne(context.Background()) }()
	<-inDispatch // online->degraded in flight, baselineStatus committed to "degraded"

	*queue = append(*queue, failed, failed, failed)
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	releaseDispatch <- struct{}{}
	<-done2
	mgr.dispatchOne(context.Background())
	mu.Lock()
	if len(got) != 2 || got[0].Status != StatusDegraded || got[1].PrevStatus != StatusDegraded || got[1].Status != StatusOffline {
		mu.Unlock()
		t.Fatalf("S2 failed: expected [online->degraded, degraded->offline], got %+v", got)
	}
	got = nil
	mu.Unlock()

	// Queue an event then edit/disable monitor -> runtime resets & pending event invalidated
	*queue = append(*queue, healthy, healthy)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	_, err := store.Update(mon.ID, SaveRequest{
		Name:    mon.Name,
		RuleID:  mon.RuleID,
		Enabled: boolPtr(false),
		Probes:  []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgr.dispatchOne(context.Background()) {
		t.Fatalf("expected queued event to be invalidated after disable/edit")
	}
	// Re-enable -> first recovery to online is silent (unknown -> online)
	if _, err := store.Update(mon.ID, SaveRequest{
		Name:    mon.Name,
		RuleID:  mon.RuleID,
		Enabled: boolPtr(true),
		Probes:  []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	}); err != nil {
		t.Fatal(err)
	}
	*queue = append(*queue, healthy, healthy)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	if mgr.dispatchOne(context.Background()) || len(got) != 0 {
		t.Fatalf("expected silent unknown->online after edit/re-enable, got %+v", got)
	}
}

func TestManagerSwitchGraceAnchoringAndBrokenAPNExpiry(t *testing.T) {
	cell := &fakeCellularSource{
		graceWin: 60 * time.Second,
		hasSnap:  true,
		snap:     cellular.Snapshot{Available: true, CurrentSimSlot: 1, Network: &cellular.NetworkSessionInfo{Up: true, IPv4: []string{"10.0.0.2/29"}}},
	}
	store, mgr, now, _, queue := newTestManager(t, cell)

	var got []MonitorEvent
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		got = append(got, ev)
	})

	monGrace := createTestHTTPMonitor(t, store, mgr, "mon_grace", 15, 0)
	monZero := createTestHTTPMonitor(t, store, mgr, "mon_zero", 0, 0)

	// Seed both monitors on Slot 1
	metaSlot1 := BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", DNSv4: "10.0.0.1", TelemetryOK: true}
	pass1 := BatchExecution{Meta: metaSlot1, Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 10, HTTPStatus: 204}}}
	*queue = append(*queue, pass1, pass1)
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID)
	mgr.ExecuteMonitorRound(context.Background(), monZero.ID)

	// 1. Dormant Slot 2 SetSlotType completes reporting Slot=1 -> preserves Slot 1 last_slot!
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindSlotType, Slot: 1, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindSlotType, Slot: 1, PrevSlot: 1, BearerReady: true, OK: true})
	mgr.mu.Lock()
	if mgr.runtimes[monGrace.ID].lastSlot != 1 {
		mgr.mu.Unlock()
		t.Fatalf("expected SetSlotType to preserve Slot 1 lastSlot, got %d", mgr.runtimes[monGrace.ID].lastSlot)
	}
	mgr.mu.Unlock()

	// 2. Manual SIM switch to Slot 2 completes with BearerReady=false (delayed IP assignment after CM status 7)
	// Both monGrace (grace=15) and monZero (grace=0) MUST enter Phase A (switching) until IP appears!
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})

	*now = now.Add(10 * time.Second)
	metaSlot2NoIP := BatchMetadata{Slot: 2, Up: false, Interface: "", TelemetryOK: true}
	down2 := BatchExecution{Meta: metaSlot2NoIP, Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: ReasonInterfaceDown}}}
	*queue = append(*queue, down2, down2)
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID)
	mgr.ExecuteMonitorRound(context.Background(), monZero.ID)
	mgr.mu.Lock()
	if mgr.runtimes[monGrace.ID].pausedReason != PausedSwitching || mgr.runtimes[monZero.ID].pausedReason != PausedSwitching ||
		mgr.runtimes[monGrace.ID].consecutiveFailures != 0 || mgr.runtimes[monZero.ID].consecutiveFailures != 0 {
		mgr.mu.Unlock()
		t.Fatalf("expected both monitors to stay in Phase A switching while IP absent")
	}
	mgr.mu.Unlock()

	// 20s later, modem_cpu reports UP with IP on Slot 2:
	// - monGrace enters Phase B post_switch_grace for 15s (discards this round)
	// - monZero skips Phase B and evaluates immediately (1 success toward silent online)
	*now = now.Add(10 * time.Second)
	metaSlot2Ready := BatchMetadata{Slot: 2, Up: true, Interface: "rmnet_data1", IPv4: "10.0.0.9", DNSv4: "10.0.0.1", TelemetryOK: true}
	pass2 := BatchExecution{Meta: metaSlot2Ready, Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 12, HTTPStatus: 204}}}
	*queue = append(*queue, pass2, pass2)
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID)
	mgr.ExecuteMonitorRound(context.Background(), monZero.ID)
	mgr.mu.Lock()
	if mgr.runtimes[monGrace.ID].pausedReason != PausedPostSwitchGrace || mgr.runtimes[monGrace.ID].consecutiveSuccesses != 0 {
		mgr.mu.Unlock()
		t.Fatalf("expected monGrace in Phase B post_switch_grace with 0 successes, got %+v", mgr.runtimes[monGrace.ID])
	}
	if mgr.runtimes[monZero.ID].pausedReason != "" || mgr.runtimes[monZero.ID].consecutiveSuccesses != 1 {
		mgr.mu.Unlock()
		t.Fatalf("expected monZero to skip Phase B and count 1 success, got %+v", mgr.runtimes[monZero.ID])
	}
	mgr.mu.Unlock()

	// 3. External switch to Slot 1 with broken APN (never obtains IP within 60s Phase A cap) -> expires and counts toward offline failover
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "slot_changed", Kind: "external", Slot: 1, PrevSlot: 2, BearerReady: false})
	*now = now.Add(61 * time.Second)
	metaSlot1NoIP := BatchMetadata{Slot: 1, Up: false, Interface: "", TelemetryOK: true}
	down1 := BatchExecution{Meta: metaSlot1NoIP, Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: ReasonInterfaceDown}}}
	*queue = append(*queue, down1, down1, down1)
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), monZero.ID)
		mgr.dispatchOne(context.Background())
	}
	if len(got) != 1 || got[0].Status != StatusOffline || got[0].Reason != ReasonInterfaceDown || got[0].Slot != 1 {
		t.Fatalf("expected broken APN after 60s expiry to transition to offline/interface_down, got %+v", got)
	}
}

func TestManagerEdgeTransitionsAndLifecycleFixes(t *testing.T) {
	cell := &fakeCellularSource{
		hasSnap: true,
		snap: cellular.Snapshot{
			Available:      true,
			CurrentSimSlot: 1,
			Network:        &cellular.NetworkSessionInfo{Up: true, L3Device: "rmnet_data0", IPv4: []string{"10.0.0.2/29"}},
		},
		graceWin: 60 * time.Second,
	}
	store, mgr, now, _, queue := newTestManager(t, cell)
	var dispatched []MonitorEvent
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		dispatched = append(dispatched, ev)
	})

	// 1. Net-no-op online -> offline -> online cancels queued pendingEvent before dispatch
	mon := createTestHTTPMonitor(t, store, mgr, "mon_noop", 10, 0)
	meta1 := BatchMetadata{Slot: 1, Up: true, Interface: "rmnet_data0", IPv4: "10.0.0.2", DNSv4: "10.0.0.1", TelemetryOK: true}
	pass1 := BatchExecution{Meta: meta1, Probes: []BatchProbeOutcome{{Index: 0, State: "pass", Reason: "ok", LatencyMS: 10, HTTPStatus: 204}}}
	fail1 := BatchExecution{Meta: meta1, Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "status_mismatch"}}}
	*queue = append(*queue, pass1, fail1, fail1, fail1, pass1, pass1)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID) // baseline online (no event)
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	// Offline is now queued in pendingEvent (not dispatched yet). Recover to online before dispatching!
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	mgr.dispatchOne(context.Background())
	if len(dispatched) != 0 {
		t.Fatalf("expected online->offline->online net-no-op to cancel pending event, got %+v", dispatched)
	}

	// 2. store.Delete clears pending event via commit hook before dispatch
	*queue = append(*queue, fail1, fail1, fail1)
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), mon.ID)
	}
	if _, err := store.Delete(mon.ID); err != nil {
		t.Fatal(err)
	}
	mgr.dispatchOne(context.Background())
	if len(dispatched) != 0 {
		t.Fatalf("expected store.Delete to drop pending event, got %+v", dispatched)
	}

	// 3. Stale-slot dispatch drop via LiveSnapshot mismatch
	monStale := createTestHTTPMonitor(t, store, mgr, "mon_stale", 10, 0)
	*queue = append(*queue, pass1, fail1, fail1, fail1)
	mgr.ExecuteMonitorRound(context.Background(), monStale.ID) // online on Slot 1
	for i := 0; i < 3; i++ {
		mgr.ExecuteMonitorRound(context.Background(), monStale.ID)
	}
	// LiveSnapshot moves to Slot 2 before dispatchOne runs -> must drop stale Slot 1 event
	cell.mu.Lock()
	cell.snap.CurrentSimSlot = 2
	cell.mu.Unlock()
	mgr.dispatchOne(context.Background())
	if len(dispatched) != 0 {
		t.Fatalf("expected stale slot=1 pending event to be dropped when LiveSnapshot shows slot=2, got %+v", dispatched)
	}
	cell.mu.Lock()
	cell.snap.CurrentSimSlot = 1
	cell.mu.Unlock()

	// 4. Disabled monitor stays unpaused (not "switching") across switch lifecycle
	monDis, err := store.Create(SaveRequest{
		Name:     "Disabled Mon",
		RuleID:   "mon_disabled",
		Enabled:  boolPtr(false),
		Executor: ExecutorRouterCellular,
		Probes:   []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.mu.Lock()
	if mgr.runtimes[monDis.ID].pausedReason != "" {
		mgr.mu.Unlock()
		t.Fatalf("expected disabled monitor to remain unpaused during switch, got %q", mgr.runtimes[monDis.ID].pausedReason)
	}
	mgr.mu.Unlock()
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 1, PrevSlot: 2, BearerReady: true, OK: true})

	// 5. Phase A -> bearer_ready promotes straight to Phase B; late slot_changed with matching slot deduplicates without wiping Phase B grace
	monGrace := createTestHTTPMonitor(t, store, mgr, "mon_grace_ev", 15, 0)
	*queue = append(*queue, pass1)
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID) // seed Slot 1
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "bearer_ready", Kind: "poll_fast", Slot: 2, PrevSlot: 1, BearerReady: true, OK: true})
	mgr.mu.Lock()
	rt := mgr.runtimes[monGrace.ID]
	if rt.pausedReason != PausedPostSwitchGrace || rt.awaitingBearerForGrace {
		mgr.mu.Unlock()
		t.Fatalf("expected bearer_ready to advance Phase A -> Phase B post_switch_grace, got %+v", rt)
	}
	graceDeadline := rt.graceUntil
	epochBefore := rt.configEpoch
	mgr.mu.Unlock()

	*now = now.Add(5 * time.Second)
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "slot_changed", Kind: "external", Slot: 2, PrevSlot: 1, BearerReady: true})
	mgr.mu.Lock()
	if rt.configEpoch != epochBefore || !rt.graceUntil.Equal(graceDeadline) {
		mgr.mu.Unlock()
		t.Fatalf("expected duplicate slot_changed on same slot=2 not to reset epoch or restart grace window")
	}
	mgr.mu.Unlock()

	// 6. Expired Phase A / Phase B transitions cleanly to router_unreachable when router transport drops
	*now = now.Add(20 * time.Second) // past 15s grace
	*queue = append(*queue, BatchExecution{PausedReason: PausedRouterUnreachable})
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID)
	mgr.mu.Lock()
	if rt.pausedReason != PausedRouterUnreachable {
		mgr.mu.Unlock()
		t.Fatalf("expected expired Phase B grace to surface router_unreachable, got %q", rt.pausedReason)
	}
	mgr.mu.Unlock()

	cell.mu.Lock()
	cell.snap.Network = &cellular.NetworkSessionInfo{Up: false}
	cell.mu.Unlock()
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 1, PrevSlot: 2})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 1, PrevSlot: 2, BearerReady: false, OK: true})
	*now = now.Add(65 * time.Second) // past 60s Phase A bearerWaitUntil
	*queue = append(*queue, BatchExecution{PausedReason: PausedTelemetryUnavailable})
	mgr.ExecuteMonitorRound(context.Background(), monGrace.ID)
	mgr.mu.Lock()
	if rt.pausedReason != PausedTelemetryUnavailable || rt.awaitingBearerForGrace {
		mgr.mu.Unlock()
		t.Fatalf("expected expired Phase A wait to surface telemetry_unavailable, got paused=%q awaiting=%v", rt.pausedReason, rt.awaitingBearerForGrace)
	}
	mgr.mu.Unlock()
}

func TestManagerRound2SwitchRaceAndBoundaryFixes(t *testing.T) {
	// a) Completion-callback tick race (astra-R2-B1/gemini-B1/claude-B1):
	// A monitor tick right after HandleSwitchLifecycle("completed") finishes must never re-enter
	// PausedSwitching and permanently wedge subsequent rounds.
	cell := &fakeCellularSource{
		hasSnap:  true,
		snap:     cellular.Snapshot{Available: true, CurrentSimSlot: 1, Network: &cellular.NetworkSessionInfo{Up: true, L3Device: "rmnet_data0", IPv4: []string{"10.0.0.2/29"}}},
		graceWin: 60 * time.Second,
	}
	store, mgr, now, _, queue := newTestManager(t, cell)
	var dispatched []MonitorEvent
	mgr.SetOnMonitorEvent(func(_ context.Context, ev MonitorEvent) {
		dispatched = append(dispatched, ev)
	})
	monFast, err := store.Create(SaveRequest{
		Name:               "Fast Recover",
		RuleID:             "mon_fast_recover",
		Executor:           ExecutorRouterDefault,
		FailThreshold:      intPtr(1),
		RecoverThreshold:   intPtr(1),
		PostSwitchGraceSec: intPtr(0),
		Probes:             []ProbeInput{{Type: "tcp", Host: "1.1.1.1", Port: intPtr(443)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})
	// Immediately run failing round after completed -> must NOT stay wedged in PausedSwitching.
	*queue = append(*queue, BatchExecution{
		Meta:   BatchMetadata{Slot: 2, TelemetryOK: true},
		Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "connect"}},
	})
	mgr.ExecuteMonitorRound(context.Background(), monFast.ID)
	mgr.dispatchOne(context.Background())
	if len(dispatched) != 1 || dispatched[0].Status != StatusOffline {
		t.Fatalf("expected monitor to evaluate after switch completion without wedging, got %+v", dispatched)
	}

	// b) Late bearer readiness AFTER Phase A deadline (astra-R2-B2 + astra-R3-N1):
	// Test both the event path ("bearer_ready" at t=70s) and an isolated META path (round starts at t=55s
	// while Phase A is still active, finishes at t=70s with ready META and failing L7 probe). Both must skip Phase B.
	dispatched = nil
	monLateEvent, err := store.Create(SaveRequest{
		Name:               "Late Event",
		RuleID:             "mon_late_event",
		Executor:           ExecutorRouterCellular,
		FailThreshold:      intPtr(1),
		PostSwitchGraceSec: intPtr(180),
		Probes:             []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})
	*now = now.Add(70 * time.Second)
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "bearer_ready", Kind: "poll_fast", Slot: 2, PrevSlot: 1, BearerReady: true, OK: true})
	mgr.mu.Lock()
	if rt := mgr.runtimes[monLateEvent.ID]; !rt.graceUntil.IsZero() || rt.pausedReason != "" || rt.awaitingBearerForGrace {
		mgr.mu.Unlock()
		t.Fatalf("expected expired Phase A on bearer_ready to skip Phase B grace, got %+v", rt)
	}
	mgr.mu.Unlock()

	monLateMeta, err := store.Create(SaveRequest{
		Name:               "Late Meta",
		RuleID:             "mon_late_meta",
		Executor:           ExecutorRouterCellular,
		FailThreshold:      intPtr(1),
		PostSwitchGraceSec: intPtr(180),
		Probes:             []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cell.mu.Lock()
	cell.snap.CurrentSimSlot = 2
	cell.snap.Network = &cellular.NetworkSessionInfo{Up: false}
	cell.mu.Unlock()
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})
	*now = now.Add(55 * time.Second) // strictly before 60s expiry at entry; advances past 60s before META returns
	metaStarted := make(chan struct{})
	metaRelease := make(chan struct{})
	origMetaRun := mgr.runRoundFn
	mgr.runRoundFn = func(_ context.Context, _ Monitor) BatchExecution {
		close(metaStarted)
		<-metaRelease
		return BatchExecution{
			Meta:   BatchMetadata{Slot: 2, Up: true, Interface: "rmnet_data1", IPv4: "10.0.0.9", TelemetryOK: true},
			Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: "status_mismatch"}},
		}
	}
	metaDone := make(chan struct{})
	go func() {
		mgr.ExecuteMonitorRound(context.Background(), monLateMeta.ID)
		close(metaDone)
	}()
	<-metaStarted
	*now = now.Add(15 * time.Second) // t=70s (> 60s) when applyRoundOutcomeLocked evaluates ready META
	close(metaRelease)
	<-metaDone
	mgr.runRoundFn = origMetaRun
	mgr.mu.Lock()
	if rt := mgr.runtimes[monLateMeta.ID]; !rt.graceUntil.IsZero() || rt.pausedReason != "" || rt.status != StatusOffline {
		mgr.mu.Unlock()
		t.Fatalf("expected expired Phase A META round to skip Phase B and mark offline, got %+v", rt)
	}
	mgr.mu.Unlock()

	// c) Pre-readiness in-flight round across bearer_ready (astra-R2-B3):
	// With post_switch_grace_sec=0 and fail_threshold=1, a pre-IP interface_down round returning
	// after bearer_ready must be discarded by configEpoch bump instead of triggering offline.
	dispatched = nil
	monInflight := createTestHTTPMonitor(t, store, mgr, "mon_inflight_race", 0, 0)
	// Override fail_threshold=1
	if _, err := store.Update(monInflight.ID, SaveRequest{
		Name:               monInflight.Name,
		RuleID:             monInflight.RuleID,
		Enabled:            boolPtr(true),
		Executor:           ExecutorRouterCellular,
		FailThreshold:      intPtr(1),
		PostSwitchGraceSec: intPtr(0),
		Probes:             []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	}); err != nil {
		t.Fatal(err)
	}
	cell.mu.Lock()
	cell.snap.Network = &cellular.NetworkSessionInfo{Up: false}
	cell.mu.Unlock()
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, PrevSlot: 1, BearerReady: false, OK: true})

	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	origRun := mgr.runRoundFn
	mgr.runRoundFn = func(_ context.Context, _ Monitor) BatchExecution {
		close(startedCh)
		<-releaseCh
		return BatchExecution{
			Meta:   BatchMetadata{Slot: 2, Up: false, TelemetryOK: true},
			Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: ReasonInterfaceDown}},
		}
	}
	doneCh := make(chan struct{})
	go func() {
		mgr.ExecuteMonitorRound(context.Background(), monInflight.ID)
		close(doneCh)
	}()
	<-startedCh
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "bearer_ready", Kind: "poll_fast", Slot: 2, PrevSlot: 1, BearerReady: true, OK: true})
	close(releaseCh)
	<-doneCh
	mgr.runRoundFn = origRun

	mgr.mu.Lock()
	if rt := mgr.runtimes[monInflight.ID]; rt.consecutiveFailures != 0 || rt.status != StatusUnknown {
		mgr.mu.Unlock()
		t.Fatalf("expected stale pre-readiness round to be discarded across bearer_ready, got %+v", rt)
	}
	mgr.mu.Unlock()
	if mgr.dispatchOne(context.Background()) || len(dispatched) != 0 {
		t.Fatalf("expected 0 events from discarded pre-readiness round, got %+v", dispatched)
	}

	// d) Lagging superseded completion after surviving switch entered Phase A (astra-R4-B2):
	// Switch A starts, Switch B supersedes A and completes on Slot 2 with BearerReady=false (entering Phase A),
	// a tick fires while A's superseded completion is still outstanding, then A finishes Superseded=true,
	// and Slot 2 remains down on fail_threshold=1 -> B's 60s Phase A wait must be preserved (0 offline events).
	dispatched = nil
	monSup, err := store.Create(SaveRequest{
		Name:               "Superseded Grace",
		RuleID:             "mon_superseded_grace",
		Executor:           ExecutorRouterCellular,
		FailThreshold:      intPtr(1),
		PostSwitchGraceSec: intPtr(15),
		Probes:             []ProbeInput{{Type: "tcp", Host: "192.0.2.1", Port: intPtr(443)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 1})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindManual, Slot: 2})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 2, OK: true, BearerReady: false})
	mgr.ExecuteMonitorRound(context.Background(), monSup.ID) // tick while switch 1 superseded completion is pending
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindManual, Slot: 1, Superseded: true})
	*queue = append(*queue, BatchExecution{
		Meta:   BatchMetadata{Slot: 2, Up: false, TelemetryOK: true},
		Probes: []BatchProbeOutcome{{Index: 0, State: "fail", Reason: ReasonInterfaceDown}},
	})
	mgr.ExecuteMonitorRound(context.Background(), monSup.ID)
	mgr.dispatchOne(context.Background())
	mgr.mu.Lock()
	if rt := mgr.runtimes[monSup.ID]; !rt.awaitingBearerForGrace || rt.pausedReason != PausedSwitching {
		mgr.mu.Unlock()
		t.Fatalf("expected surviving switch Phase A wait to remain intact across lagging superseded completion, got %+v", rt)
	}
	mgr.mu.Unlock()
	if len(dispatched) != 0 {
		t.Fatalf("expected 0 offline events while Phase A bearer wait is active, got %+v", dispatched)
	}

	// e) Active cellular_recovery hold tick MUST preserve Phase-A awaitingBearerForGrace/PausedSwitching
	//    and release() must not clear Phase A.
	monRec, err := store.Create(SaveRequest{
		Name:               "Recovery Phase A Guard",
		RuleID:             "mon_recovery_phase_a",
		Executor:           ExecutorRouterCellular,
		FailThreshold:      intPtr(1),
		PostSwitchGraceSec: intPtr(15),
		Probes:             []ProbeInput{{Type: "tcp", Host: "192.0.2.1", Port: intPtr(443)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "started", Kind: router.SwitchKindReconnect, Slot: 2})
	mgr.HandleSwitchLifecycle(cellular.SwitchLifecycleEvent{Phase: "completed", Kind: router.SwitchKindReconnect, Slot: 2, OK: true, BearerReady: false})
	releaseRec := mgr.BeginCellularRecovery()
	mgr.ExecuteMonitorRound(context.Background(), monRec.ID)
	mgr.mu.Lock()
	rtPhaseA := mgr.runtimes[monRec.ID]
	if !rtPhaseA.awaitingBearerForGrace || rtPhaseA.pausedReason != PausedSwitching {
		mgr.mu.Unlock()
		t.Fatalf("expected Phase-A awaitingBearerForGrace + PausedSwitching preserved during recovery tick, got awaiting=%v reason=%q", rtPhaseA.awaitingBearerForGrace, rtPhaseA.pausedReason)
	}
	mgr.mu.Unlock()
	releaseRec()
	mgr.mu.Lock()
	rtAfter := mgr.runtimes[monRec.ID]
	if !rtAfter.awaitingBearerForGrace || rtAfter.pausedReason != PausedSwitching {
		mgr.mu.Unlock()
		t.Fatalf("expected Phase-A preserved after recovery release, got awaiting=%v reason=%q", rtAfter.awaitingBearerForGrace, rtAfter.pausedReason)
	}
	mgr.mu.Unlock()
}
