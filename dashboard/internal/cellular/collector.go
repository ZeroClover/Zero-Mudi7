package cellular

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

const signalHistoryLimit = 120

var errStaleSwitchPoll = errors.New("cellular telemetry invalidated during SIM switch")

const ubusBatchCommand = `
echo "===MODEM_INFO==="; ubus call cellular.modem info "{}"
echo "===MODEM_STATUS==="; ubus call cellular.modem status "{}"
echo "===SIM_STATUS==="; ubus call cellular.sim status '{"bus":"cpu"}'
echo "===SIM_INFO==="; ubus call cellular.sim info '{"bus":"cpu"}'
echo "===CM_1==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":1}'
echo "===CM_2==="; ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":2}'
echo "===NET_INFO==="; ubus call cellular.network info '{"bus":"cpu"}'
echo "===CELL_1==="; ubus call cellular.network cell_info '{"bus":"cpu","slot":1}'
echo "===CELL_2==="; ubus call cellular.network cell_info '{"bus":"cpu","slot":2}'
echo "===TRAFFIC==="; ubus call cellular.collect get_traffic '{"bus":"cpu"}'
echo "===WAN_SPEED==="; ubus call gl-clients get_wan_speed "{}"
echo "===IFACE_MODEM==="; ubus call network.interface.modem_cpu status "{}"
echo "===FAILOVER==="; ubus call gl-session call '{"module":"modem","func":"get_slot_failover_config","params":{"bus":"cpu"}}'
echo "===MODEM_CONFIG==="; ubus call cellular.modem get_all_config '{"bus":"cpu"}' || true
`

// Collector maintains cached cellular telemetry, signal history, QoS, and eSIM status.
type Collector struct {
	connector *router.Connector
	scheduler *router.Scheduler
	broker    *events.Broker
	redactor  *redact.Redactor
	logger    *slog.Logger

	mu                       sync.RWMutex
	snapshot                 *Snapshot
	lastFastAt               time.Time
	lastPollFailed           bool
	invalidated              bool
	lastSlot                 int
	lastBearerReady          bool
	snapSeq                  uint64
	switchEpoch              uint64
	lastRAT                  string
	bearerEpoch              uint64
	failoverLocationID       string
	switchDispatchTimeout    time.Duration
	history                  map[int][]SignalSample
	qos                      *QoSInfo
	qosSlot                  int
	esim                     *ESIMStatus
	esimRefreshing           bool
	lastESIMAttempt          time.Time
	switchAuditHook          func(kind string, targetSlot int, targetType int, outcome SwitchOutcome)
	switchInFlight           int
	switchReconnecting       int
	reconnectReconnecting    int
	reconnectGuardUntil      time.Time
	reconnectHelperMaxDur    time.Duration
	switchLifecycleListeners []func(SwitchLifecycleEvent)
}

// SwitchLifecycleEvent reports SIM switch start, completion, bearer readiness, or externally observed slot changes.
type SwitchLifecycleEvent struct {
	Phase       string // "started" | "completed" | "slot_changed" | "bearer_ready"
	Kind        string // router.SwitchKindManual | router.SwitchKindSlotType | router.SwitchKindReconnect | "external"
	Slot        int    // observed active data slot (1 or 2; 0 if unconfirmed)
	PrevSlot    int    // previous active slot if known
	BearerReady bool   // true iff modem_cpu is up with an assigned IPv4 or IPv6 address
	OK          bool   // true when Dashboard switch completed successfully
	Superseded  bool   // true when superseded by a newer switch
}

// SetSwitchDispatchTimeout overrides the bounded dispatch timeout applied inside WithModemMutex (default 10s).
func (c *Collector) SetSwitchDispatchTimeout(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchDispatchTimeout = d
}

func (c *Collector) dispatchTimeout() time.Duration {
	c.mu.RLock()
	d := c.switchDispatchTimeout
	c.mu.RUnlock()
	if d <= 0 {
		return 10 * time.Second
	}
	return d
}

// SetReconnectHelperMaxDuration overrides the bounded worst-case detached reconnect helper guard duration (default 40s).
func (c *Collector) SetReconnectHelperMaxDuration(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconnectHelperMaxDur = d
}

func (c *Collector) helperMaxDuration() time.Duration {
	c.mu.RLock()
	d := c.reconnectHelperMaxDur
	c.mu.RUnlock()
	if d <= 0 {
		return 40 * time.Second
	}
	return d
}

// NewCollector creates a cellular Collector.
func NewCollector(connector *router.Connector, scheduler *router.Scheduler, broker *events.Broker, redactor *redact.Redactor) *Collector {
	return &Collector{
		connector: connector,
		scheduler: scheduler,
		broker:    broker,
		redactor:  redactor,
		history: map[int][]SignalSample{
			1: {},
			2: {},
		},
	}
}

// SetLogger attaches a structured non-PII logger to the Collector.
func (c *Collector) SetLogger(l *slog.Logger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logger = l
}

// SetSwitchAuditHook registers a persistent audit callback for SIM switch completion/timeout events.
func (c *Collector) SetSwitchAuditHook(fn func(kind string, targetSlot int, targetType int, outcome SwitchOutcome)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchAuditHook = fn
}

// AddSwitchLifecycleListener registers a subscriber for switch start, completion, and external slot changes.
func (c *Collector) AddSwitchLifecycleListener(fn func(SwitchLifecycleEvent)) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchLifecycleListeners = append(c.switchLifecycleListeners, fn)
}

// IsSwitchInFlight reports whether a Dashboard-initiated SIM switch is still running (including completion listeners).
func (c *Collector) IsSwitchInFlight() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.switchInFlight > 0
}

// IsSwitchReconnecting reports whether a Dashboard-initiated SIM switch or data reconnect is actively reconnecting
// prior to its completion snapshot/state handoff.
func (c *Collector) IsSwitchReconnecting() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.switchReconnecting > 0
}

// IsReconnectInFlight reports whether an active-slot cellular data reconnect is actively running
// or its detached router helper may still be executing after a grace-window timeout.
func (c *Collector) IsReconnectInFlight() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.reconnectReconnecting > 0 || (!c.reconnectGuardUntil.IsZero() && time.Now().Before(c.reconnectGuardUntil))
}

func (c *Collector) notifySwitchLifecycle(ev SwitchLifecycleEvent) {
	c.mu.RLock()
	listeners := make([]func(SwitchLifecycleEvent), len(c.switchLifecycleListeners))
	copy(listeners, c.switchLifecycleListeners)
	c.mu.RUnlock()
	for _, fn := range listeners {
		fn(ev)
	}
}

func isBearerReady(snap *Snapshot) bool {
	return snap != nil && snap.Available && snap.Network != nil && snap.Network.Up &&
		(len(snap.Network.IPv4) > 0 || len(snap.Network.IPv6) > 0)
}

// Invalidate marks the cellular snapshot stale so the next consumer (e.g. rule evaluator) fetches fresh ubus state.
func (c *Collector) Invalidate() {
	c.mu.Lock()
	c.invalidated = true
	c.bearerEpoch++
	c.mu.Unlock()
}

// EnsureFresh returns an isolated snapshot copy refreshed whenever missing, disconnected,
// failed on the last poll, invalidated, or older than maxAge.
func (c *Collector) EnsureFresh(ctx context.Context, maxAge time.Duration) (*Snapshot, error) {
	disconnected := c.connector != nil && !c.connector.IsConnected()
	c.mu.RLock()
	snap := c.snapshot
	stale := disconnected || snap == nil || !snap.Available || c.invalidated || c.lastPollFailed || time.Since(c.lastFastAt) > maxAge
	var cp Snapshot
	if !stale {
		cp = cloneSnapshotLocked(snap, 24)
	}
	c.mu.RUnlock()

	if !stale {
		return &cp, nil
	}
	return c.PollFast(ctx)
}

// IsSlot2ESIMMode determines Slot 2 eSIM mode using authoritative precedence:
// 1. Failover.SlotType[2] (authoritative over stale SIM_STATUS.type)
// 2. Failover.ESim2Enable
// 3. Fallback to Slots[slot==2].Type == 1
func IsSlot2ESIMMode(snap Snapshot) bool {
	if snap.Failover != nil {
		if t, ok := snap.Failover.SlotType[2]; ok {
			return t == 1
		}
		return snap.Failover.ESim2Enable
	}
	for _, sl := range snap.Slots {
		if sl.Slot == 2 {
			return sl.Type == 1
		}
	}
	return false
}

// LiveSnapshot returns a cloned snapshot only when the router is currently connected,
// the cached snapshot is available and not invalidated, the last fast poll succeeded,
// and (when maxAge > 0) it is within maxAge. Otherwise returns (Snapshot{}, false).
func (c *Collector) LiveSnapshot(maxAge time.Duration) (Snapshot, bool) {
	if c.connector != nil && !c.connector.IsConnected() {
		return Snapshot{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.snapshot == nil || !c.snapshot.Available || c.invalidated || c.lastPollFailed {
		return Snapshot{}, false
	}
	if maxAge > 0 && time.Since(c.lastFastAt) > maxAge {
		return Snapshot{}, false
	}
	return cloneSnapshotLocked(c.snapshot, 24), true
}

// SlotNames returns a lightweight map of slot number to SIM friendly name without cloning signal history.
func (c *Collector) SlotNames() map[int]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.snapshot == nil || len(c.snapshot.Slots) == 0 {
		return nil
	}
	out := make(map[int]string, len(c.snapshot.Slots))
	for _, sl := range c.snapshot.Slots {
		out[sl.Slot] = sl.FriendlyName
	}
	return out
}

// CurrentSnapshot returns a copy of the latest cached snapshot (with optional gNB bit override) without blocking on SSH.
func (c *Collector) CurrentSnapshot(gnbBits int) Snapshot {
	if gnbBits < 22 || gnbBits > 32 {
		gnbBits = 24
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return cloneSnapshotLocked(c.snapshot, gnbBits)
}

func cloneSnapshotLocked(src *Snapshot, gnbBits int) Snapshot {
	if gnbBits < 22 || gnbBits > 32 {
		gnbBits = 24
	}
	if src == nil {
		return Snapshot{
			Available:     false,
			GNBIDBits:     gnbBits,
			Slots:         []SIMSlotSnapshot{},
			SignalHistory: map[int][]SignalSample{1: {}, 2: {}},
		}
	}
	cp := *src
	cp.GNBIDBits = gnbBits
	cp.Slots = make([]SIMSlotSnapshot, len(src.Slots))
	for i, s := range src.Slots {
		if len(s.Components) > 0 {
			s.Components = append([]CellComponent(nil), s.Components...)
		} else {
			s.Components = []CellComponent{}
		}
		if s.CellIDHex != "" {
			netType := 0
			if len(s.Components) > 0 {
				netType = s.Components[0].NetworkType
			}
			s.DerivedCellID = ComputeDerivedCellID(s.CellIDHex, netType, gnbBits)
		}
		cp.Slots[i] = s
	}
	histCopy := map[int][]SignalSample{1: {}, 2: {}}
	for k, v := range src.SignalHistory {
		histCopy[k] = append([]SignalSample(nil), v...)
	}
	cp.SignalHistory = histCopy

	if src.Network != nil {
		netCp := *src.Network
		netCp.IPv4 = append([]string(nil), src.Network.IPv4...)
		netCp.IPv6 = append([]string(nil), src.Network.IPv6...)
		netCp.Gateways = append([]string(nil), src.Network.Gateways...)
		netCp.DNS = append([]string(nil), src.Network.DNS...)
		cp.Network = &netCp
	}
	if src.Failover != nil {
		fwCp := *src.Failover
		fwCp.SlotPriority = append([]int(nil), src.Failover.SlotPriority...)
		if src.Failover.SlotType != nil {
			fwCp.SlotType = make(map[int]int, len(src.Failover.SlotType))
			for k, v := range src.Failover.SlotType {
				fwCp.SlotType[k] = v
			}
		}
		cp.Failover = &fwCp
	}
	if src.QoS != nil {
		qosCp := *src.QoS
		cp.QoS = &qosCp
	}
	if src.ESIM != nil {
		esimCp := *src.ESIM
		esimCp.Profiles = append([]ESIMProfile(nil), src.ESIM.Profiles...)
		esimCp.SeedProfiles = append([]ESIMProfile(nil), src.ESIM.SeedProfiles...)
		cp.ESIM = &esimCp
	}
	return cp
}

// PollFast runs the batched ubus probe over SSH, updates cached telemetry & signal history, and emits SSE.
func (c *Collector) PollFast(ctx context.Context) (*Snapshot, error) {
	snap, err := c.pollFast(ctx, true)
	if errors.Is(err, errStaleSwitchPoll) && ctx.Err() == nil {
		return c.pollFast(ctx, true)
	}
	return snap, err
}

func (c *Collector) pollFast(ctx context.Context, emitExternal bool) (*Snapshot, error) {
	if c.connector == nil {
		return nil, router.ErrNoRouterEndpoint
	}
	c.mu.RLock()
	startSwitchEpoch := c.switchEpoch
	startBearerEpoch := c.bearerEpoch
	startSnapSeq := c.snapSeq
	c.mu.RUnlock()

	execCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	out, _, err := c.connector.RunCommand(execCtx, ubusBatchCommand, nil)
	if err != nil {
		c.mu.Lock()
		if c.switchEpoch == startSwitchEpoch && c.bearerEpoch == startBearerEpoch && c.snapSeq == startSnapSeq {
			c.lastPollFailed = true
		}
		c.mu.Unlock()
		return nil, err
	}

	rawOut := string(out)
	sections := splitSections(rawOut)
	snap, err := parseFastBatchSections(sections, 24, time.Now().UTC())
	if err != nil {
		c.mu.Lock()
		if c.switchEpoch == startSwitchEpoch && c.bearerEpoch == startBearerEpoch && c.snapSeq == startSnapSeq {
			c.lastPollFailed = true
		}
		c.mu.Unlock()
		return nil, err
	}
	discoveredLocID := findFailoverLocationID(sections["MODEM_CONFIG"])

	c.registerSensitiveStrings(snap)

	var needSlowQoS bool
	var needESIM bool
	connectorReconnecting := emitExternal && c.connector != nil && c.connector.Status().SwitchStatus.State == router.SwitchReconnecting

	c.mu.Lock()
	// Discard any poll whose SSH read began before a SIM switch started or reconnected
	// so a delayed pre-switch IP reading can never overwrite post-switch telemetry, satisfy EnsureFresh, or emit bearer_ready.
	if c.switchEpoch != startSwitchEpoch {
		c.mu.Unlock()
		return nil, errStaleSwitchPoll
	}
	if discoveredLocID != "" {
		c.failoverLocationID = discoveredLocID
	}
	// Append primary-cell radio samples to bounded ring buffer per slot
	for i := range snap.Slots {
		sl := &snap.Slots[i]
		if len(sl.Components) > 0 && sl.Registered {
			pcc := sl.Components[0]
			hist := append(c.history[sl.Slot], SignalSample{
				Timestamp: snap.UpdatedAt,
				RSRP:      pcc.RSRP,
				RSRQ:      pcc.RSRQ,
				SINR:      pcc.SINR,
				RSSI:      pcc.RSSI,
			})
			if len(hist) > signalHistoryLimit {
				hist = hist[len(hist)-signalHistoryLimit:]
			}
			c.history[sl.Slot] = hist
		}
	}
	snap.SignalHistory = map[int][]SignalSample{
		1: append([]SignalSample(nil), c.history[1]...),
		2: append([]SignalSample(nil), c.history[2]...),
	}
	activeRAT := ""
	for _, sl := range snap.Slots {
		if sl.ActiveData {
			activeRAT = sl.TechnologyLabel
			break
		}
	}
	bearerChanged := (c.lastSlot != 0 && c.lastSlot != snap.CurrentSimSlot) ||
		(c.lastRAT != "" && activeRAT != "" && c.lastRAT != activeRAT)
	if bearerChanged {
		c.qos = nil
		c.qosSlot = 0
		c.bearerEpoch++
		needSlowQoS = true
	} else if c.qos != nil && c.qosSlot == snap.CurrentSimSlot {
		snap.QoS = c.qos
		for i := range snap.Slots {
			if snap.Slots[i].ActiveData && snap.Slots[i].APN == "" && c.qos.APN != "" && !strings.EqualFold(c.qos.APN, "ims") {
				snap.Slots[i].APN = c.qos.APN
			}
		}
	} else if c.qos != nil {
		c.qos = nil
		c.qosSlot = 0
		c.bearerEpoch++
		needSlowQoS = true
	}
	slot2ESIM := IsSlot2ESIMMode(*snap)
	if !slot2ESIM {
		c.esim = nil
	} else if c.esim != nil {
		snap.ESIM = c.esim
	}
	if c.qos == nil || c.qosSlot != snap.CurrentSimSlot || c.lastSlot != snap.CurrentSimSlot || (activeRAT != "" && c.lastRAT != activeRAT) {
		needSlowQoS = true
	}
	if slot2ESIM && c.esim == nil && !c.esimRefreshing && time.Since(c.lastESIMAttempt) >= 30*time.Second {
		c.esimRefreshing = true
		c.lastESIMAttempt = time.Now()
		needESIM = true
	}

	prevSlot := c.lastSlot
	prevBearerReady := c.lastBearerReady
	bearerReadyNow := isBearerReady(snap)
	inFlight := c.switchInFlight
	suppressedExternal := emitExternal && (inFlight > 0 || connectorReconnecting)
	if !suppressedExternal {
		c.lastSlot = snap.CurrentSimSlot
		c.lastBearerReady = bearerReadyNow
	}
	c.lastRAT = activeRAT
	c.snapshot = snap
	c.snapSeq++
	c.lastFastAt = time.Now()
	c.lastPollFailed = false
	c.invalidated = false
	outCopy := cloneSnapshotLocked(snap, 24)
	c.mu.Unlock()

	if c.broker != nil {
		c.broker.Publish("cellular.updated", outCopy)
	}
	if emitExternal && !suppressedExternal {
		if prevSlot != 0 && prevSlot != outCopy.CurrentSimSlot {
			c.notifySwitchLifecycle(SwitchLifecycleEvent{
				Phase:       "slot_changed",
				Kind:        "external",
				Slot:        outCopy.CurrentSimSlot,
				PrevSlot:    prevSlot,
				BearerReady: bearerReadyNow,
			})
		} else if prevSlot != 0 && !prevBearerReady && bearerReadyNow {
			c.notifySwitchLifecycle(SwitchLifecycleEvent{
				Phase:       "bearer_ready",
				Kind:        "poll_fast",
				Slot:        outCopy.CurrentSimSlot,
				PrevSlot:    prevSlot,
				BearerReady: true,
				OK:          true,
			})
		}
	}

	if needSlowQoS && c.scheduler != nil {
		go func() {
			_ = c.scheduler.TriggerSlowCoalesced(context.Background(), func(sctx context.Context) error {
				_, err := c.PollSlowQoS(sctx)
				return err
			})
		}()
	}
	if needESIM {
		go func() {
			defer func() {
				c.mu.Lock()
				c.esimRefreshing = false
				c.mu.Unlock()
			}()
			_, _ = c.RefreshESIM(context.Background())
		}()
	}

	return &outCopy, nil
}

func (c *Collector) registerSensitiveStrings(snap *Snapshot) {
	if c.redactor == nil || snap == nil {
		return
	}
	var vals []string
	for _, sl := range snap.Slots {
		vals = append(vals, sl.ICCID, sl.IMSI, sl.IMEI, sl.MSISDN)
	}
	if snap.ESIM != nil {
		vals = append(vals, snap.ESIM.EID, snap.ESIM.ActiveICCID)
		for _, p := range snap.ESIM.Profiles {
			vals = append(vals, p.ICCID)
		}
	}
	c.redactor.AddSecrets(vals...)
}

// ParseFastBatch parses the delimited ubus batch output into a normalized Snapshot.
func ParseFastBatch(raw string, gnbBits int, now time.Time) (*Snapshot, error) {
	return parseFastBatchSections(splitSections(raw), gnbBits, now)
}

func parseFastBatchSections(sections map[string]string, gnbBits int, now time.Time) (*Snapshot, error) {

	var modemInfo struct {
		Modems []struct {
			Name            string `json:"name"`
			Version         string `json:"version"`
			StandbyType     int    `json:"standby_type"`
			SlotSupportESim []int  `json:"slot_support_esim"`
			IMEI            []struct {
				Slot int    `json:"slot"`
				IMEI string `json:"imei"`
			} `json:"imei"`
		} `json:"modems"`
	}
	_ = parseSectionJSON(sections["MODEM_INFO"], &modemInfo)

	var modemStatus struct {
		Modems []struct {
			SlotSwitchEnable bool `json:"slot_switch_enable"`
			CurrentSimSlot   int  `json:"current_sim_slot"`
		} `json:"modems"`
	}
	_ = parseSectionJSON(sections["MODEM_STATUS"], &modemStatus)

	var simStatus struct {
		Sims []struct {
			Slot       int    `json:"slot"`
			ICCID      string `json:"iccid"`
			Carrier    string `json:"carrier"`
			Name       string `json:"name"`
			Status     int    `json:"status"`
			Strength   int    `json:"strength"`
			Type       int    `json:"type"`
			Technology int    `json:"technology"`
			APN        string `json:"apn"`
		} `json:"sims"`
	}
	_ = parseSectionJSON(sections["SIM_STATUS"], &simStatus)

	var simInfo struct {
		Sims []struct {
			Slot        int    `json:"slot"`
			ICCID       string `json:"iccid"`
			IMSI        string `json:"imsi"`
			MCC         string `json:"mcc"`
			MNC         string `json:"mnc"`
			PhoneNumber string `json:"phone_number"`
		} `json:"sims"`
	}
	simInfoErr := parseSectionJSON(sections["SIM_INFO"], &simInfo)

	cmStatusBySlot := map[int]int{}
	for _, pair := range []struct {
		slot int
		key  string
	}{{1, "CM_1"}, {2, "CM_2"}} {
		var cm struct {
			CMs []struct {
				Slot   int `json:"slot"`
				Status int `json:"status"`
			} `json:"cms"`
		}
		if parseSectionJSON(sections[pair.key], &cm) == nil && len(cm.CMs) > 0 {
			cmStatusBySlot[pair.slot] = cm.CMs[0].Status
		}
	}

	var netInfo struct {
		Networks []struct {
			Slot             FlexInt `json:"slot"`
			NetworkMode      string  `json:"network_mode"`
			NetworkInterface string  `json:"network_interface"`
		} `json:"networks"`
	}
	_ = parseSectionJSON(sections["NET_INFO"], &netInfo)

	type rawCellInfo struct {
		Slot        int    `json:"slot"`
		NetworkType int    `json:"network_type"`
		TAC         string `json:"tac"`
		CellID      string `json:"cell_id"`
		Signal      []struct {
			CA          int     `json:"ca"`
			NetworkType int     `json:"network_type"`
			Band        int     `json:"band"`
			Bandwidth   float64 `json:"bandwidth"`
			PCI         int     `json:"pci"`
			EARFCN      int     `json:"earfcn"`
			RSRP        int     `json:"rsrp"`
			RSRQ        int     `json:"rsrq"`
			RSSI        int     `json:"rssi"`
			SINR        int     `json:"sinr"`
			RSCP        int     `json:"rscp"`
			ECIO        int     `json:"ecio"`
			SNR         int     `json:"snr"`
			Strength    int     `json:"strength"`
		} `json:"signal"`
	}
	cellsBySlot := map[int]rawCellInfo{}
	for _, pair := range []struct {
		slot int
		key  string
	}{{1, "CELL_1"}, {2, "CELL_2"}} {
		var ci rawCellInfo
		if parseSectionJSON(sections[pair.key], &ci) == nil && ci.Slot != 0 {
			cellsBySlot[pair.slot] = ci
		}
	}

	var trafficResp struct {
		Traffic []struct {
			Slot         int       `json:"slot"`
			Type         int       `json:"type"`
			TrafficTotal FlexInt64 `json:"traffic_total"`
		} `json:"traffic"`
	}
	_ = parseSectionJSON(sections["TRAFFIC"], &trafficResp)

	var wanSpeed struct {
		SpeedRx int64 `json:"speed_rx"`
		SpeedTx int64 `json:"speed_tx"`
	}
	_ = parseSectionJSON(sections["WAN_SPEED"], &wanSpeed)

	var ifaceModem struct {
		Up          bool   `json:"up"`
		Uptime      int64  `json:"uptime"`
		L3Device    string `json:"l3_device"`
		Proto       string `json:"proto"`
		IPv4Address []struct {
			Address string `json:"address"`
			Mask    int    `json:"mask"`
		} `json:"ipv4-address"`
		IPv6Address []struct {
			Address string `json:"address"`
			Mask    int    `json:"mask"`
		} `json:"ipv6-address"`
		Route []struct {
			Target  string `json:"target"`
			Mask    int    `json:"mask"`
			Nexthop string `json:"nexthop"`
		} `json:"route"`
		DNSServer []string `json:"dns-server"`
	}
	_ = parseSectionJSON(sections["IFACE_MODEM"], &ifaceModem)

	var failoverWrap struct {
		Result *struct {
			FailoverInterval int   `json:"failover_interval"`
			EnableSwitch     *bool `json:"enable_switch"`
			ESim2Enable      bool  `json:"esim2_enable"`
			CurrentSim       int   `json:"current_sim"`
			SlotPriority     []int `json:"slot_priority"`
			SlotType         []struct {
				Slot int `json:"slot"`
				Type int `json:"type"`
			} `json:"slot_type"`
		} `json:"result"`
	}
	failoverErr := parseSectionJSON(sections["FAILOVER"], &failoverWrap)

	var currentSimSlot int
	var slotSwitchEnable bool
	if len(modemStatus.Modems) > 0 {
		currentSimSlot = modemStatus.Modems[0].CurrentSimSlot
		slotSwitchEnable = modemStatus.Modems[0].SlotSwitchEnable
	}
	if currentSimSlot == 0 && len(netInfo.Networks) > 0 {
		currentSimSlot = int(netInfo.Networks[0].Slot)
	}
	if len(modemStatus.Modems) == 0 ||
		len(simStatus.Sims) == 0 ||
		strings.TrimSpace(sections["SIM_INFO"]) == "" || simInfoErr != nil || simInfo.Sims == nil ||
		strings.TrimSpace(sections["FAILOVER"]) == "" || failoverErr != nil ||
		failoverWrap.Result == nil || failoverWrap.Result.EnableSwitch == nil ||
		(currentSimSlot != 1 && currentSimSlot != 2) {
		return nil, fmt.Errorf("ubus batch missing required modem, sim, sim_info, or failover telemetry")
	}
	simInfoSlots := make(map[int]struct{}, len(simInfo.Sims))
	for _, si := range simInfo.Sims {
		simInfoSlots[si.Slot] = struct{}{}
	}
	for _, ss := range simStatus.Sims {
		if (ss.Slot == 1 || ss.Slot == 2) && (ss.ICCID != "" || ss.Status == 7) {
			if _, ok := simInfoSlots[ss.Slot]; !ok {
				return nil, fmt.Errorf("ubus SIM_INFO missing entry for present SIM slot %d", ss.Slot)
			}
		}
	}

	snap := &Snapshot{
		Available:        true,
		UpdatedAt:        now.Format(time.RFC3339),
		CurrentSimSlot:   currentSimSlot,
		SlotSwitchEnable: slotSwitchEnable,
		WanSpeedRxBps:    wanSpeed.SpeedRx,
		WanSpeedTxBps:    wanSpeed.SpeedTx,
		GNBIDBits:        gnbBits,
		SignalHistory:    map[int][]SignalSample{1: {}, 2: {}},
	}

	esimSupportMap := map[int]bool{}
	imeiBySlot := map[int]string{}
	if len(modemInfo.Modems) > 0 {
		m := modemInfo.Modems[0]
		snap.ModemName = m.Name
		snap.ModemVersion = m.Version
		snap.StandbyType = m.StandbyType
		for _, s := range m.SlotSupportESim {
			esimSupportMap[s] = true
		}
		for _, im := range m.IMEI {
			imeiBySlot[im.Slot] = im.IMEI
		}
	}

	netSession := &NetworkSessionInfo{
		L3Device: ifaceModem.L3Device,
		Proto:    ifaceModem.Proto,
		Up:       ifaceModem.Up,
		Uptime:   ifaceModem.Uptime,
		IPv4:     []string{},
		IPv6:     []string{},
		DNS:      ifaceModem.DNSServer,
	}
	if netSession.DNS == nil {
		netSession.DNS = []string{}
	}
	for _, a := range ifaceModem.IPv4Address {
		netSession.IPv4 = append(netSession.IPv4, fmt.Sprintf("%s/%d", a.Address, a.Mask))
	}
	for _, a := range ifaceModem.IPv6Address {
		netSession.IPv6 = append(netSession.IPv6, fmt.Sprintf("%s/%d", a.Address, a.Mask))
	}
	seenGW := make(map[string]struct{})
	for _, rt := range ifaceModem.Route {
		if rt.Mask == 0 && rt.Nexthop != "" {
			if netSession.Gateway == "" {
				netSession.Gateway = rt.Nexthop
			}
			if _, ok := seenGW[rt.Nexthop]; !ok {
				seenGW[rt.Nexthop] = struct{}{}
				netSession.Gateways = append(netSession.Gateways, rt.Nexthop)
			}
		}
	}
	snap.Network = netSession

	slotTypeMap := map[int]int{}
	for _, st := range failoverWrap.Result.SlotType {
		slotTypeMap[st.Slot] = st.Type
	}
	snap.Failover = &FailoverConfig{
		EnableSwitch:     *failoverWrap.Result.EnableSwitch,
		FailoverInterval: failoverWrap.Result.FailoverInterval,
		ESim2Enable:      failoverWrap.Result.ESim2Enable,
		CurrentSim:       failoverWrap.Result.CurrentSim,
		SlotPriority:     failoverWrap.Result.SlotPriority,
		SlotType:         slotTypeMap,
	}

	trafficByKey := map[string]int64{}
	for _, tr := range trafficResp.Traffic {
		trafficByKey[fmt.Sprintf("%d:%d", tr.Slot, tr.Type)] = int64(tr.TrafficTotal)
	}

	slots := make([]SIMSlotSnapshot, 0, 2)
	for slotNum := 1; slotNum <= 2; slotNum++ {
		sl := SIMSlotSnapshot{
			Slot:          slotNum,
			ActiveData:    snap.CurrentSimSlot == slotNum || cmStatusBySlot[slotNum] == 7,
			CMStatus:      cmStatusBySlot[slotNum],
			ESimSupported: esimSupportMap[slotNum],
			IMEI:          imeiBySlot[slotNum],
			Components:    []CellComponent{},
		}
		if st, ok := slotTypeMap[slotNum]; ok {
			sl.Type = st
		}

		for _, ss := range simStatus.Sims {
			if ss.Slot == slotNum {
				sl.ICCID = ss.ICCID
				sl.Carrier = ss.Carrier
				sl.FriendlyName = ss.Name
				sl.SIMStatus = ss.Status
				sl.Strength = ss.Strength
				sl.Type = ss.Type
				sl.Technology = ss.Technology
				sl.TechnologyLabel = NetworkTypeLabel(ss.Technology)
				sl.APN = ss.APN
				sl.Registered = ss.ICCID != "" && ss.Status == 7
			}
		}
		for _, si := range simInfo.Sims {
			if si.Slot == slotNum {
				if sl.ICCID == "" {
					sl.ICCID = si.ICCID
				}
				sl.IMSI = si.IMSI
				sl.MCC = si.MCC
				sl.MNC = si.MNC
				sl.MSISDN = si.PhoneNumber
			}
		}

		if sl.Type == 1 {
			sl.TypeLabel = "Built-In eSIM"
		} else {
			sl.TypeLabel = "Physical SIM"
		}
		switch {
		case sl.ActiveData:
			sl.RoleLabel = "Active Data"
		case sl.Registered:
			sl.RoleLabel = "Standby"
		default:
			sl.RoleLabel = "Empty / Unregistered"
		}

		if tot, ok := trafficByKey[fmt.Sprintf("%d:%d", slotNum, sl.Type)]; ok {
			sl.TrafficTotalBytes = tot
		} else if tot, ok := trafficByKey[fmt.Sprintf("%d:0", slotNum)]; ok {
			sl.TrafficTotalBytes = tot
		}

		if ci, ok := cellsBySlot[slotNum]; ok {
			sl.TACHex = ci.TAC
			sl.CellIDHex = ci.CellID
			sl.DerivedCellID = ComputeDerivedCellID(ci.CellID, ci.NetworkType, gnbBits)
			var totalBW float64
			for _, sig := range ci.Signal {
				role := "SCC"
				if sig.CA == 0 {
					role = "PCC"
				}
				totalBW += sig.Bandwidth
				prefix := "B"
				if sig.NetworkType == 5 {
					prefix = "n"
				}
				sl.Components = append(sl.Components, CellComponent{
					CA:               sig.CA,
					Role:             role,
					NetworkType:      sig.NetworkType,
					NetworkTypeLabel: NetworkTypeLabel(sig.NetworkType),
					Band:             sig.Band,
					BandLabel:        fmt.Sprintf("%s%d", prefix, sig.Band),
					Bandwidth:        sig.Bandwidth,
					PCI:              sig.PCI,
					EARFCN:           sig.EARFCN,
					RSRP:             nullableRadio(sig.RSRP),
					RSRQ:             nullableRadio(sig.RSRQ),
					RSSI:             nullableRadio(sig.RSSI),
					SINR:             nullableRadio(sig.SINR),
					RSCP:             nullableRadio(sig.RSCP),
					ECIO:             nullableRadio(sig.ECIO),
					SNR:              nullableRadio(sig.SNR),
					Strength:         nullableRadio(sig.Strength),
				})
			}
			sl.TotalBandwidthMHz = totalBW
		}

		slots = append(slots, sl)
	}
	snap.Slots = slots
	return snap, nil
}

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	lines := strings.Split(raw, "\n")
	var currentKey string
	var buf strings.Builder
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			if currentKey != "" {
				out[currentKey] = strings.TrimSpace(buf.String())
			}
			currentKey = trimmed[3 : len(trimmed)-3]
			buf.Reset()
			continue
		}
		if currentKey != "" {
			buf.WriteString(ln)
			buf.WriteByte('\n')
		}
	}
	if currentKey != "" {
		out[currentKey] = strings.TrimSpace(buf.String())
	}
	return out
}

func parseSectionJSON(body string, dst any) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return fmt.Errorf("empty section")
	}
	idx := strings.IndexAny(body, "{[")
	if idx < 0 {
		return fmt.Errorf("no json object")
	}
	return json.Unmarshal([]byte(body[idx:]), dst)
}
