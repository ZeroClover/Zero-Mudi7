package router

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/events"
)

func bytesUnmarshal(b []byte, dst any) error {
	return json.Unmarshal(b, dst)
}

// Scheduler serializes gl_modem AT and mutating cellular calls via modemATMutex and runs
// adaptive fast-tier ubus + slow-tier AT telemetry polling loops.
type Scheduler struct {
	connector *Connector
	broker    *events.Broker

	modemATMutex sync.Mutex

	fastIntervalActive   time.Duration
	fastIntervalRelaxed  time.Duration
	slowIntervalActive   time.Duration
	slowTimeoutSeconds   int

	fastWakeCh chan struct{}

	mu         sync.Mutex
	slowActive bool
	slowWaiters []chan error

	onFastPoll func(context.Context)
	onSlowPoll func(context.Context)
}

// SchedulerConfig controls polling cadences and gl_modem timeout bounds.
type SchedulerConfig struct {
	FastIntervalActive  time.Duration
	FastIntervalRelaxed time.Duration
	SlowIntervalActive  time.Duration
	SlowTimeoutSeconds  int
}

// NewScheduler constructs a serialized router command scheduler.
func NewScheduler(connector *Connector, broker *events.Broker, cfg SchedulerConfig) *Scheduler {
	if cfg.FastIntervalActive <= 0 {
		cfg.FastIntervalActive = 5 * time.Second
	}
	if cfg.FastIntervalRelaxed <= 0 {
		cfg.FastIntervalRelaxed = 30 * time.Second
	}
	if cfg.SlowIntervalActive <= 0 {
		cfg.SlowIntervalActive = 30 * time.Second
	}
	if cfg.SlowTimeoutSeconds <= 0 {
		cfg.SlowTimeoutSeconds = 8
	}
	s := &Scheduler{
		connector:           connector,
		broker:              broker,
		fastIntervalActive:  cfg.FastIntervalActive,
		fastIntervalRelaxed: cfg.FastIntervalRelaxed,
		slowIntervalActive:  cfg.SlowIntervalActive,
		slowTimeoutSeconds:  cfg.SlowTimeoutSeconds,
		fastWakeCh:          make(chan struct{}, 1),
	}
	if broker != nil {
		broker.SetOnCountChange(func(_ int64) {
			s.TriggerFastWake()
		})
	}
	if connector != nil {
		connector.SetOnTopologyChange(func() {
			s.TriggerFastWake()
		})
	}
	return s
}

// SetCallbacks wires fast-tier ubus and slow-tier AT polling callbacks.
func (s *Scheduler) SetCallbacks(onFast, onSlow func(context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onFastPoll = onFast
	s.onSlowPoll = onSlow
}

// TriggerFastWake wakes the fast-tier polling loop to recalculate cadence and poll immediately.
func (s *Scheduler) TriggerFastWake() {
	select {
	case s.fastWakeCh <- struct{}{}:
	default:
	}
}

// CurrentFastInterval computes 5s when >=1 SSE subscriber is active on the primary path, else 30s.
func (s *Scheduler) CurrentFastInterval() time.Duration {
	hasSubscribers := s.broker != nil && s.broker.SubscriberCount() > 0
	isFallback := false
	if s.connector != nil {
		st := s.connector.Status()
		isFallback = st.IsFallbackPath
	}
	if hasSubscribers && !isFallback {
		return s.fastIntervalActive
	}
	return s.fastIntervalRelaxed
}

// RunModemAT executes a gl_modem AT command serialized by modemATMutex and bounded by router-side timeout.
func (s *Scheduler) RunModemAT(ctx context.Context, slot int, atCommand string) (string, error) {
	s.modemATMutex.Lock()
	defer s.modemATMutex.Unlock()

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(s.slowTimeoutSeconds+2)*time.Second)
	defer cancel()

	// Single-quote escape atCommand cleanly for POSIX sh on router
	cmd := fmt.Sprintf("/usr/bin/timeout %d gl_modem -B cpu -U %d AT %s",
		s.slowTimeoutSeconds, slot, shellSingleQuote(atCommand))
	out, errOut, err := s.connector.RunCommandNoRetry(execCtx, cmd, nil)
	if err != nil {
		return string(out), fmt.Errorf("gl_modem AT error (%s): %w", string(errOut), err)
	}
	return string(out), nil
}

// WithModemMutex serializes an arbitrary mutating cellular or AT operation against gl_modem traffic.
func (s *Scheduler) WithModemMutex(fn func() error) error {
	s.modemATMutex.Lock()
	defer s.modemATMutex.Unlock()
	return fn()
}

// TriggerSlowCoalesced runs or coalesces an on-demand slow-tier AT refresh so concurrent callers never
// execute overlapping gl_modem commands.
func (s *Scheduler) TriggerSlowCoalesced(ctx context.Context, fn func(context.Context) error) error {
	s.mu.Lock()
	if s.slowActive {
		waitCh := make(chan error, 1)
		s.slowWaiters = append(s.slowWaiters, waitCh)
		s.mu.Unlock()
		select {
		case err := <-waitCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.slowActive = true
	s.mu.Unlock()

	err := fn(ctx)

	s.mu.Lock()
	waiters := s.slowWaiters
	s.slowWaiters = nil
	s.slowActive = false
	s.mu.Unlock()

	for _, ch := range waiters {
		ch <- err
		close(ch)
	}
	return err
}

// Start launches the adaptive fast-tier and slow-tier polling loops.
func (s *Scheduler) Start(ctx context.Context) {
	go s.fastLoop(ctx)
	go s.slowLoop(ctx)
}

func (s *Scheduler) fastLoop(ctx context.Context) {
	for {
		interval := s.CurrentFastInterval()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			s.mu.Lock()
			cb := s.onFastPoll
			s.mu.Unlock()
			if cb != nil {
				cb(ctx)
			}
		case <-s.fastWakeCh:
			timer.Stop()
			s.mu.Lock()
			cb := s.onFastPoll
			s.mu.Unlock()
			if cb != nil {
				cb(ctx)
			}
		}
	}
}

func (s *Scheduler) slowLoop(ctx context.Context) {
	ticker := time.NewTicker(s.slowIntervalActive)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.broker != nil && s.broker.SubscriberCount() == 0 {
				continue
			}
			s.mu.Lock()
			cb := s.onSlowPoll
			s.mu.Unlock()
			if cb != nil {
				_ = s.TriggerSlowCoalesced(ctx, func(c context.Context) error {
					cb(c)
					return nil
				})
			}
		}
	}
}

func shellSingleQuote(s string) string {
	return "'" + replaceAll(s, "'", `'\''`) + "'"
}

func replaceAll(s, old, new string) string {
	for i := 0; i < len(s); i++ {
		if i+len(old) <= len(s) && s[i:i+len(old)] == old {
			return s[:i] + new + replaceAll(s[i+len(old):], old, new)
		}
	}
	return s
}
