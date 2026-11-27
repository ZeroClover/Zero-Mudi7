package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"

	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/rules/dsl"
)

const (
	PresetDaily       = "daily"
	PresetHourly      = "hourly"
	PresetEvery10m    = "every_10m"
	PresetEveryMinute = "every_minute"
	PresetCustom      = "custom"
)

var (
	// Standard 5-field cron (NO seconds) plus descriptors (@daily, @hourly, @every <duration>, etc.).
	extendedCronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	// Leap-year UTC reference so valid leap-day schedules (e.g. "0 0 29 2 *") are accepted deterministically.
	cronNeverFireRefUTC = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
)

// ResolveScheduleExpression normalizes a schedule preset and returns its cron expression.
func ResolveScheduleExpression(preset, expr string) (string, string, error) {
	p := strings.ToLower(strings.TrimSpace(preset))
	e := strings.TrimSpace(expr)

	switch p {
	case PresetDaily:
		return PresetDaily, "0 0 * * *", nil
	case PresetHourly:
		return PresetHourly, "0 * * * *", nil
	case PresetEvery10m:
		return PresetEvery10m, "*/10 * * * *", nil
	case PresetEveryMinute:
		return PresetEveryMinute, "* * * * *", nil
	case PresetCustom, "":
		if e == "" {
			return "", "", errors.New("cron_expression is required for custom schedule")
		}
		return PresetCustom, e, nil
	default:
		return "", "", fmt.Errorf("unsupported schedule_preset %q", preset)
	}
}

// ParseAndValidateCron parses a 5-field Extended Cron expression (without seconds) or descriptor,
// rejecting 6-field expressions, sub-1m intervals, and never-firing schedules deterministically.
func ParseAndValidateCron(expr string) (cron.Schedule, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, errors.New("cron expression cannot be empty")
	}
	if !strings.HasPrefix(trimmed, "@") {
		fields := strings.Fields(trimmed)
		if len(fields) != 5 {
			return nil, fmt.Errorf("invalid cron expression: 5-field cron syntax (without seconds) or descriptors (@daily, @hourly, @every 1m) are required (got %d fields)", len(fields))
		}
	}

	sched, err := extendedCronParser.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid cron expression: %w", err)
	}

	// Deterministic >= 1m minimum firing interval check independent of wall-clock time.
	switch s := sched.(type) {
	case cron.ConstantDelaySchedule:
		if s.Delay < time.Minute {
			return nil, errors.New("minimum cron firing interval is 1 minute (>= 1m)")
		}
	case *cron.ConstantDelaySchedule:
		if s == nil || s.Delay < time.Minute {
			return nil, errors.New("minimum cron firing interval is 1 minute (>= 1m)")
		}
	case *cron.SpecSchedule:
		// 5-field SpecSchedule fires at second 0 of matching minutes -> consecutive ticks are inherently >= 1m apart.
	default:
		return nil, fmt.Errorf("unsupported cron schedule type %T", sched)
	}

	// Deterministic never-firing detection from leap-year reference 2000-01-01.
	if sched.Next(cronNeverFireRefUTC).IsZero() {
		return nil, errors.New("cron expression never fires")
	}

	return sched, nil
}

// CronValidateResponse is returned by POST /api/rules/cron/validate.
type CronValidateResponse struct {
	Valid    bool     `json:"valid"`
	Timezone string   `json:"timezone,omitempty"`
	NextRuns []string `json:"next_runs,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// ValidateAndPreviewCron validates an expression and computes upcoming run timestamps in time.Local.
func ValidateAndPreviewCron(expr string, now time.Time, count int) CronValidateResponse {
	if count <= 0 {
		count = 5
	}
	sched, err := ParseAndValidateCron(expr)
	if err != nil {
		return CronValidateResponse{Valid: false, Error: err.Error()}
	}
	localNow := now.In(time.Local)
	runs := make([]string, 0, count)
	cur := localNow
	for i := 0; i < count; i++ {
		next := sched.Next(cur)
		if next.IsZero() {
			break
		}
		runs = append(runs, next.Format(time.RFC3339))
		cur = next
	}
	return CronValidateResponse{
		Valid:    true,
		Timezone: activeTimezoneLabel(localNow),
		NextRuns: runs,
	}
}

func activeTimezoneLabel(t time.Time) string {
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		return tz
	}
	locName := t.Location().String()
	if locName != "" && locName != "Local" {
		return locName
	}
	zone, offset := t.Zone()
	if zone == "" {
		zone = "Local"
	}
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	hours := offset / 3600
	mins := (offset % 3600) / 60
	return fmt.Sprintf("%s (UTC%s%02d:%02d)", zone, sign, hours, mins)
}

type cronEntry struct {
	ruleID         string
	ruleName       string
	kind           string
	schedulePreset string
	cronExpr       string
	sched          cron.Schedule
	nextAt         time.Time
}

// CronScheduler drives enabled Scheduled automation rules directly from each rule's cron.Schedule.Next(),
// retaining pending countdowns across unrelated Reload() calls and skipping overlapping runs cleanly.
type CronScheduler struct {
	store  *Store
	engine *Engine
	broker *events.Broker
	logger *slog.Logger
	nowFn  func() time.Time

	reloadMu sync.Mutex
	mu       sync.Mutex
	entries  map[string]*cronEntry
	running  map[string]bool
	reloadCh chan struct{}
	wg       sync.WaitGroup
}

// NewCronScheduler constructs a CronScheduler honoring time.Local (TZ).
func NewCronScheduler(store *Store, engine *Engine, broker *events.Broker, logger *slog.Logger) *CronScheduler {
	return &CronScheduler{
		store:    store,
		engine:   engine,
		broker:   broker,
		logger:   logger,
		nowFn:    func() time.Time { return time.Now().In(time.Local) },
		entries:  make(map[string]*cronEntry),
		running:  make(map[string]bool),
		reloadCh: make(chan struct{}, 1),
	}
}

// SetClock overrides the clock used by CronScheduler (primarily for deterministic unit tests).
func (s *CronScheduler) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.nowFn = func() time.Time { return time.Now().In(time.Local) }
	} else {
		s.nowFn = fn
	}
}

// Start runs the background scheduler loop until ctx is canceled.
func (s *CronScheduler) Start(ctx context.Context) {
	s.Reload()
	go s.loop(ctx)
}

// Reload refreshes enabled scheduled rules immediately:
// - Retains pending nextAt for rules whose (kind, schedule_preset, cron_expression) is unchanged.
// - Recomputes nextAt for new or modified schedules.
// - Prunes deleted or disabled rules.
func (s *CronScheduler) Reload() {
	if s.store == nil {
		return
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	allRules, err := s.store.ListRules()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("cron scheduler failed to load rules", "error", err)
		}
		return
	}

	s.mu.Lock()
	now := s.nowFn()
	nextEntries := make(map[string]*cronEntry)
	for _, r := range allRules {
		if !r.Enabled || r.Kind != dsl.KindSchedule {
			continue
		}
		preset, resolvedExpr, err := ResolveScheduleExpression(r.SchedulePreset, r.CronExpression)
		if err != nil {
			continue
		}
		sched, err := ParseAndValidateCron(resolvedExpr)
		if err != nil {
			continue
		}
		if prev, ok := s.entries[r.ID]; ok &&
			prev.kind == r.Kind &&
			prev.schedulePreset == preset &&
			prev.cronExpr == resolvedExpr {
			prev.ruleName = r.Name
			nextEntries[r.ID] = prev
			continue
		}
		nextAt := sched.Next(now)
		if nextAt.IsZero() {
			continue
		}
		nextEntries[r.ID] = &cronEntry{
			ruleID:         r.ID,
			ruleName:       r.Name,
			kind:           r.Kind,
			schedulePreset: preset,
			cronExpr:       resolvedExpr,
			sched:          sched,
			nextAt:         nextAt,
		}
	}
	s.entries = nextEntries
	s.mu.Unlock()

	select {
	case s.reloadCh <- struct{}{}:
	default:
	}
}

// NextRunFor returns the currently scheduled next fire time for a rule UUID (if scheduled).
func (s *CronScheduler) NextRunFor(ruleID string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ruleID]
	if !ok {
		return time.Time{}, false
	}
	return e.nextAt, true
}

// WaitInFlight blocks until all dispatched scheduled executions complete (useful for tests/shutdown).
func (s *CronScheduler) WaitInFlight() {
	s.wg.Wait()
}

func (s *CronScheduler) loop(ctx context.Context) {
	for {
		delay := s.nextWakeDelay()
		if delay < 0 {
			select {
			case <-ctx.Done():
				return
			case <-s.reloadCh:
				continue
			}
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.reloadCh:
			timer.Stop()
			continue
		case <-timer.C:
			s.ProcessDue(ctx)
		}
	}
}

func (s *CronScheduler) nextWakeDelay() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return -1
	}
	now := s.nowFn()
	var earliest time.Time
	for _, e := range s.entries {
		if earliest.IsZero() || e.nextAt.Before(earliest) {
			earliest = e.nextAt
		}
	}
	d := earliest.Sub(now)
	if d < 0 {
		return 0
	}
	return d
}

// ProcessDue checks all scheduled rules against the current clock, advances their nextAt cleanly,
// skips overlapping executions with skipped_overlap, and launches due evaluations.
func (s *CronScheduler) ProcessDue(ctx context.Context) {
	type dueItem struct {
		ruleID   string
		ruleName string
		cronExpr string
		firedAt  time.Time
		overlap  bool
	}

	s.mu.Lock()
	now := s.nowFn()
	var due []dueItem
	for _, e := range s.entries {
		if !e.nextAt.After(now) {
			firedAt := e.nextAt
			nextNext := e.sched.Next(firedAt)
			if !nextNext.After(now) {
				nextNext = e.sched.Next(now)
			}
			e.nextAt = nextNext

			if s.running[e.ruleID] {
				due = append(due, dueItem{
					ruleID:   e.ruleID,
					ruleName: e.ruleName,
					cronExpr: e.cronExpr,
					firedAt:  firedAt,
					overlap:  true,
				})
			} else {
				s.running[e.ruleID] = true
				due = append(due, dueItem{
					ruleID:   e.ruleID,
					ruleName: e.ruleName,
					cronExpr: e.cronExpr,
					firedAt:  firedAt,
					overlap:  false,
				})
			}
		}
	}
	s.mu.Unlock()

	for _, item := range due {
		if item.overlap {
			s.recordOverlapSkip(item.ruleID, item.ruleName, item.firedAt)
			continue
		}
		s.wg.Add(1)
		go func(it dueItem) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.running, it.ruleID)
				s.mu.Unlock()
			}()
			if s.engine != nil {
				s.engine.EvaluateScheduled(ctx, it.ruleID, it.cronExpr, it.firedAt)
			}
		}(item)
	}
}

func (s *CronScheduler) recordOverlapSkip(ruleID, ruleName string, firedAt time.Time) {
	execID := uuid.NewString()
	ref := firedAt.Format(time.RFC3339)
	if s.store != nil {
		_ = s.store.InsertAudit(AuditEntry{
			ExecutionID: execID,
			TriggerType: TriggerTypeSchedule,
			TriggerRef:  ref,
			SMSID:       "",
			RuleID:      ruleID,
			RuleName:    ruleName,
			ActionIndex: -1,
			ActionType:  "schedule",
			Status:      "skipped",
			ErrorCode:   "skipped_overlap",
		})
	}
	if s.logger != nil {
		s.logger.Warn("skipped overlapping scheduled automation run", "rule_id", ruleID, "trigger_ref", ref, "status", "skipped", "error_code", "skipped_overlap")
	}
	if s.broker != nil {
		s.broker.Publish("automation.executed", map[string]any{
			"rule_id":      ruleID,
			"execution_id": execID,
			"trigger_type": TriggerTypeSchedule,
			"status":       "skipped",
			"error_code":   "skipped_overlap",
		})
	}
}
