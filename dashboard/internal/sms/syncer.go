package sms

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

const spoolRoot = "/etc/spool/sms"

var spoolDirs = []string{"incoming", "storage", "outgoing", "checked", "sent", "failed"}

type fileKey struct {
	dir  string
	name string
}

type fileStat struct {
	size  int
	mtime int64
}

// Syncer incrementally synchronizes /etc/spool/sms/* over SSH into SQLite,
// respecting soft-delete tombstones, initial-backfill protection, and router-timezone stale cutoffs.
type Syncer struct {
	store     *Store
	connector *router.Connector
	cellular  *cellular.Collector
	broker    *events.Broker
	redactor  *redact.Redactor
	logger    *slog.Logger

	pollInterval time.Duration
	maxSMSAge    time.Duration

	mu                       sync.Mutex
	seen                     map[fileKey]fileStat
	initialInventoryCaptured bool
	pendingBackfill          map[string]struct{}
	sweptStage               bool
	wakeCh                   chan struct{}
	onFreshIn   func(context.Context, Message)
	onStaleIn   func(context.Context, Message)
}

// NewSyncer constructs an SMS spool Syncer.
func NewSyncer(
	store *Store,
	connector *router.Connector,
	cell *cellular.Collector,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
	pollInterval time.Duration,
	maxSMSAge time.Duration,
) *Syncer {
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	if maxSMSAge <= 0 {
		maxSMSAge = 10 * time.Minute
	}
	return &Syncer{
		store:        store,
		connector:    connector,
		cellular:     cell,
		broker:       broker,
		redactor:     redactor,
		logger:       logger,
		pollInterval: pollInterval,
		maxSMSAge:       maxSMSAge,
		seen:            make(map[fileKey]fileStat),
		pendingBackfill: make(map[string]struct{}),
		wakeCh:          make(chan struct{}, 1),
	}
}

// SetAutomationHooks wires handlers for newly arrived non-stale SMS and stale backlog skips.
func (s *Syncer) SetAutomationHooks(onFresh, onStale func(context.Context, Message)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onFreshIn = onFresh
	s.onStaleIn = onStale
}

// TriggerSync requests an immediate spool synchronization cycle.
func (s *Syncer) TriggerSync() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// Start runs the 5-second background spool sync loop until ctx is cancelled.
func (s *Syncer) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.SyncOnce(ctx)
			case <-s.wakeCh:
				_ = s.SyncOnce(ctx)
			}
		}
	}()
}

// SyncOnce executes a single incremental spool synchronization pass.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if s.connector == nil {
		return router.ErrNoRouterEndpoint
	}

	s.mu.Lock()
	needSweep := !s.sweptStage
	s.mu.Unlock()
	if needSweep {
		sweepCmd := `[ ! -d /etc/spool/sms/.staging ] || rm -f /etc/spool/sms/.staging/dash_*`
		if _, _, sweepErr := s.connector.RunCommand(ctx, sweepCmd, nil); sweepErr == nil {
			s.mu.Lock()
			s.sweptStage = true
			s.mu.Unlock()
			if s.logger != nil {
				s.logger.Debug("swept stale outbound sms staging files")
			}
		} else if s.logger != nil {
			s.logger.Debug("deferred sms staging sweep; router staging check/cleanup failed")
		}
	}

	listCmd := `echo "===CLOCK==="; date '+%Y-%m-%d %H:%M:%S %z'; echo "===STAT==="; /bin/stat -c '%n %s %Y' /etc/spool/sms/incoming/* /etc/spool/sms/storage/* /etc/spool/sms/outgoing/* /etc/spool/sms/checked/* /etc/spool/sms/sent/* /etc/spool/sms/failed/* 2>/dev/null || true`
	out, _, err := s.connector.RunCommand(ctx, listCmd, nil)
	if err != nil {
		return err
	}

	routerNow, routerLoc, entries := parseInventoryOutput(string(out))

	backfillDone, err := s.store.IsInitialBackfillDone()
	if err != nil {
		return err
	}

	simNames := map[int]string{}
	if s.cellular != nil {
		snap := s.cellular.CurrentSnapshot(24)
		for _, sl := range snap.Slots {
			simNames[sl.Slot] = sl.FriendlyName
		}
	}

	s.mu.Lock()
	onFresh := s.onFreshIn
	onStale := s.onStaleIn
	firstBackfillPass := !backfillDone && !s.initialInventoryCaptured
	if !backfillDone && s.initialInventoryCaptured {
		presentNames := make(map[string]struct{}, len(entries))
		for _, ent := range entries {
			presentNames[ent.name] = struct{}{}
		}
		for pendingName := range s.pendingBackfill {
			if _, stillPresent := presentNames[pendingName]; !stillPresent {
				delete(s.pendingBackfill, pendingName)
			}
		}
	}
	s.mu.Unlock()

	var anyUpdates bool
	var freshQueue []Message
	var staleQueue []Message

	for _, ent := range entries {
		key := fileKey{dir: ent.dir, name: ent.name}
		s.mu.Lock()
		prev, known := s.seen[key]
		_, isPendingBackfill := s.pendingBackfill[ent.name]
		s.mu.Unlock()
		if known && prev.size == ent.size && prev.mtime == ent.mtime {
			continue
		}
		if ent.size <= 0 {
			if s.logger != nil {
				s.logger.Debug("skipping empty sms spool file", "spool_dir", ent.dir)
			}
			s.mu.Lock()
			s.seen[key] = fileStat{size: ent.size, mtime: ent.mtime}
			delete(s.pendingBackfill, ent.name)
			s.mu.Unlock()
			continue
		}

		// Read exact file over SSH and verify read byte count matches reported size
		fullPath := path.Join(spoolRoot, ent.dir, ent.name)
		rawBytes, _, err := s.connector.RunCommand(ctx, "cat "+posixQuote(fullPath), nil)
		if err != nil {
			if !backfillDone && (firstBackfillPass || isPendingBackfill) {
				s.mu.Lock()
				s.pendingBackfill[ent.name] = struct{}{}
				s.mu.Unlock()
			}
			continue
		}
		if len(rawBytes) != ent.size {
			if !backfillDone && (firstBackfillPass || isPendingBackfill) {
				s.mu.Lock()
				s.pendingBackfill[ent.name] = struct{}{}
				s.mu.Unlock()
			}
			if s.logger != nil {
				s.logger.Warn("discarding partial sms spool read", "spool_dir", ent.dir, "expected_bytes", ent.size, "actual_bytes", len(rawBytes))
			}
			continue
		}

		parsed, err := ParseSpoolFile(rawBytes, ent.dir, ent.name, routerLoc)
		if err != nil {
			// Full file bytes were read cleanly, so a parse failure is permanent for this size/mtime:
			// record seen + remove from pendingBackfill so one corrupt file never stalls onboarding forever.
			if s.logger != nil {
				s.logger.Warn("failed to parse sms spool file", "spool_dir", ent.dir, "error", err)
			}
			s.mu.Lock()
			s.seen[key] = fileStat{size: ent.size, mtime: ent.mtime}
			delete(s.pendingBackfill, ent.name)
			s.mu.Unlock()
			continue
		}

		registerPhoneSecret(s.redactor, parsed.Sender, parsed.Recipient)

		simName := simNames[parsed.Slot]
		if parsed.Direction == "inbound" {
			isInitialEntry := !backfillDone && (firstBackfillPass || isPendingBackfill)
			isStale := isInitialEntry || !parsed.TimestampParsed || routerNow.Sub(parsed.ReceivedAtUTC) > s.maxSMSAge
			skipReason := ""
			if isInitialEntry {
				skipReason = "backfill"
			} else if isStale {
				skipReason = "skipped_stale"
			}
			msg := Message{
				ID:                   uuid.NewString(),
				Direction:            "inbound",
				Slot:                 parsed.Slot,
				SimName:              simName,
				Sender:               parsed.Sender,
				SenderTOA:            parsed.SenderTOA,
				Body:                 parsed.Body,
				SpoolDir:             parsed.SpoolDir,
				SpoolBasename:        parsed.SpoolBasename,
				ContentHash:          parsed.ContentHash,
				Status:               parsed.Status,
				IsRead:               parsed.SpoolDir == "storage",
				RouterTimestamp:      parsed.RouterTimestamp,
				ReceivedAt:           parsed.ReceivedAtUTC.Format(time.RFC3339),
				AutomationEvaluated:  isStale,
				AutomationSkipReason: skipReason,
			}
			inserted, saved, err := s.store.UpsertInbound(msg)
			if err != nil {
				if isInitialEntry {
					s.mu.Lock()
					s.pendingBackfill[ent.name] = struct{}{}
					s.mu.Unlock()
				}
				continue
			}
			anyUpdates = true
			if inserted && saved != nil {
				if s.logger != nil {
					s.logger.Info("ingested inbound sms", "sms_id", saved.ID, "slot", saved.Slot, "spool_dir", saved.SpoolDir, "stale", isStale, "skip_reason", skipReason)
				}
				if !isStale {
					freshQueue = append(freshQueue, *saved)
				} else if !isInitialEntry && skipReason == "skipped_stale" {
					staleQueue = append(staleQueue, *saved)
				}
			}
		} else {
			msg := Message{
				ID:              uuid.NewString(),
				Direction:       "outbound",
				Slot:            parsed.Slot,
				SimName:         simName,
				Recipient:       parsed.Recipient,
				RecipientTOA:    parsed.RecipientTOA,
				Body:            parsed.Body,
				SpoolDir:        parsed.SpoolDir,
				SpoolBasename:   parsed.SpoolBasename,
				ContentHash:     parsed.ContentHash,
				Status:          parsed.Status,
				IsRead:          true,
				RouterTimestamp: parsed.RouterTimestamp,
				ReceivedAt:      parsed.ReceivedAtUTC.Format(time.RFC3339),
			}
			changed, savedOut, err := s.store.UpsertOutboundFromSpool(msg)
			if err == nil && changed {
				anyUpdates = true
				if s.logger != nil && savedOut != nil {
					s.logger.Info("updated outbound sms spool state", "sms_id", savedOut.ID, "slot", savedOut.Slot, "spool_dir", savedOut.SpoolDir, "status", savedOut.Status)
				}
			}
		}

		s.mu.Lock()
		s.seen[key] = fileStat{size: ent.size, mtime: ent.mtime}
		delete(s.pendingBackfill, ent.name)
		s.mu.Unlock()
	}

	if !backfillDone {
		s.mu.Lock()
		s.initialInventoryCaptured = true
		pendingCount := len(s.pendingBackfill)
		s.mu.Unlock()
		if pendingCount == 0 {
			_ = s.store.MarkInitialBackfillDone()
			if s.logger != nil {
				s.logger.Info("completed initial sms spool backfill", "entries", len(entries))
			}
		}
	}

	if anyUpdates && s.broker != nil {
		s.broker.Publish("sms.updated", map[string]any{"updated": true})
	}

	for _, m := range staleQueue {
		if onStale != nil {
			onStale(ctx, m)
		}
	}
	for _, m := range freshQueue {
		if onFresh != nil {
			onFresh(ctx, m)
		}
	}

	return nil
}

// DeleteFromRouterSpool removes the physical spool file matching dir/basename on the router.
// It returns (true, nil) only when at least one matching spool file existed and was removed,
// and (false, nil) when basename is empty, staged, an ignored internal smstools3 artifact, or
// already absent on the router.
func (s *Syncer) DeleteFromRouterSpool(ctx context.Context, spoolDir, basename string) (bool, error) {
	if basename == "" || spoolDir == "staging" || isIgnoredSpoolFile(basename) {
		return false, nil
	}
	if s.connector == nil {
		return false, router.ErrNoRouterEndpoint
	}
	allowed := false
	for _, d := range spoolDirs {
		if d == spoolDir {
			allowed = true
			break
		}
	}
	if !allowed || strings.Contains(basename, "/") || strings.Contains(basename, "..") {
		return false, fmt.Errorf("invalid spool path")
	}
	var targets []string
	if spoolDir == "incoming" || spoolDir == "storage" {
		targets = append(targets,
			posixQuote(path.Join(spoolRoot, "incoming", basename)),
			posixQuote(path.Join(spoolRoot, "storage", basename)),
		)
	} else {
		for _, outDir := range []string{"outgoing", "checked", "sent", "failed"} {
			targets = append(targets, posixQuote(path.Join(spoolRoot, outDir, basename)))
		}
	}
	cmd := fmt.Sprintf(
		`removed=0; for f in %s; do if [ -e "$f" ] || [ -L "$f" ]; then rm -f "$f" || exit 1; removed=1; fi; done; printf '%%s\n' "$removed"`,
		strings.Join(targets, " "),
	)
	out, _, err := s.connector.RunCommand(ctx, cmd, nil)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "1", nil
}

func registerPhoneSecret(red *redact.Redactor, vals ...string) {
	if red == nil {
		return
	}
	for _, v := range vals {
		trimmed := strings.TrimSpace(v)
		digits := 0
		for _, r := range trimmed {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		if digits >= 7 {
			red.AddSecrets(trimmed)
		}
	}
}

type spoolEntry struct {
	dir   string
	name  string
	size  int
	mtime int64
}

func parseInventoryOutput(raw string) (routerNow time.Time, routerLoc *time.Location, entries []spoolEntry) {
	routerLoc = time.UTC
	routerNow = time.Now().UTC()

	lines := strings.Split(raw, "\n")
	section := ""
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		switch trimmed {
		case "===CLOCK===":
			section = "CLOCK"
			continue
		case "===STAT===":
			section = "STAT"
			continue
		}
		if trimmed == "" {
			continue
		}
		switch section {
		case "CLOCK":
			if t, err := time.Parse("2006-01-02 15:04:05 -0700", trimmed); err == nil {
				routerLoc = t.Location()
				routerNow = t.UTC()
			}
		case "STAT":
			// /etc/spool/sms/<dir>/<name> <size> <mtime>
			fields := strings.Fields(trimmed)
			if len(fields) < 3 {
				continue
			}
			fullPath := fields[0]
			size, err1 := strconv.Atoi(fields[len(fields)-2])
			mtime, err2 := strconv.ParseInt(fields[len(fields)-1], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			rel := strings.TrimPrefix(fullPath, spoolRoot+"/")
			parts := strings.SplitN(rel, "/", 2)
			if len(parts) != 2 {
				continue
			}
			if isIgnoredSpoolFile(parts[1]) {
				continue
			}
			entries = append(entries, spoolEntry{
				dir:   parts[0],
				name:  parts[1],
				size:  size,
				mtime: mtime,
			})
		}
	}
	return routerNow, routerLoc, entries
}

// isIgnoredSpoolFile reports whether a filename inside /etc/spool/sms/<dir> is an internal
// smstools3 artifact (multipart concatenation buffers, lock files, .tmp files, or dotfiles)
// rather than an SMS spool file. Short-lived mkstemp files that share the regular
// <modem>.XXXXXX naming pattern are handled separately by the empty-file skip and parser checks.
func isIgnoredSpoolFile(name string) bool {
	if name == "" || name == "*" || strings.HasPrefix(name, ".") {
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, "-concatenated") ||
		strings.Contains(lower, "-concatenated.") ||
		strings.HasSuffix(lower, ".lock") ||
		strings.HasSuffix(lower, ".tmp")
}

func posixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
