package sms

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/common"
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

	syncMu sync.Mutex

	mu                       sync.Mutex
	baseCtx                  context.Context
	seen                     map[fileKey]fileStat
	backfillDoneCached       bool
	initialInventoryCaptured bool
	pendingBackfill          map[string]struct{}
	sweptStage               bool
	wakeCh                   chan struct{}
	onFreshIn                func(context.Context, Message)
	onStaleIn                func(context.Context, Message)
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
		store:           store,
		connector:       connector,
		cellular:        cell,
		broker:          broker,
		redactor:        redactor,
		logger:          logger,
		pollInterval:    pollInterval,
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
	s.mu.Lock()
	s.baseCtx = ctx
	s.mu.Unlock()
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

// SyncManual triggers a synchronous spool sync from an HTTP handler without allowing an
// HTTP client disconnect to cancel an already-ingested inbound SMS automation pipeline.
func (s *Syncer) SyncManual(reqCtx context.Context) error {
	if reqCtx != nil && reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	s.mu.Lock()
	parent := s.baseCtx
	s.mu.Unlock()
	if parent == nil {
		if reqCtx != nil {
			parent = context.WithoutCancel(reqCtx)
		} else {
			parent = context.Background()
		}
	}
	syncCtx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	return s.SyncOnce(syncCtx)
}

const (
	smsReadBatchSize   = 50
	smsBatchMarker     = "===SMS_BATCH_FILE=== "
	smsBatchReadScript = `while IFS= read -r p; do [ -n "$p" ] || continue; if [ -f "$p" ]; then sz=$(/bin/stat -c '%s' "$p" 2>/dev/null) || sz=-1; printf '===SMS_BATCH_FILE=== %s %s\n' "$p" "$sz"; if [ "$sz" -gt 0 ] 2>/dev/null; then cat "$p"; printf '\n'; fi; else printf '===SMS_BATCH_FILE=== %s -1\n' "$p"; fi; done`
)

// SyncOnce executes a single incremental spool synchronization pass.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if s.connector == nil {
		return router.ErrNoRouterEndpoint
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	s.mu.Lock()
	needSweep := !s.sweptStage
	backfillDone := s.backfillDoneCached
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

	if !backfillDone {
		backfillDone, err = s.store.IsInitialBackfillDone()
		if err != nil {
			return err
		}
		if backfillDone {
			s.mu.Lock()
			s.backfillDoneCached = true
			s.mu.Unlock()
		}
	}

	var simNames map[int]string
	if s.cellular != nil {
		simNames = s.cellular.SlotNames()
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

	type pendingEntry struct {
		ent               spoolEntry
		key               fileKey
		fullPath          string
		isPendingBackfill bool
	}
	var toRead []pendingEntry
	for _, ent := range entries {
		key := fileKey{dir: ent.dir, name: ent.name}
		prev, known := s.seen[key]
		if known && prev.size == ent.size && prev.mtime == ent.mtime {
			continue
		}
		if ent.size <= 0 {
			if s.logger != nil {
				s.logger.Debug("skipping empty sms spool file", "spool_dir", ent.dir)
			}
			s.seen[key] = fileStat{size: ent.size, mtime: ent.mtime}
			delete(s.pendingBackfill, ent.name)
			continue
		}
		_, isPending := s.pendingBackfill[ent.name]
		toRead = append(toRead, pendingEntry{
			ent:               ent,
			key:               key,
			fullPath:          path.Join(spoolRoot, ent.dir, ent.name),
			isPendingBackfill: isPending,
		})
	}
	s.mu.Unlock()

	type parsedItem struct {
		item   pendingEntry
		parsed *ParsedSpoolMessage
	}
	var ready []parsedItem

	markPendingIfBackfill := func(item pendingEntry) {
		if !backfillDone && (firstBackfillPass || item.isPendingBackfill) {
			s.mu.Lock()
			s.pendingBackfill[item.ent.name] = struct{}{}
			s.mu.Unlock()
		}
	}

	processRaw := func(item pendingEntry, rawBytes []byte, readOK bool) {
		if !readOK {
			markPendingIfBackfill(item)
			return
		}
		if len(rawBytes) != item.ent.size {
			markPendingIfBackfill(item)
			if s.logger != nil {
				s.logger.Warn("discarding partial sms spool read", "spool_dir", item.ent.dir, "expected_bytes", item.ent.size, "actual_bytes", len(rawBytes))
			}
			return
		}
		parsed, parseErr := ParseSpoolFile(rawBytes, item.ent.dir, item.ent.name, routerLoc)
		if parseErr != nil {
			if s.logger != nil {
				s.logger.Warn("failed to parse sms spool file", "spool_dir", item.ent.dir, "error", parseErr)
			}
			s.mu.Lock()
			s.seen[item.key] = fileStat{size: item.ent.size, mtime: item.ent.mtime}
			delete(s.pendingBackfill, item.ent.name)
			s.mu.Unlock()
			return
		}
		ready = append(ready, parsedItem{item: item, parsed: parsed})
	}

	if len(toRead) == 1 {
		item := toRead[0]
		rawBytes, _, rErr := s.connector.RunCommand(ctx, "cat "+posixQuote(item.fullPath), nil)
		processRaw(item, rawBytes, rErr == nil)
	} else if len(toRead) > 1 {
		for start := 0; start < len(toRead); start += smsReadBatchSize {
			end := start + smsReadBatchSize
			if end > len(toRead) {
				end = len(toRead)
			}
			chunk := toRead[start:end]
			paths := make([]string, len(chunk))
			for i, item := range chunk {
				paths[i] = item.fullPath
			}
			batchFiles := s.readSpoolBatch(ctx, paths)
			for _, item := range chunk {
				if rawBytes, ok := batchFiles[item.fullPath]; ok {
					processRaw(item, rawBytes, true)
					continue
				}
				// Missing/drifted file in batch: fall back to individual cat to preserve exact partial/error semantics.
				rawBytes, _, rErr := s.connector.RunCommand(ctx, "cat "+posixQuote(item.fullPath), nil)
				processRaw(item, rawBytes, rErr == nil)
			}
		}
	}

	var anyUpdates bool
	var freshQueue []Message
	var staleQueue []Message
	var phoneSecrets []string

	if len(ready) > 0 {
		type committedEntry struct {
			key  fileKey
			stat fileStat
			name string
		}
		var committed []committedEntry
		_ = s.store.WithTx(func(tx *sql.Tx) error {
			for _, pi := range ready {
				item := pi.item
				parsed := pi.parsed
				if parsed.Sender != "" {
					phoneSecrets = append(phoneSecrets, parsed.Sender)
				}
				if parsed.Recipient != "" {
					phoneSecrets = append(phoneSecrets, parsed.Recipient)
				}
				simName := ""
				if !parsed.SlotUnverified {
					simName = simNames[parsed.Slot]
				}
				if parsed.Direction == "inbound" {
					isInitialEntry := !backfillDone && (firstBackfillPass || item.isPendingBackfill)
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
						SlotUnverified:       parsed.SlotUnverified,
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
					inserted, changed, saved, uErr := s.store.UpsertInboundTx(tx, msg)
					if uErr != nil {
						if isInitialEntry {
							markPendingIfBackfill(item)
						}
						continue
					}
					if inserted || changed {
						anyUpdates = true
					}
					if saved != nil {
						saved.SlotUnverified = parsed.SlotUnverified
					}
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
					changed, savedOut, uErr := s.store.UpsertOutboundFromSpoolTx(tx, msg)
					if uErr == nil && changed {
						anyUpdates = true
						if s.logger != nil && savedOut != nil {
							s.logger.Info("updated outbound sms spool state", "sms_id", savedOut.ID, "slot", savedOut.Slot, "spool_dir", savedOut.SpoolDir, "status", savedOut.Status)
						}
					}
				}
				committed = append(committed, committedEntry{
					key:  item.key,
					stat: fileStat{size: item.ent.size, mtime: item.ent.mtime},
					name: item.ent.name,
				})
			}
			return nil
		})
		if len(phoneSecrets) > 0 {
			registerPhoneSecret(s.redactor, phoneSecrets...)
		}
		if len(committed) > 0 {
			s.mu.Lock()
			for _, c := range committed {
				s.seen[c.key] = c.stat
				delete(s.pendingBackfill, c.name)
			}
			s.mu.Unlock()
		}
	}

	if !backfillDone {
		s.mu.Lock()
		s.initialInventoryCaptured = true
		pendingCount := len(s.pendingBackfill)
		s.mu.Unlock()
		if pendingCount == 0 {
			if err := s.store.MarkInitialBackfillDone(); err == nil {
				s.mu.Lock()
				s.backfillDoneCached = true
				s.mu.Unlock()
			}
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

func (s *Syncer) readSpoolBatch(ctx context.Context, paths []string) map[string][]byte {
	var stdinBuf bytes.Buffer
	for _, p := range paths {
		stdinBuf.WriteString(p)
		stdinBuf.WriteByte('\n')
	}
	out, _, err := s.connector.RunCommand(ctx, smsBatchReadScript, &stdinBuf)
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseSpoolBatchOutput(out)
}

func parseSpoolBatchOutput(raw []byte) map[string][]byte {
	res := make(map[string][]byte)
	marker := []byte(smsBatchMarker)
	pos := 0
	for pos < len(raw) {
		if !bytes.HasPrefix(raw[pos:], marker) {
			return res
		}
		nl := bytes.IndexByte(raw[pos:], '\n')
		if nl < 0 {
			return res
		}
		header := string(raw[pos+len(marker) : pos+nl])
		pos += nl + 1
		sp := strings.LastIndexByte(header, ' ')
		if sp <= 0 {
			return res
		}
		p := header[:sp]
		sz, err := strconv.Atoi(header[sp+1:])
		if err != nil || sz < 0 {
			continue
		}
		if sz == 0 {
			res[p] = []byte{}
			continue
		}
		if pos+sz > len(raw) {
			return res
		}
		data := append([]byte(nil), raw[pos:pos+sz]...)
		pos += sz
		if pos < len(raw) && raw[pos] == '\n' {
			pos++
		} else {
			return res
		}
		res[p] = data
	}
	return res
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

func posixQuote(s string) string { return common.PosixQuote(s) }
