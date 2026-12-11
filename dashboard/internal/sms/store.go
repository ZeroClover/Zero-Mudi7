package sms

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"zero-mudi7/dashboard/internal/common"
)

type sqlExecQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
	Exec(query string, args ...any) (sql.Result, error)
}

var ErrNotFound = errors.New("sms message not found")

// Message represents a synchronized or queued SMS record stored in SQLite.
type Message struct {
	ID                   string `json:"id"`
	Direction            string `json:"direction"`
	Slot                 int    `json:"slot"`
	SlotUnverified       bool   `json:"-"`
	SimName              string `json:"sim_name"`
	Sender               string `json:"sender"`
	SenderTOA            string `json:"sender_toa"`
	Recipient            string `json:"recipient"`
	RecipientTOA         string `json:"recipient_toa"`
	Body                 string `json:"body"`
	SpoolDir             string `json:"spool_dir"`
	SpoolBasename        string `json:"spool_basename"`
	ContentHash          string `json:"content_hash"`
	Status               string `json:"status"`
	IsRead               bool   `json:"is_read"`
	RouterTimestamp      string `json:"router_timestamp"`
	ReceivedAt           string `json:"received_at"`
	DeletedAt            string `json:"deleted_at,omitempty"`
	AutomationEvaluated  bool   `json:"automation_evaluated"`
	AutomationSkipReason string `json:"automation_skip_reason,omitempty"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

// ListFilter filters SMS records in /api/sms.
type ListFilter struct {
	Slot      int
	Direction string
	Unread    bool
	Query     string
	Limit     int
	Offset    int
}

// Store handles SQLite persistence for dual-slot SMS messages and soft-delete tombstones.
type Store struct {
	db *sql.DB
}

// NewStore creates an SMS Store.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// List returns non-deleted SMS messages matching filter, ordered newest first.
func (s *Store) List(f ListFilter) ([]Message, error) {
	var where []string
	var args []any
	where = append(where, "deleted_at IS NULL")

	if f.Slot == 1 || f.Slot == 2 {
		where = append(where, "slot = ?")
		args = append(args, f.Slot)
	}
	if f.Direction == "inbound" || f.Direction == "outbound" {
		where = append(where, "direction = ?")
		args = append(args, f.Direction)
	}
	if f.Unread {
		where = append(where, "is_read = 0")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		like := "%" + esc + "%"
		where = append(where, `(id LIKE ? ESCAPE '\' OR sender LIKE ? ESCAPE '\' OR recipient LIKE ? ESCAPE '\' OR body LIKE ? ESCAPE '\' OR sim_name LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like)
	}

	limit := f.Limit
	if limit <= 0 || limit > 501 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	query := fmt.Sprintf(`
		SELECT id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
		       body, spool_dir, spool_basename, content_hash, status, is_read,
		       router_timestamp, received_at, COALESCE(deleted_at, ''),
		       automation_evaluated, automation_skip_reason, created_at, updated_at
		FROM sms_messages
		WHERE %s
		ORDER BY received_at DESC, created_at DESC, id DESC
		LIMIT ? OFFSET ?
	`, strings.Join(where, " AND "))
	args = append(args, limit, offset)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if out == nil {
		out = []Message{}
	}
	return out, rows.Err()
}

// Get returns a single SMS record by ID.
func (s *Store) Get(id string) (*Message, error) {
	row := s.db.QueryRow(`
		SELECT id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
		       body, spool_dir, spool_basename, content_hash, status, is_read,
		       router_timestamp, received_at, COALESCE(deleted_at, ''),
		       automation_evaluated, automation_skip_reason, created_at, updated_at
		FROM sms_messages WHERE id = ?
	`, id)
	m, err := scanMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// MarkRead updates read/unread status for one message.
func (s *Store) MarkRead(id string, isRead bool) (*Message, error) {
	val := 0
	if isRead {
		val = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(`UPDATE sms_messages SET is_read = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL`, val, now, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.Get(id)
}

// MarkReadBatch updates read/unread status for multiple non-deleted messages in a single query
// and returns the updated records. Missing or soft-deleted IDs are ignored idempotently.
func (s *Store) MarkReadBatch(ids []string, isRead bool) ([]Message, error) {
	seen := make(map[string]struct{}, len(ids))
	clean := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return []Message{}, nil
	}

	val := 0
	if isRead {
		val = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	placeholders := make([]string, len(clean))
	updateArgs := make([]any, 0, len(clean)+2)
	updateArgs = append(updateArgs, val, now)
	selectArgs := make([]any, 0, len(clean))
	for i, id := range clean {
		placeholders[i] = "?"
		updateArgs = append(updateArgs, id)
		selectArgs = append(selectArgs, id)
	}
	inClause := strings.Join(placeholders, ",")

	if _, err := s.db.Exec(
		fmt.Sprintf(`UPDATE sms_messages SET is_read = ?, updated_at = ? WHERE deleted_at IS NULL AND id IN (%s)`, inClause),
		updateArgs...,
	); err != nil {
		return nil, err
	}

	rows, err := s.db.Query(
		fmt.Sprintf(`
			SELECT id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
			       body, spool_dir, spool_basename, content_hash, status, is_read,
			       router_timestamp, received_at, COALESCE(deleted_at, ''),
			       automation_evaluated, automation_skip_reason, created_at, updated_at
			FROM sms_messages
			WHERE deleted_at IS NULL AND id IN (%s)
			ORDER BY received_at DESC, created_at DESC, id DESC
		`, inClause),
		selectArgs...,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]Message, 0, len(clean))
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SoftDelete sets deleted_at tombstone (preserving automation_evaluated) and returns spool metadata.
func (s *Store) SoftDelete(id string) (*Message, error) {
	m, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`UPDATE sms_messages SET deleted_at = ?, updated_at = ? WHERE id = ?`, now, now, id); err != nil {
		return nil, err
	}
	m.DeletedAt = now
	return m, nil
}

// HasOtherActiveWithBasename reports whether another non-deleted, non-ghost message shares
// the same direction and spool_basename. Legacy empty inbound ghost rows are excluded so
// deleting a real SMS with delete_spool=true is not blocked by an unremoved ghost row.
func (s *Store) HasOtherActiveWithBasename(excludeID, direction, spoolBasename string) (bool, error) {
	if spoolBasename == "" {
		return false, nil
	}
	var exists int
	err := s.db.QueryRow(
		`SELECT EXISTS(
			SELECT 1 FROM sms_messages
			WHERE deleted_at IS NULL
			  AND direction = ?
			  AND spool_basename = ?
			  AND id != ?
			  AND NOT (direction = 'inbound' AND TRIM(sender) = '' AND TRIM(body) = '')
		)`,
		direction, spoolBasename, excludeID,
	).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists != 0, nil
}

// MarkAutomationEvaluated marks an SMS as evaluated by the automation engine.
func (s *Store) MarkAutomationEvaluated(id, skipReason string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`UPDATE sms_messages SET automation_evaluated = 1, automation_skip_reason = ?, updated_at = ? WHERE id = ?`,
		skipReason, now, id,
	)
	return err
}

// IsInitialBackfillDone checks whether initial onboarding spool backfill has completed.
func (s *Store) IsInitialBackfillDone() (bool, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM app_meta WHERE key = 'sms_initial_sync_completed'`).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return val == "1", nil
}

// MarkInitialBackfillDone records completion of initial onboarding spool backfill.
func (s *Store) MarkInitialBackfillDone() error {
	_, err := s.db.Exec(
		`INSERT INTO app_meta (key, value) VALUES ('sms_initial_sync_completed', '1') ON CONFLICT(key) DO UPDATE SET value = '1'`,
	)
	return err
}

// WithTx executes fn inside a single SQLite transaction.
func (s *Store) WithTx(fn func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertInbound inserts a new inbound message or updates its spool_dir across incoming->storage moves
// while respecting soft-delete tombstones and preventing duplicate ingestion.
func (s *Store) UpsertInbound(msg Message) (inserted bool, saved *Message, err error) {
	inserted, _, saved, err = s.upsertInboundOn(s.db, msg, true)
	return inserted, saved, err
}

// UpsertInboundTx is the transaction-scoped variant used by batched spool sync.
func (s *Store) UpsertInboundTx(tx *sql.Tx, msg Message) (inserted, changed bool, saved *Message, err error) {
	return s.upsertInboundOn(tx, msg, false)
}

func (s *Store) upsertInboundOn(q sqlExecQuerier, msg Message, loadExisting bool) (inserted, changed bool, saved *Message, err error) {
	var existingID, existingDir, existingStatus, deletedAt string
	err = q.QueryRow(
		`SELECT id, spool_dir, status, COALESCE(deleted_at, '') FROM sms_messages WHERE direction = 'inbound' AND spool_basename = ? AND content_hash = ?`,
		msg.SpoolBasename, msg.ContentHash,
	).Scan(&existingID, &existingDir, &existingStatus, &deletedAt)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err == nil {
		if existingDir != msg.SpoolDir || existingStatus != msg.Status {
			if _, upErr := q.Exec(
				`UPDATE sms_messages SET spool_dir = ?, status = ?, updated_at = ? WHERE id = ?`,
				msg.SpoolDir, msg.Status, now, existingID,
			); upErr != nil {
				return false, false, nil, upErr
			}
			changed = true
		}
		if loadExisting {
			rec, getErr := scanMessage(q.QueryRow(`
				SELECT id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
				       body, spool_dir, spool_basename, content_hash, status, is_read,
				       router_timestamp, received_at, COALESCE(deleted_at, ''),
				       automation_evaluated, automation_skip_reason, created_at, updated_at
				FROM sms_messages WHERE id = ?
			`, existingID))
			if getErr != nil {
				return false, changed, nil, getErr
			}
			return false, changed, &rec, nil
		}
		return false, changed, nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, false, nil, err
	}

	_, err = q.Exec(`
		INSERT INTO sms_messages (
			id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
			body, spool_dir, spool_basename, content_hash, status, is_read,
			router_timestamp, received_at, deleted_at, automation_evaluated, automation_skip_reason,
			created_at, updated_at
		) VALUES (?, 'inbound', ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
	`, msg.ID, msg.Slot, msg.SimName, msg.Sender, msg.SenderTOA, msg.Body,
		msg.SpoolDir, msg.SpoolBasename, msg.ContentHash, msg.Status, common.BoolToInt(msg.IsRead),
		msg.RouterTimestamp, msg.ReceivedAt, common.BoolToInt(msg.AutomationEvaluated), msg.AutomationSkipReason, now, now)
	if err != nil {
		return false, false, nil, err
	}
	msg.Direction = "inbound"
	msg.Recipient = ""
	msg.RecipientTOA = ""
	msg.DeletedAt = ""
	msg.CreatedAt = now
	msg.UpdatedAt = now
	return true, true, &msg, nil
}

// UpsertOutboundFromSpool correlates an outbound spool file by spool_basename across outgoing/checked/sent/failed.
func (s *Store) UpsertOutboundFromSpool(msg Message) (changed bool, saved *Message, err error) {
	return s.upsertOutboundOn(s.db, msg, true)
}

// UpsertOutboundFromSpoolTx is the transaction-scoped variant used by batched spool sync.
func (s *Store) UpsertOutboundFromSpoolTx(tx *sql.Tx, msg Message) (changed bool, saved *Message, err error) {
	return s.upsertOutboundOn(tx, msg, false)
}

func (s *Store) upsertOutboundOn(q sqlExecQuerier, msg Message, loadUnchanged bool) (changed bool, saved *Message, err error) {
	var existingID, existingDir, existingStatus string
	err = q.QueryRow(
		`SELECT id, spool_dir, status FROM sms_messages WHERE direction = 'outbound' AND spool_basename = ?`,
		msg.SpoolBasename,
	).Scan(&existingID, &existingDir, &existingStatus)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err == nil {
		if existingDir != msg.SpoolDir || existingStatus != msg.Status {
			if _, upErr := q.Exec(
				`UPDATE sms_messages SET spool_dir = ?, status = ?, updated_at = ? WHERE id = ?`,
				msg.SpoolDir, msg.Status, now, existingID,
			); upErr != nil {
				return false, nil, upErr
			}
			msg.ID = existingID
			msg.UpdatedAt = now
			return true, &msg, nil
		}
		if loadUnchanged {
			rec, gErr := scanMessage(q.QueryRow(`
				SELECT id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
				       body, spool_dir, spool_basename, content_hash, status, is_read,
				       router_timestamp, received_at, COALESCE(deleted_at, ''),
				       automation_evaluated, automation_skip_reason, created_at, updated_at
				FROM sms_messages WHERE id = ?
			`, existingID))
			if gErr != nil {
				return false, nil, gErr
			}
			return false, &rec, nil
		}
		return false, nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, nil, err
	}

	_, err = q.Exec(`
		INSERT INTO sms_messages (
			id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
			body, spool_dir, spool_basename, content_hash, status, is_read,
			router_timestamp, received_at, deleted_at, automation_evaluated, automation_skip_reason,
			created_at, updated_at
		) VALUES (?, 'outbound', ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL, 1, '', ?, ?)
	`, msg.ID, msg.Slot, msg.SimName, msg.Recipient, msg.RecipientTOA, msg.Body,
		msg.SpoolDir, msg.SpoolBasename, msg.ContentHash, msg.Status,
		msg.RouterTimestamp, msg.ReceivedAt, now, now)
	if err != nil {
		return false, nil, err
	}
	msg.Direction = "outbound"
	msg.IsRead = true
	msg.AutomationEvaluated = true
	msg.CreatedAt = now
	msg.UpdatedAt = now
	return true, &msg, nil
}

// InsertQueuedOutbound persists a newly initiated outbound SMS before spool staging.
func (s *Store) InsertQueuedOutbound(msg Message) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`
		INSERT INTO sms_messages (
			id, direction, slot, sim_name, sender, sender_toa, recipient, recipient_toa,
			body, spool_dir, spool_basename, content_hash, status, is_read,
			router_timestamp, received_at, deleted_at, automation_evaluated, automation_skip_reason,
			created_at, updated_at
		) VALUES (?, 'outbound', ?, ?, '', '', ?, ?, ?, 'staging', ?, ?, 'queued', 1, ?, ?, NULL, 1, '', ?, ?)
	`, msg.ID, msg.Slot, msg.SimName, msg.Recipient, msg.RecipientTOA, msg.Body,
		msg.SpoolBasename, msg.ContentHash, msg.RouterTimestamp, msg.ReceivedAt, now, now)
	return err
}

// UpdateOutboundStatus updates spool_dir and delivery status for an outbound message.
func (s *Store) UpdateOutboundStatus(id, spoolDir, status string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE sms_messages SET spool_dir = ?, status = ?, updated_at = ? WHERE id = ?`, spoolDir, status, now, id)
	return err
}

func scanMessage(r common.RowScanner) (Message, error) {
	var m Message
	var isReadInt, evalInt int
	err := r.Scan(
		&m.ID, &m.Direction, &m.Slot, &m.SimName, &m.Sender, &m.SenderTOA,
		&m.Recipient, &m.RecipientTOA, &m.Body, &m.SpoolDir, &m.SpoolBasename,
		&m.ContentHash, &m.Status, &isReadInt, &m.RouterTimestamp, &m.ReceivedAt,
		&m.DeletedAt, &evalInt, &m.AutomationSkipReason, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return m, err
	}
	m.IsRead = isReadInt != 0
	m.AutomationEvaluated = evalInt != 0
	return m, nil
}
