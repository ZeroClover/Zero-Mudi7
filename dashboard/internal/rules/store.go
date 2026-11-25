package rules

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/rules/dsl"
)

var (
	ErrRuleNotFound = errors.New("automation rule not found")
	ErrRuleInvalid  = errors.New("invalid automation rule")
)

// RuleValidationError wraps a DSL Diagnostic or action validation failure.
type RuleValidationError struct {
	Message    string          `json:"error"`
	Diagnostic *dsl.Diagnostic `json:"diagnostic,omitempty"`
}

func (e *RuleValidationError) Error() string { return e.Message }
func (e *RuleValidationError) Is(target error) bool {
	return target == ErrRuleInvalid
}

// ActionConfig defines one ordered action inside an automation rule.
type ActionConfig struct {
	Type string `json:"type"` // send_sms | switch_sim | exec_shell | webhook

	// send_sms
	Recipient string `json:"recipient,omitempty"` // dialable number or {{sms.sender}}
	SlotMode  string `json:"slot_mode,omitempty"` // slot_1 | slot_2 | same_as_incoming | active_data_slot
	Template  string `json:"template,omitempty"`

	// switch_sim
	SwitchTarget string `json:"switch_target,omitempty"` // slot_1 | slot_2 | other_slot
	PinPriority  bool   `json:"pin_priority,omitempty"`

	// exec_shell
	Target         string `json:"target,omitempty"`          // router (default) | container | external_ssh
	ContainerShell string `json:"container_shell,omitempty"` // sh | bash
	CredentialID   string `json:"credential_id,omitempty"`
	Script         string `json:"script,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`

	// webhook
	WebhookIDs []string `json:"webhook_ids,omitempty"`
}

// Rule is a persistent SMS automation rule.
type Rule struct {
	ID                     string         `json:"id"`
	Name                   string         `json:"name"`
	Enabled                bool           `json:"enabled"`
	Priority               int            `json:"priority"`
	Expression             string         `json:"expression"`
	StopOnMatch            bool           `json:"stop_on_match"`
	RateLimitCount         int            `json:"rate_limit_count"`
	RateLimitWindowSeconds int            `json:"rate_limit_window_seconds"`
	Actions                []ActionConfig `json:"actions"`
	IsDNF                  bool           `json:"is_dnf"`
	CreatedAt              string         `json:"created_at"`
	UpdatedAt              string         `json:"updated_at"`
}

// AuditEntry persists structured non-content outcome metadata for rule/action execution.
// Raw stdout/stderr, SMS text, phone numbers, and secrets are NEVER stored here.
type AuditEntry struct {
	ID          string `json:"id"`
	SMSID       string `json:"sms_id"`
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	ActionIndex int    `json:"action_index"`
	ActionType  string `json:"action_type"`
	Status      string `json:"status"`
	DurationMS  int64  `json:"duration_ms"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	HTTPStatus  *int   `json:"http_status,omitempty"`
	StdoutBytes int    `json:"stdout_bytes"`
	StderrBytes int    `json:"stderr_bytes"`
	ErrorCode   string `json:"error_code,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// Store handles SQLite persistence for automation rules and non-content audit logs.
type Store struct {
	db *sql.DB
}

// NewStore creates a rules Store.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// ListRules returns all rules ordered by priority ASC, created_at ASC.
func (s *Store) ListRules() ([]Rule, error) {
	rows, err := s.db.Query(`
		SELECT id, name, enabled, priority, expression, stop_on_match,
		       rate_limit_count, rate_limit_window_seconds, actions_json,
		       created_at, updated_at
		FROM automation_rules
		ORDER BY priority ASC, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Rule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if out == nil {
		out = []Rule{}
	}
	return out, rows.Err()
}

// GetRule fetches a single rule by ID.
func (s *Store) GetRule(id string) (*Rule, error) {
	row := s.db.QueryRow(`
		SELECT id, name, enabled, priority, expression, stop_on_match,
		       rate_limit_count, rate_limit_window_seconds, actions_json,
		       created_at, updated_at
		FROM automation_rules WHERE id = ?
	`, id)
	r, err := scanRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRuleNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// SaveRule validates the rule expression via the authoritative Go DSL parser and saves or updates it.
func (s *Store) SaveRule(id string, in Rule) (*Rule, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, &RuleValidationError{Message: "rule name is required"}
	}
	if _, diag := dsl.Parse(in.Expression); diag != nil {
		return nil, &RuleValidationError{Message: diag.Message, Diagnostic: diag}
	}
	if len(in.Actions) == 0 {
		return nil, &RuleValidationError{Message: "at least one action is required"}
	}
	for i := range in.Actions {
		a := &in.Actions[i]
		switch a.Type {
		case "send_sms":
			if strings.TrimSpace(a.Recipient) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (send_sms): recipient is required", i+1)}
			}
			if a.SlotMode == "" {
				a.SlotMode = "same_as_incoming"
			}
			switch a.SlotMode {
			case "same_as_incoming", "active_data_slot", "slot_1", "slot_2":
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (send_sms): unsupported slot_mode %q", i+1, a.SlotMode)}
			}
		case "switch_sim":
			if a.SwitchTarget == "" {
				a.SwitchTarget = "other_slot"
			}
			switch a.SwitchTarget {
			case "other_slot", "slot_1", "slot_2":
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (switch_sim): unsupported switch_target %q", i+1, a.SwitchTarget)}
			}
		case "exec_shell":
			if a.Target == "" {
				a.Target = TargetRouter
			}
			switch a.Target {
			case TargetRouter, TargetContainer, TargetExternalSSH:
			default:
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): unsupported target %q", i+1, a.Target)}
			}
			if a.Target != TargetExternalSSH {
				a.CredentialID = ""
			} else if strings.TrimSpace(a.CredentialID) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): external_ssh requires credential_id", i+1)}
			}
			if a.Target == TargetContainer {
				if a.ContainerShell == "" {
					a.ContainerShell = "sh"
				}
				if a.ContainerShell != "sh" && a.ContainerShell != "bash" {
					return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): unsupported container_shell %q", i+1, a.ContainerShell)}
				}
			}
			if strings.TrimSpace(a.Script) == "" {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): script cannot be empty", i+1)}
			}
		case "webhook":
			if len(a.WebhookIDs) == 0 {
				return nil, &RuleValidationError{Message: fmt.Sprintf("action %d (webhook): select at least one webhook credential", i+1)}
			}
		default:
			return nil, &RuleValidationError{Message: fmt.Sprintf("unsupported action type %q", a.Type)}
		}
	}

	if in.RateLimitCount <= 0 {
		in.RateLimitCount = 5
	}
	if in.RateLimitWindowSeconds <= 0 {
		in.RateLimitWindowSeconds = 300
	}

	var existing *Rule
	if id != "" {
		var gErr error
		existing, gErr = s.GetRule(id)
		if gErr != nil {
			return nil, gErr
		}
		if in.Priority <= 0 {
			in.Priority = existing.Priority
		}
	} else if in.Priority <= 0 {
		in.Priority = s.nextPriority()
	}

	actionsBytes, err := json.Marshal(in.Actions)
	if err != nil {
		return nil, err
	}
	en := 0
	if in.Enabled {
		en = 1
	}
	stop := 0
	if in.StopOnMatch {
		stop = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	if id == "" {
		id = uuid.NewString()
		_, err = s.db.Exec(`
			INSERT INTO automation_rules (
				id, name, enabled, priority, expression, stop_on_match,
				rate_limit_count, rate_limit_window_seconds, actions_json,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, id, name, en, in.Priority, in.Expression, stop, in.RateLimitCount, in.RateLimitWindowSeconds, string(actionsBytes), now, now)
	} else {
		_, err = s.db.Exec(`
			UPDATE automation_rules
			SET name = ?, enabled = ?, priority = ?, expression = ?, stop_on_match = ?,
			    rate_limit_count = ?, rate_limit_window_seconds = ?, actions_json = ?, updated_at = ?
			WHERE id = ?
		`, name, en, in.Priority, in.Expression, stop, in.RateLimitCount, in.RateLimitWindowSeconds, string(actionsBytes), now, id)
	}
	if err != nil {
		return nil, err
	}
	return s.GetRule(id)
}

// DeleteRule removes an automation rule.
func (s *Store) DeleteRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM automation_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrRuleNotFound
	}
	return nil
}

// ReorderRules updates priorities atomically according to orderedIDs.
func (s *Store) ReorderRules(orderedIDs []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i, id := range orderedIDs {
		if _, err := tx.Exec(`UPDATE automation_rules SET priority = ?, updated_at = ? WHERE id = ?`, i+1, now, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// InsertAudit inserts a structured non-content audit log entry.
func (s *Store) InsertAudit(e AuditEntry) error {
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt == "" {
		e.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`
		INSERT INTO automation_audit_logs (
			id, sms_id, rule_id, rule_name, action_index, action_type, status,
			duration_ms, exit_code, http_status, stdout_bytes, stderr_bytes, error_code, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.ID, e.SMSID, e.RuleID, e.RuleName, e.ActionIndex, e.ActionType, e.Status,
		e.DurationMS, e.ExitCode, e.HTTPStatus, e.StdoutBytes, e.StderrBytes, e.ErrorCode, e.CreatedAt)
	return err
}

// ListAuditLogs returns recent structured non-content audit entries.
func (s *Store) ListAuditLogs(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`
		SELECT id, sms_id, rule_id, rule_name, action_index, action_type, status,
		       duration_ms, exit_code, http_status, stdout_bytes, stderr_bytes, error_code, created_at
		FROM automation_audit_logs
		ORDER BY created_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(
			&e.ID, &e.SMSID, &e.RuleID, &e.RuleName, &e.ActionIndex, &e.ActionType, &e.Status,
			&e.DurationMS, &e.ExitCode, &e.HTTPStatus, &e.StdoutBytes, &e.StderrBytes, &e.ErrorCode, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if out == nil {
		out = []AuditEntry{}
	}
	return out, rows.Err()
}

func (s *Store) nextPriority() int {
	var maxP sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(priority) FROM automation_rules`).Scan(&maxP)
	if maxP.Valid {
		return int(maxP.Int64) + 1
	}
	return 1
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRule(r rowScanner) (Rule, error) {
	var rule Rule
	var enInt, stopInt int
	var actionsJSON string
	err := r.Scan(
		&rule.ID, &rule.Name, &enInt, &rule.Priority, &rule.Expression, &stopInt,
		&rule.RateLimitCount, &rule.RateLimitWindowSeconds, &actionsJSON,
		&rule.CreatedAt, &rule.UpdatedAt,
	)
	if err != nil {
		return rule, err
	}
	rule.Enabled = enInt != 0
	rule.StopOnMatch = stopInt != 0
	_ = json.Unmarshal([]byte(actionsJSON), &rule.Actions)
	if rule.Actions == nil {
		rule.Actions = []ActionConfig{}
	}
	if ast, diag := dsl.Parse(rule.Expression); diag == nil {
		_, rule.IsDNF = dsl.ToDNF(ast)
	}
	return rule, nil
}
