package monitors

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type persistedProbeJSON struct {
	Type             string `json:"type"`
	Name             string `json:"name,omitempty"`
	MaxLatencyMS     int    `json:"max_latency_ms"`
	TimeoutSec       int    `json:"timeout_sec"`
	URL              string `json:"url,omitempty"`
	Method           string `json:"method,omitempty"`
	ExpectedStatuses []int  `json:"expected_statuses,omitempty"`
	QueryName        string `json:"query_name,omitempty"`
	RecordType       string `json:"record_type,omitempty"`
	Server           string `json:"server,omitempty"`
	Transport        string `json:"transport,omitempty"`
	Target           string `json:"target,omitempty"`
	Count            int    `json:"count,omitempty"`
	MaxLossPct       *int   `json:"max_loss_pct,omitempty"`
	Host             string `json:"host,omitempty"`
	Port             int    `json:"port,omitempty"`
}

func marshalProbeConfig(p ProbeConfig) ([]byte, error) {
	dto := persistedProbeJSON{
		Type:         p.Type,
		Name:         p.Name,
		MaxLatencyMS: p.MaxLatencyMS,
		TimeoutSec:   p.TimeoutSec(),
	}
	switch p.Type {
	case ProbeTypeHTTP:
		dto.URL = p.URL
		dto.Method = p.Method
		dto.ExpectedStatuses = p.ExpectedStatuses
	case ProbeTypeDNS:
		dto.QueryName = p.QueryName
		dto.RecordType = p.RecordType
		dto.Server = p.Server
		dto.Transport = p.Transport
	case ProbeTypeICMP:
		dto.Target = p.Target
		dto.Count = p.Count
		maxLoss := p.MaxLossPct
		dto.MaxLossPct = &maxLoss
	case ProbeTypeTCP:
		dto.Host = p.Host
		dto.Port = p.Port
	}
	return json.Marshal(dto)
}

// UnmarshalJSON decodes canonical probe JSON (with "timeout_sec") back into ProbeConfig.
func (p *ProbeConfig) UnmarshalJSON(data []byte) error {
	var dto persistedProbeJSON
	if err := json.Unmarshal(data, &dto); err != nil {
		return err
	}
	p.Type = dto.Type
	p.Name = dto.Name
	p.MaxLatencyMS = dto.MaxLatencyMS
	switch dto.Type {
	case ProbeTypeHTTP:
		p.URL = dto.URL
		p.Method = dto.Method
		p.ExpectedStatuses = dto.ExpectedStatuses
		p.HTTPTimeoutSec = dto.TimeoutSec
	case ProbeTypeDNS:
		p.QueryName = dto.QueryName
		p.RecordType = dto.RecordType
		p.Server = dto.Server
		p.Transport = dto.Transport
		p.DNSTimeoutSec = dto.TimeoutSec
	case ProbeTypeICMP:
		p.Target = dto.Target
		p.Count = dto.Count
		if dto.MaxLossPct != nil {
			p.MaxLossPct = *dto.MaxLossPct
		} else {
			p.MaxLossPct = 99
		}
		p.ICMPTimeoutSec = dto.TimeoutSec
	case ProbeTypeTCP:
		p.Host = dto.Host
		p.Port = dto.Port
		p.TCPTimeoutSec = dto.TimeoutSec
	}
	return nil
}

// Store persists Network Monitors in SQLite and enforces reference integrity.
type Store struct {
	db         *sql.DB
	mu         sync.RWMutex
	refMu      *sync.Mutex
	refLookup  RefLookup
	commitHook func(action string, mon *Monitor, deletedID string)
}

// NewStore creates a monitors SQLite Store.
func NewStore(db *sql.DB) *Store {
	return &Store{
		db:    db,
		refMu: &sync.Mutex{},
	}
}

// SetMutationLock injects the shared cross-resource mutation lock.
func (s *Store) SetMutationLock(mu *sync.Mutex) {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refMu = mu
}

func (s *Store) lockMutation() func() {
	s.mu.RLock()
	m := s.refMu
	s.mu.RUnlock()
	if m == nil {
		return func() {}
	}
	m.Lock()
	return m.Unlock
}

// SetRefLookup injects the rule reference lookup used for 409 Conflict checks and used_by metadata.
func (s *Store) SetRefLookup(lookup RefLookup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refLookup = lookup
}

func (s *Store) getRefLookup() RefLookup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.refLookup
}

// SetCommitHook registers an optional synchronous hook invoked inside refMu immediately after DB commits.
func (s *Store) SetCommitHook(fn func(action string, mon *Monitor, deletedID string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitHook = fn
}

func (s *Store) fireCommitHook(action string, mon *Monitor, deletedID string) {
	s.mu.RLock()
	fn := s.commitHook
	s.mu.RUnlock()
	if fn != nil {
		fn(action, mon, deletedID)
	}
}

// List returns all monitors ordered by name case-insensitively.
func (s *Store) List() ([]Monitor, error) {
	rows, err := s.db.Query(`
		SELECT id, name, rule_id, enabled, config_json, created_at, updated_at
		FROM network_monitors
		ORDER BY name COLLATE NOCASE ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list network_monitors: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []Monitor{}
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Get fetches a single Monitor by UUID.
func (s *Store) Get(id string) (*Monitor, error) {
	row := s.db.QueryRow(`
		SELECT id, name, rule_id, enabled, config_json, created_at, updated_at
		FROM network_monitors WHERE id = ?
	`, id)
	m, err := scanMonitor(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// Create validates and inserts a new Monitor.
func (s *Store) Create(req SaveRequest) (*Monitor, error) {
	name, ruleID, enabled, cfg, err := NormalizeAndValidateSave(req, false)
	if err != nil {
		return nil, err
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}

	unlock := s.lockMutation()
	defer unlock()

	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`
		INSERT INTO network_monitors (id, name, rule_id, enabled, config_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, id, name, ruleID, boolToInt(enabled), string(cfgBytes), now, now); err != nil {
		return nil, mapUniqueMonitorError(err, name, ruleID)
	}
	mon, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	s.fireCommitHook("created", mon, "")
	return mon, nil
}

// Update validates and updates an existing Monitor, rejecting rule_id mutations if referenced in expressions.
func (s *Store) Update(id string, req SaveRequest) (*Monitor, error) {
	name, ruleID, enabled, cfg, err := NormalizeAndValidateSave(req, false)
	if err != nil {
		return nil, err
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}

	unlock := s.lockMutation()
	defer unlock()

	cur, err := s.Get(id)
	if err != nil {
		return nil, err
	}

	if ruleID != cur.RuleID {
		if lookup := s.getRefLookup(); lookup != nil {
			_, exprRefs, refErr := lookup.MonitorReferences()
			if refErr != nil {
				return nil, fmt.Errorf("check monitor references: %w", refErr)
			}
			if used := exprRefs[cur.RuleID]; len(used) > 0 {
				return nil, &ConflictError{
					Message: fmt.Sprintf("cannot rename rule_id %q while referenced in rule expressions", cur.RuleID),
					UsedBy:  used,
				}
			}
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`
		UPDATE network_monitors
		SET name = ?, rule_id = ?, enabled = ?, config_json = ?, updated_at = ?
		WHERE id = ?
	`, name, ruleID, boolToInt(enabled), string(cfgBytes), now, id); err != nil {
		return nil, mapUniqueMonitorError(err, name, ruleID)
	}
	mon, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	s.fireCommitHook("updated", mon, "")
	return mon, nil
}

// Duplicate clones an existing Monitor with a required distinct name and rule_id.
func (s *Store) Duplicate(id string, req DuplicateRequest) (*Monitor, error) {
	name := strings.TrimSpace(req.Name)
	ruleID := strings.TrimSpace(req.RuleID)
	if name == "" || len([]rune(name)) > 128 || hasControlChar(name) {
		return nil, &ValidationError{Message: "name must be 1–128 non-control characters"}
	}
	if err := ValidateRuleID(ruleID); err != nil {
		return nil, err
	}

	unlock := s.lockMutation()
	defer unlock()

	src, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if name == src.Name {
		return nil, &ConflictError{Message: fmt.Sprintf("network monitor name %q already exists", name)}
	}
	if ruleID == src.RuleID {
		return nil, &ConflictError{Message: fmt.Sprintf("network monitor rule_id %q already exists", ruleID)}
	}

	cfgBytes, err := json.Marshal(src.Config)
	if err != nil {
		return nil, err
	}
	newID := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`
		INSERT INTO network_monitors (id, name, rule_id, enabled, config_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, newID, name, ruleID, boolToInt(src.Enabled), string(cfgBytes), now, now); err != nil {
		return nil, mapUniqueMonitorError(err, name, ruleID)
	}
	mon, err := s.Get(newID)
	if err != nil {
		return nil, err
	}
	s.fireCommitHook("created", mon, "")
	return mon, nil
}

// Delete removes a Monitor after verifying no automation rules reference it by binding or expression.
func (s *Store) Delete(id string) (*Monitor, error) {
	unlock := s.lockMutation()
	defer unlock()

	cur, err := s.Get(id)
	if err != nil {
		return nil, err
	}

	if lookup := s.getRefLookup(); lookup != nil {
		bindingRefs, exprRefs, refErr := lookup.MonitorReferences()
		if refErr != nil {
			return nil, fmt.Errorf("check monitor references: %w", refErr)
		}
		used := mergeRefs(bindingRefs[cur.ID], exprRefs[cur.RuleID])
		if len(used) > 0 {
			return nil, &ConflictError{
				Message: fmt.Sprintf("network monitor %q is referenced by %d automation rule(s)", cur.Name, len(used)),
				UsedBy:  used,
			}
		}
	}

	res, err := s.db.Exec(`DELETE FROM network_monitors WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	s.fireCommitHook("deleted", nil, id)
	return cur, nil
}

// ReferencesByMonitor collects all referencing rules keyed by monitor ID using RefLookup.
func (s *Store) ReferencesByMonitor(mons []Monitor) (map[string][]Reference, error) {
	out := make(map[string][]Reference, len(mons))
	lookup := s.getRefLookup()
	if lookup == nil {
		return out, nil
	}
	bindingRefs, exprRefs, err := lookup.MonitorReferences()
	if err != nil {
		return nil, err
	}
	for _, m := range mons {
		out[m.ID] = mergeRefs(bindingRefs[m.ID], exprRefs[m.RuleID])
	}
	return out, nil
}

func mergeRefs(a, b []Reference) []Reference {
	if len(a) == 0 && len(b) == 0 {
		return []Reference{}
	}
	out := make([]Reference, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, r := range a {
		k := r.ID + ":" + r.Usage
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, r)
		}
	}
	for _, r := range b {
		k := r.ID + ":" + r.Usage
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanMonitor(r rowScanner) (Monitor, error) {
	var m Monitor
	var enInt int
	var cfgJSON string
	if err := r.Scan(&m.ID, &m.Name, &m.RuleID, &enInt, &cfgJSON, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return Monitor{}, err
	}
	m.Enabled = enInt != 0
	if err := json.Unmarshal([]byte(cfgJSON), &m.Config); err != nil {
		return Monitor{}, fmt.Errorf("decode monitor %s config_json: %w", m.ID, err)
	}
	if m.Config.Probes == nil {
		m.Config.Probes = []ProbeConfig{}
	}
	return m, nil
}

func mapUniqueMonitorError(err error, name, ruleID string) error {
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "unique") {
		if strings.Contains(low, "rule_id") {
			return &ConflictError{Message: fmt.Sprintf("network monitor rule_id %q already exists", ruleID)}
		}
		return &ConflictError{Message: fmt.Sprintf("network monitor name %q already exists", name)}
	}
	return fmt.Errorf("save network monitor: %w", err)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
