package webhooks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/redact"
)

var dummyInboundToken = strings.Repeat("0", 64)

// Service manages encrypted Outbound and Inbound Webhooks, reference checks, testing, and trigger callbacks.
type Service struct {
	db       *sql.DB
	vault    *crypto.Vault
	redactor *redact.Redactor

	mu               sync.RWMutex
	refMu            *sync.Mutex
	refLookup        RefLookup
	onInboundTrigger func(ctx context.Context, ev InboundWebhookEvent)
	baseCtx          context.Context

	outMetaMu       sync.RWMutex
	outMetaLoaded   bool
	outCellByID     map[string]bool
	outCellByRuleID map[string]bool
	outRuleByID     map[string]string
}

// NewService constructs a Webhooks Service and registers all stored webhook secrets with the redactor.
func NewService(sqlDB *sql.DB, vault *crypto.Vault, redactor *redact.Redactor) *Service {
	svc := &Service{
		db:              sqlDB,
		vault:           vault,
		redactor:        redactor,
		refMu:           &sync.Mutex{},
		baseCtx:         context.Background(),
		outCellByID:     make(map[string]bool),
		outCellByRuleID: make(map[string]bool),
		outRuleByID:     make(map[string]string),
	}
	svc.registerExistingSecrets()
	return svc
}

// SetMutationLock injects a shared mutex used to serialize reference-checked mutations across
// webhooks and automation rules so concurrent admin writes cannot leave dangling references.
func (s *Service) SetMutationLock(mu *sync.Mutex) {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refMu = mu
}

func (s *Service) lockMutation() func() {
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
func (s *Service) SetRefLookup(lookup RefLookup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refLookup = lookup
}

// SetOnInboundTrigger registers the asynchronous callback invoked when an authenticated inbound webhook fires.
func (s *Service) SetOnInboundTrigger(fn func(ctx context.Context, ev InboundWebhookEvent)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onInboundTrigger = fn
}

// SetBaseContext sets the parent context used for asynchronous inbound webhook trigger dispatches.
func (s *Service) SetBaseContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.baseCtx = ctx
}

func (s *Service) getRefLookup() RefLookup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.refLookup
}

func (s *Service) getInboundCallback() (func(ctx context.Context, ev InboundWebhookEvent), context.Context) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.onInboundTrigger, s.baseCtx
}

func outboundTemplateReferencesCellular(urlStr, bodyTemplate string) bool {
	check := func(s string) bool {
		if !strings.Contains(s, "cellular.") {
			return false
		}
		for _, tok := range ReTemplateToken.FindAllString(s, -1) {
			inner := strings.TrimSpace(tok[2 : len(tok)-2])
			if strings.HasPrefix(inner, "cellular.") {
				return true
			}
		}
		return false
	}
	return check(urlStr) || check(bodyTemplate)
}

func (s *Service) setOutboundCellularCache(id, ruleID string, cfgJSON string, pt []byte) {
	var cfg OutboundConfig
	_ = json.Unmarshal([]byte(cfgJSON), &cfg)
	var sec OutboundSecret
	_ = json.Unmarshal(pt, &sec)
	refs := outboundTemplateReferencesCellular(sec.URL, cfg.BodyTemplate)
	s.outMetaMu.Lock()
	if oldRuleID, ok := s.outRuleByID[id]; ok && oldRuleID != ruleID {
		delete(s.outCellByRuleID, oldRuleID)
	}
	s.outRuleByID[id] = ruleID
	s.outCellByID[id] = refs
	s.outCellByRuleID[ruleID] = refs
	s.outMetaMu.Unlock()
}

func (s *Service) deleteOutboundCellularCache(id string) {
	s.outMetaMu.Lock()
	if oldRuleID, ok := s.outRuleByID[id]; ok {
		delete(s.outCellByRuleID, oldRuleID)
		delete(s.outRuleByID, id)
	}
	delete(s.outCellByID, id)
	s.outMetaMu.Unlock()
}

func (s *Service) loadOutboundMeta(registerSecrets bool) {
	if s.db == nil || s.vault == nil {
		return
	}
	rows, err := s.db.Query(`SELECT id, rule_id, config_json, secret_ciphertext FROM outbound_webhooks`)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	byID := make(map[string]bool)
	byRule := make(map[string]bool)
	ruleByID := make(map[string]string)
	for rows.Next() {
		var id, rid, cfgStr string
		var ct []byte
		if rows.Scan(&id, &rid, &cfgStr, &ct) != nil {
			continue
		}
		pt, err := s.vault.Decrypt(ct)
		if err != nil {
			continue
		}
		if registerSecrets {
			s.registerOutboundPlaintext(pt)
		}
		var cfg OutboundConfig
		_ = json.Unmarshal([]byte(cfgStr), &cfg)
		var sec OutboundSecret
		_ = json.Unmarshal(pt, &sec)
		refs := outboundTemplateReferencesCellular(sec.URL, cfg.BodyTemplate)
		byID[id], byRule[rid], ruleByID[id] = refs, refs, rid
	}
	s.outMetaMu.Lock()
	s.outCellByID, s.outCellByRuleID, s.outRuleByID, s.outMetaLoaded = byID, byRule, ruleByID, true
	s.outMetaMu.Unlock()
}

func (s *Service) ensureOutboundMetaLoaded() {
	s.outMetaMu.RLock()
	loaded := s.outMetaLoaded
	s.outMetaMu.RUnlock()
	if !loaded {
		s.loadOutboundMeta(false)
	}
}

// OutboundReferencesCellularByID reports whether an outbound webhook's URL or body template references {{cellular.*}} without decrypting on the hot path.
func (s *Service) OutboundReferencesCellularByID(id string) bool {
	s.ensureOutboundMetaLoaded()
	s.outMetaMu.RLock()
	v := s.outCellByID[id]
	s.outMetaMu.RUnlock()
	return v
}

// OutboundReferencesCellularByRuleID reports whether an outbound webhook's URL or body template references {{cellular.*}} without decrypting on the hot path.
func (s *Service) OutboundReferencesCellularByRuleID(ruleID string) bool {
	s.ensureOutboundMetaLoaded()
	s.outMetaMu.RLock()
	v := s.outCellByRuleID[ruleID]
	s.outMetaMu.RUnlock()
	return v
}

// OverviewCounts returns outbound and inbound webhook inventory totals via lightweight SQL COUNT queries.
func (s *Service) OverviewCounts() (outbound, inbound, inboundEnabled int, err error) {
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM outbound_webhooks`).Scan(&outbound); err != nil {
		return 0, 0, 0, err
	}
	var enNull sql.NullInt64
	if err = s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled != 0 THEN 1 ELSE 0 END), 0) FROM inbound_webhooks`).Scan(&inbound, &enNull); err != nil {
		return 0, 0, 0, err
	}
	return outbound, inbound, int(enNull.Int64), nil
}

func (s *Service) rowExists(query, id string) (bool, error) {
	var x int
	err := s.db.QueryRow(query, id).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// OutboundExists reports whether an outbound webhook UUID exists without computing references.
func (s *Service) OutboundExists(id string) (bool, error) {
	return s.rowExists(`SELECT 1 FROM outbound_webhooks WHERE id = ?`, id)
}

// InboundExists reports whether an inbound webhook UUID exists without computing references.
func (s *Service) InboundExists(id string) (bool, error) {
	return s.rowExists(`SELECT 1 FROM inbound_webhooks WHERE id = ?`, id)
}

func (s *Service) registerExistingSecrets() {
	s.loadOutboundMeta(true)
	if s.db == nil || s.vault == nil || s.redactor == nil {
		return
	}
	inRows, err := s.db.Query(`SELECT secret_ciphertext FROM inbound_webhooks`)
	if err == nil {
		for inRows.Next() {
			var ct []byte
			if inRows.Scan(&ct) == nil {
				if pt, err := s.vault.Decrypt(ct); err == nil {
					s.redactor.AddSecrets(string(pt))
				}
			}
		}
		_ = inRows.Close()
	}
}

func (s *Service) registerOutboundPlaintext(pt []byte) {
	if s.redactor == nil {
		return
	}
	var sec OutboundSecret
	if json.Unmarshal(pt, &sec) == nil {
		s.redactor.AddSecrets(sec.URL, sec.Token, sec.BasicPass)
		for _, v := range sec.SecretHeaders {
			s.redactor.AddSecrets(v)
		}
	}
}

// --- Outbound Webhooks ---

func scanOutboundView(r common.RowScanner) (OutboundWebhookView, error) {
	var v OutboundWebhookView
	var cfgStr, metaStr string
	if err := r.Scan(&v.ID, &v.Name, &v.RuleID, &cfgStr, &metaStr, &v.CreatedAt, &v.UpdatedAt); err != nil {
		return v, err
	}
	if err := json.Unmarshal([]byte(cfgStr), &v.Config); err != nil {
		return v, fmt.Errorf("unmarshal outbound config for %s: %w", v.ID, err)
	}
	if v.Config.Headers == nil {
		v.Config.Headers = map[string]string{}
	}
	if err := json.Unmarshal([]byte(metaStr), &v.SecretMeta); err != nil {
		return v, fmt.Errorf("unmarshal outbound secret_meta for %s: %w", v.ID, err)
	}
	v.UsedBy = []Reference{}
	return v, nil
}

// ListOutbound returns all Outbound Webhooks with write-only secret metadata and rule references.
func (s *Service) ListOutbound() ([]OutboundWebhookView, error) {
	var actionRefs, exprRefs map[string][]Reference
	if lookup := s.getRefLookup(); lookup != nil {
		var err error
		actionRefs, exprRefs, err = lookup.OutboundReferences()
		if err != nil {
			return nil, fmt.Errorf("lookup outbound webhook references: %w", err)
		}
	}

	rows, err := s.db.Query(`
		SELECT id, name, rule_id, config_json, secret_meta_json, created_at, updated_at
		FROM outbound_webhooks
		ORDER BY name COLLATE NOCASE ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list outbound webhooks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []OutboundWebhookView{}
	for rows.Next() {
		v, err := scanOutboundView(rows)
		if err != nil {
			return nil, err
		}
		v.UsedBy = mergeOutboundRefs(actionRefs[v.ID], exprRefs[v.RuleID])
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListOutboundRuleIDs returns the set of all configured Outbound Webhook rule_ids.
func (s *Service) ListOutboundRuleIDs() (map[string]struct{}, error) {
	rows, err := s.db.Query(`SELECT rule_id FROM outbound_webhooks`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	set := make(map[string]struct{})
	for rows.Next() {
		var rid string
		if err := rows.Scan(&rid); err != nil {
			return nil, err
		}
		set[rid] = struct{}{}
	}
	return set, rows.Err()
}

// GetOutbound returns a single write-only OutboundWebhookView by ID.
func (s *Service) GetOutbound(id string) (*OutboundWebhookView, error) {
	v, err := scanOutboundView(s.db.QueryRow(`
		SELECT id, name, rule_id, config_json, secret_meta_json, created_at, updated_at
		FROM outbound_webhooks WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lookup := s.getRefLookup(); lookup != nil {
		actionRefs, exprRefs, err := lookup.OutboundReferences()
		if err != nil {
			return nil, err
		}
		v.UsedBy = mergeOutboundRefs(actionRefs[v.ID], exprRefs[v.RuleID])
	}
	return &v, nil
}

// GetOutboundDecrypted returns decrypted Outbound Webhook secrets by UUID for internal consumers only.
func (s *Service) GetOutboundDecrypted(id string) (*DecryptedOutboundWebhook, error) {
	return s.scanOutboundDecrypted(s.db.QueryRow(`
		SELECT id, name, rule_id, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at
		FROM outbound_webhooks WHERE id = ?
	`, id))
}

// GetOutboundDecryptedByRuleID returns decrypted Outbound Webhook secrets by rule_id for internal consumers only.
func (s *Service) GetOutboundDecryptedByRuleID(ruleID string) (*DecryptedOutboundWebhook, error) {
	return s.scanOutboundDecrypted(s.db.QueryRow(`
		SELECT id, name, rule_id, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at
		FROM outbound_webhooks WHERE rule_id = ?
	`, ruleID))
}

func (s *Service) scanOutboundDecrypted(row *sql.Row) (*DecryptedOutboundWebhook, error) {
	var dw DecryptedOutboundWebhook
	var cfgStr, metaStr string
	var ct []byte
	err := row.Scan(&dw.ID, &dw.Name, &dw.RuleID, &cfgStr, &ct, &metaStr, &dw.CreatedAt, &dw.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(cfgStr), &dw.Config); err != nil {
		return nil, err
	}
	if dw.Config.Headers == nil {
		dw.Config.Headers = map[string]string{}
	}
	if err := json.Unmarshal([]byte(metaStr), &dw.SecretMeta); err != nil {
		return nil, err
	}
	pt, err := s.vault.Decrypt(ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt outbound webhook %s: %w", dw.ID, err)
	}
	if err := json.Unmarshal(pt, &dw.Secret); err != nil {
		return nil, err
	}
	if dw.Secret.SecretHeaders == nil {
		dw.Secret.SecretHeaders = map[string]string{}
	}
	s.registerOutboundPlaintext(pt)
	return &dw, nil
}

// CreateOutbound creates a new Outbound Webhook or duplicates an existing one (source_webhook_id)
// while inheriting unmodified encrypted secrets server-side.
func (s *Service) CreateOutbound(req OutboundSaveRequest) (*OutboundWebhookView, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "webhook name is required"}
	}
	ruleID := strings.TrimSpace(req.RuleID)
	if err := ValidateRuleID(ruleID); err != nil {
		return nil, err
	}

	var src *DecryptedOutboundWebhook
	if strings.TrimSpace(req.SourceWebhookID) != "" {
		var err error
		src, err = s.GetOutboundDecrypted(strings.TrimSpace(req.SourceWebhookID))
		if err != nil {
			return nil, err
		}
		if ruleID == src.RuleID {
			return nil, &ValidationError{Message: fmt.Sprintf("duplicated outbound webhook must use a distinct rule_id (got %q)", ruleID)}
		}
	}

	cfgJSON, secCT, metaJSON, ptBytes, err := s.materializeOutbound(req, src)
	if err != nil {
		return nil, err
	}

	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		INSERT INTO outbound_webhooks (id, name, rule_id, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, ruleID, cfgJSON, secCT, metaJSON, now, now)
	if err != nil {
		return nil, mapUniqueOutboundError(err, name, ruleID)
	}

	s.registerOutboundPlaintext(ptBytes)
	s.setOutboundCellularCache(id, ruleID, cfgJSON, ptBytes)
	return s.GetOutbound(id)
}

// UpdateOutbound modifies an existing Outbound Webhook while preserving inherited encrypted secrets.
// Changing rule_id is rejected with 409 Conflict if referenced by any rule condition expression,
// while renaming is permitted when referenced only by UUID-based webhook actions.
func (s *Service) UpdateOutbound(id string, req OutboundSaveRequest) (*OutboundWebhookView, error) {
	unlock := s.lockMutation()
	defer unlock()

	existing, err := s.GetOutboundDecrypted(id)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "webhook name is required"}
	}
	ruleID := strings.TrimSpace(req.RuleID)
	if err := ValidateRuleID(ruleID); err != nil {
		return nil, err
	}

	if ruleID != existing.RuleID {
		if lookup := s.getRefLookup(); lookup != nil {
			_, exprRefs, err := lookup.OutboundReferences()
			if err != nil {
				return nil, fmt.Errorf("check outbound expression references: %w", err)
			}
			if refs := exprRefs[existing.RuleID]; len(refs) > 0 {
				return nil, &ConflictError{
					Message: fmt.Sprintf("rule_id %q cannot be changed while referenced by automation rule expressions", existing.RuleID),
					UsedBy:  refs,
				}
			}
		}
	}

	cfgJSON, secCT, metaJSON, ptBytes, err := s.materializeOutbound(req, existing)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		UPDATE outbound_webhooks
		SET name = ?, rule_id = ?, config_json = ?, secret_ciphertext = ?, secret_meta_json = ?, updated_at = ?
		WHERE id = ?
	`, name, ruleID, cfgJSON, secCT, metaJSON, now, id)
	if err != nil {
		return nil, mapUniqueOutboundError(err, name, ruleID)
	}

	s.registerOutboundPlaintext(ptBytes)
	s.setOutboundCellularCache(id, ruleID, cfgJSON, ptBytes)
	return s.GetOutbound(id)
}

// DeleteOutbound removes an Outbound Webhook unless referenced by any automation rule action or expression.
func (s *Service) DeleteOutbound(id string) error {
	unlock := s.lockMutation()
	defer unlock()

	existing, err := s.GetOutbound(id)
	if err != nil {
		return err
	}
	if len(existing.UsedBy) > 0 {
		return &ConflictError{
			Message: "outbound webhook cannot be deleted while referenced by automation rules",
			UsedBy:  existing.UsedBy,
		}
	}
	res, err := s.db.Exec(`DELETE FROM outbound_webhooks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	s.deleteOutboundCellularCache(id)
	return nil
}

// TestOutbound executes a live connectivity test for an Outbound Webhook without leaking secrets.
func (s *Service) TestOutbound(ctx context.Context, id string) (*TestResult, error) {
	dw, err := s.GetOutboundDecrypted(id)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	targetURL := RenderTestURL(dw.Secret.URL, dw.Secret.Token)

	// Build a local fallback redactor in case s.redactor is nil or missed any transient value.
	scrub := func(msg string) string {
		for _, sec := range []string{targetURL, dw.Secret.URL, dw.Secret.Token, dw.Secret.BasicPass} {
			if sec != "" && strings.Contains(msg, sec) {
				msg = strings.ReplaceAll(msg, sec, "[REDACTED]")
			}
		}
		for _, v := range dw.Secret.SecretHeaders {
			if v != "" && strings.Contains(msg, v) {
				msg = strings.ReplaceAll(msg, v, "[REDACTED]")
			}
		}
		if s.redactor != nil {
			msg = s.redactor.ScrubString(msg)
		}
		return msg
	}

	var bodyReader io.Reader
	if dw.Config.Method != http.MethodGet {
		bodyStr := dw.Config.BodyTemplate
		if strings.TrimSpace(bodyStr) == "" {
			payload, _ := json.Marshal(map[string]any{
				"event":   "webhook_test",
				"rule_id": dw.RuleID,
				"message": "Mudi 7 Dashboard outbound webhook connectivity test",
			})
			bodyReader = bytes.NewReader(payload)
		} else {
			rendered := ReTemplateToken.ReplaceAllString(bodyStr, "test")
			bodyReader = strings.NewReader(rendered)
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, dw.Config.Method, targetURL, bodyReader)
	if err != nil {
		return &TestResult{
			OK:      false,
			RTTMS:   time.Since(start).Milliseconds(),
			Message: scrub(unwrapURLError(err)),
		}, nil
	}
	ApplyOutboundHeaders(req, dw.Config, dw.Secret)

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return &TestResult{
			OK:      false,
			RTTMS:   time.Since(start).Milliseconds(),
			Message: scrub(unwrapURLError(err)),
		}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	return &TestResult{
		OK:         ok,
		RTTMS:      time.Since(start).Milliseconds(),
		StatusCode: resp.StatusCode,
		Message:    fmt.Sprintf("Webhook responded with HTTP %d", resp.StatusCode),
	}, nil
}

func (s *Service) materializeOutbound(req OutboundSaveRequest, src *DecryptedOutboundWebhook) (string, []byte, string, []byte, error) {
	var baseCfg OutboundConfig
	var baseSec OutboundSecret
	if src != nil {
		baseCfg = src.Config
		baseSec = src.Secret
	} else {
		baseCfg = OutboundConfig{
			Method:  http.MethodPost,
			Headers: map[string]string{},
		}
		baseSec = OutboundSecret{
			AuthType:      "none",
			SecretHeaders: map[string]string{},
		}
	}

	cfg := baseCfg
	if req.Config != nil {
		if m := strings.ToUpper(strings.TrimSpace(req.Config.Method)); m != "" {
			cfg.Method = m
		} else if cfg.Method == "" {
			cfg.Method = http.MethodPost
		}
		if req.Config.Headers != nil {
			cleanHeaders := make(map[string]string, len(req.Config.Headers))
			for k, v := range req.Config.Headers {
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				if strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") {
					return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("header %q contains invalid control characters", k)}
				}
				cleanHeaders[k] = v
			}
			cfg.Headers = cleanHeaders
		}
		cfg.BodyTemplate = req.Config.BodyTemplate
	}
	if cfg.Headers == nil {
		cfg.Headers = map[string]string{}
	}
	switch cfg.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut:
	default:
		return "", nil, "", nil, &ValidationError{Message: "webhook method must be GET, POST, or PUT"}
	}

	sec := baseSec
	if sec.SecretHeaders == nil {
		sec.SecretHeaders = map[string]string{}
	}
	if req.Secrets != nil {
		sec.URL = applySecretField(baseSec.URL, req.Secrets.URL)
		if at := strings.ToLower(strings.TrimSpace(req.Secrets.AuthType)); at != "" {
			sec.AuthType = at
		}
		sec.Token = applySecretField(baseSec.Token, req.Secrets.Token)
		if req.Secrets.BasicUser != nil {
			sec.BasicUser = *req.Secrets.BasicUser
		}
		sec.BasicPass = applySecretField(baseSec.BasicPass, req.Secrets.BasicPass)
		if req.Secrets.SecretHeaders != nil {
			nextHeaders := make(map[string]string)
			for k, input := range req.Secrets.SecretHeaders {
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				if strings.ContainsAny(k, "\r\n:") {
					return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("secret header name %q contains invalid characters", k)}
				}
				val := applySecretField(baseSec.SecretHeaders[k], input)
				if strings.ContainsAny(val, "\r\n") {
					return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("secret header %q contains CR or LF characters", k)}
				}
				if val != "" {
					nextHeaders[k] = val
				}
			}
			sec.SecretHeaders = nextHeaders
		}
	}
	if strings.ContainsAny(sec.Token, "\r\n") || strings.ContainsAny(sec.BasicUser, "\r\n") || strings.ContainsAny(sec.BasicPass, "\r\n") {
		return "", nil, "", nil, &ValidationError{Message: "webhook authentication secrets must not contain CR or LF characters"}
	}
	if sec.AuthType == "" {
		sec.AuthType = "none"
	}
	switch sec.AuthType {
	case "none", "bearer", "basic", "header":
	default:
		return "", nil, "", nil, &ValidationError{Message: "webhook auth_type must be none, bearer, basic, or header"}
	}

	preview, err := BuildURLPreview(sec.URL)
	if err != nil {
		return "", nil, "", nil, &ValidationError{Message: err.Error()}
	}

	secretHeaderKeys := make([]string, 0, len(sec.SecretHeaders))
	for k := range sec.SecretHeaders {
		secretHeaderKeys = append(secretHeaderKeys, k)
	}
	sort.Strings(secretHeaderKeys)

	meta := OutboundSecretMeta{
		HasURL:           true,
		URLPreview:       preview,
		AuthType:         sec.AuthType,
		HasToken:         sec.Token != "",
		BasicUser:        sec.BasicUser,
		HasBasicPass:     sec.BasicPass != "",
		SecretHeaderKeys: secretHeaderKeys,
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return "", nil, "", nil, err
	}
	pt, err := json.Marshal(sec)
	if err != nil {
		return "", nil, "", nil, err
	}
	ct, err := s.vault.Encrypt(pt)
	if err != nil {
		return "", nil, "", nil, err
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return "", nil, "", nil, err
	}
	return string(cfgBytes), ct, string(metaBytes), pt, nil
}

// --- Inbound Webhooks ---

func scanInboundView(r common.RowScanner) (InboundWebhookView, error) {
	var v InboundWebhookView
	var enabledInt int
	if err := r.Scan(&v.ID, &v.Name, &v.RuleID, &enabledInt, &v.LastTriggeredAt, &v.CreatedAt, &v.UpdatedAt); err != nil {
		return v, err
	}
	v.Enabled = enabledInt != 0
	v.HasToken = true
	v.EndpointPath = "/api/webhooks/inbound/" + v.RuleID
	v.UsedBy = []Reference{}
	return v, nil
}

// ListInbound returns all Inbound Webhooks without plaintext Bearer tokens.
func (s *Service) ListInbound() ([]InboundWebhookView, error) {
	var refsMap map[string][]Reference
	if lookup := s.getRefLookup(); lookup != nil {
		var err error
		refsMap, err = lookup.InboundReferences()
		if err != nil {
			return nil, fmt.Errorf("lookup inbound webhook references: %w", err)
		}
	}

	rows, err := s.db.Query(`
		SELECT id, name, rule_id, enabled, last_triggered_at, created_at, updated_at
		FROM inbound_webhooks
		ORDER BY name COLLATE NOCASE ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list inbound webhooks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []InboundWebhookView{}
	for rows.Next() {
		v, err := scanInboundView(rows)
		if err != nil {
			return nil, err
		}
		if refs := refsMap[v.ID]; refs != nil {
			v.UsedBy = refs
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetInbound returns a single token-omitted InboundWebhookView by ID.
func (s *Service) GetInbound(id string) (*InboundWebhookView, error) {
	v, err := scanInboundView(s.db.QueryRow(`
		SELECT id, name, rule_id, enabled, last_triggered_at, created_at, updated_at
		FROM inbound_webhooks WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lookup := s.getRefLookup(); lookup != nil {
		refsMap, err := lookup.InboundReferences()
		if err != nil {
			return nil, err
		}
		if refs := refsMap[v.ID]; refs != nil {
			v.UsedBy = refs
		}
	}
	return &v, nil
}

// CreateInbound creates a new Inbound Webhook with an AES-256-GCM-encrypted 32-byte random hex Bearer token.
func (s *Service) CreateInbound(req InboundSaveRequest) (*InboundCreateResponse, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "webhook name is required"}
	}
	ruleID := strings.TrimSpace(req.RuleID)
	if err := ValidateRuleID(ruleID); err != nil {
		return nil, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	token, err := generateBearerToken()
	if err != nil {
		return nil, fmt.Errorf("generate inbound webhook token: %w", err)
	}
	ct, err := s.vault.Encrypt([]byte(token))
	if err != nil {
		return nil, fmt.Errorf("encrypt inbound webhook token: %w", err)
	}

	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		INSERT INTO inbound_webhooks (id, name, rule_id, enabled, secret_ciphertext, last_triggered_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, '', ?, ?)
	`, id, name, ruleID, boolToInt(enabled), ct, now, now)
	if err != nil {
		return nil, mapUniqueInboundError(err, name, ruleID)
	}

	if s.redactor != nil {
		s.redactor.AddSecrets(token)
	}

	view, err := s.GetInbound(id)
	if err != nil {
		return nil, err
	}
	return &InboundCreateResponse{
		InboundWebhookView: *view,
		Token:              token,
	}, nil
}

// UpdateInbound modifies an Inbound Webhook's name, rule_id, and/or enabled state.
func (s *Service) UpdateInbound(id string, req InboundSaveRequest) (*InboundWebhookView, error) {
	existing, err := s.GetInbound(id)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "webhook name is required"}
	}
	ruleID := strings.TrimSpace(req.RuleID)
	if err := ValidateRuleID(ruleID); err != nil {
		return nil, err
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		UPDATE inbound_webhooks
		SET name = ?, rule_id = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, name, ruleID, boolToInt(enabled), now, id)
	if err != nil {
		return nil, mapUniqueInboundError(err, name, ruleID)
	}
	return s.GetInbound(id)
}

// RevealInboundToken decrypts and returns the Bearer token for explicit administrator reveal/copy actions.
func (s *Service) RevealInboundToken(id string) (string, error) {
	var ct []byte
	err := s.db.QueryRow(`SELECT secret_ciphertext FROM inbound_webhooks WHERE id = ?`, id).Scan(&ct)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	pt, err := s.vault.Decrypt(ct)
	if err != nil {
		return "", fmt.Errorf("decrypt inbound token: %w", err)
	}
	token := string(pt)
	if s.redactor != nil {
		s.redactor.AddSecrets(token)
	}
	return token, nil
}

// RotateInboundToken replaces the Bearer token with a fresh 32-byte random hex token.
func (s *Service) RotateInboundToken(id string) (string, error) {
	if _, err := s.GetInbound(id); err != nil {
		return "", err
	}
	token, err := generateBearerToken()
	if err != nil {
		return "", fmt.Errorf("generate inbound token: %w", err)
	}
	ct, err := s.vault.Encrypt([]byte(token))
	if err != nil {
		return "", fmt.Errorf("encrypt inbound token: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(`UPDATE inbound_webhooks SET secret_ciphertext = ?, updated_at = ? WHERE id = ?`, ct, now, id)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", ErrNotFound
	}
	if s.redactor != nil {
		s.redactor.AddSecrets(token)
	}
	return token, nil
}

// DeleteInbound deletes an Inbound Webhook unless bound by one or more automation rules.
func (s *Service) DeleteInbound(id string) error {
	unlock := s.lockMutation()
	defer unlock()

	existing, err := s.GetInbound(id)
	if err != nil {
		return err
	}
	if len(existing.UsedBy) > 0 {
		return &ConflictError{
			Message: "inbound webhook cannot be deleted while bound by automation rules",
			UsedBy:  existing.UsedBy,
		}
	}
	res, err := s.db.Exec(`DELETE FROM inbound_webhooks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

type inboundRecord struct {
	id      string
	name    string
	ruleID  string
	enabled bool
	token   string
}

func (s *Service) lookupInboundByRuleID(ruleID string) (*inboundRecord, error) {
	var rec inboundRecord
	var enabledInt int
	var ct []byte
	err := s.db.QueryRow(`
		SELECT id, name, rule_id, enabled, secret_ciphertext
		FROM inbound_webhooks WHERE rule_id = ?
	`, ruleID).Scan(&rec.id, &rec.name, &rec.ruleID, &enabledInt, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	pt, err := s.vault.Decrypt(ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt inbound webhook token: %w", err)
	}
	rec.enabled = enabledInt != 0
	rec.token = string(pt)
	if s.redactor != nil {
		s.redactor.AddSecrets(rec.token)
	}
	return &rec, nil
}

// HandleInboundTrigger serves the external receiver endpoint /api/webhooks/inbound/{rule_id}.
// Enforces constant-time Bearer token authentication unconditionally (even under AUTH_DISABLED=true).
func (s *Service) HandleInboundTrigger(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, POST, PUT, PATCH, DELETE")
		common.WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if len(r.URL.RawQuery) > MaxInboundQueryBytes {
		common.WriteJSONError(w, http.StatusRequestURITooLong, "query string exceeds 8 KiB limit")
		return
	}

	ruleID := strings.TrimSpace(r.PathValue("rule_id"))
	providedToken, hasBearer := parseBearerAuth(r.Header.Get("Authorization"))

	var rec *inboundRecord
	if ruleID != "" && ValidateRuleID(ruleID) == nil {
		rFound, err := s.lookupInboundByRuleID(ruleID)
		if err == nil {
			rec = rFound
		}
	}

	expectedToken := dummyInboundToken
	if rec != nil {
		expectedToken = rec.token
	}
	match := subtle.ConstantTimeCompare([]byte(providedToken), []byte(expectedToken)) == 1
	if !hasBearer || rec == nil || !match {
		common.WriteJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if !rec.enabled {
		common.WriteJSONError(w, http.StatusForbidden, "inbound webhook is disabled")
		return
	}

	limitedBody := http.MaxBytesReader(w, r.Body, MaxInboundBodyBytes)
	bodyBytes, err := io.ReadAll(limitedBody)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.WriteJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 64 KiB limit")
			return
		}
		common.WriteJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	sanitizedHeaders := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "authorization" || lk == "proxy-authorization" || lk == "cookie" {
			continue
		}
		sanitizedHeaders[lk] = strings.Join(vals, ", ")
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE inbound_webhooks SET last_triggered_at = ? WHERE id = ?`, nowStr, rec.id)

	eventID := uuid.NewString()
	ev := InboundWebhookEvent{
		EventID:     eventID,
		WebhookID:   rec.id,
		RuleID:      rec.ruleID,
		Name:        rec.name,
		Method:      r.Method,
		Body:        string(bodyBytes),
		Query:       r.URL.RawQuery,
		QueryParams: r.URL.Query(),
		Headers:     sanitizedHeaders,
		ContentType: NormalizeContentType(r.Header.Get("Content-Type")),
		ReceivedAt:  now,
	}

	if cb, baseCtx := s.getInboundCallback(); cb != nil {
		go func() {
			evalCtx, cancel := context.WithTimeout(baseCtx, 15*time.Minute)
			defer cancel()
			cb(evalCtx, ev)
		}()
	}

	common.WriteJSON(w, http.StatusAccepted, map[string]any{
		"ok":       true,
		"event_id": eventID,
	})
}

// --- Shared Header & URL Helpers ---

// RenderTestURL substitutes {{secret.token}} raw and replaces sample event placeholders with safe test values.
func RenderTestURL(rawURL, token string) string {
	idx := strings.IndexByte(rawURL, '?')
	pathPart := rawURL
	queryPart := ""
	if idx >= 0 {
		pathPart = rawURL[:idx]
		queryPart = rawURL[idx+1:]
	}
	replacePart := func(part string, escapeFn func(string) string) string {
		return ReTemplateToken.ReplaceAllStringFunc(part, func(tok string) string {
			inner := strings.TrimSpace(tok[2 : len(tok)-2])
			if inner == "secret.token" {
				return token
			}
			return escapeFn("test")
		})
	}
	out := replacePart(pathPart, url.PathEscape)
	if idx >= 0 {
		out += "?" + replacePart(queryPart, url.QueryEscape)
	}
	return out
}

// ApplyOutboundHeaders attaches non-secret headers, secret headers, auth credentials,
// and default Content-Type: application/json on non-GET requests unless already set case-insensitively.
func ApplyOutboundHeaders(req *http.Request, cfg OutboundConfig, sec OutboundSecret) {
	hasContentType := false
	for k, v := range cfg.Headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		if strings.EqualFold(k, "Content-Type") {
			hasContentType = true
		}
		req.Header.Set(k, v)
	}
	for k, v := range sec.SecretHeaders {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		if strings.EqualFold(k, "Content-Type") {
			hasContentType = true
		}
		req.Header.Set(k, v)
	}
	if req.Method != http.MethodGet && !hasContentType {
		req.Header.Set("Content-Type", "application/json")
	}
	switch sec.AuthType {
	case "bearer":
		if sec.Token != "" {
			req.Header.Set("Authorization", "Bearer "+sec.Token)
		}
	case "basic":
		if sec.BasicUser != "" || sec.BasicPass != "" {
			req.SetBasicAuth(sec.BasicUser, sec.BasicPass)
		}
	case "header":
		if sec.Token != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", sec.Token)
		}
	}
}

// NormalizeContentType extracts the lowercased media type (stripping parameters) and caps at 512 bytes.
func NormalizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = strings.TrimSpace(s[:semi])
	}
	s = strings.ToLower(s)
	if len(s) > MaxInboundContentTypeBytes {
		s = s[:MaxInboundContentTypeBytes]
	}
	return s
}

func parseBearerAuth(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(trimmed[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func generateBearerToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func applySecretField(existing string, input *SecretInput) string {
	return common.ApplySecretField(existing, input)
}

func mergeOutboundRefs(actionRefs, exprRefs []Reference) []Reference {
	out := make([]Reference, 0, len(actionRefs)+len(exprRefs))
	out = append(out, actionRefs...)
	out = append(out, exprRefs...)
	return out
}

func mapUniqueOutboundError(err error, name, ruleID string) error {
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "unique") {
		if strings.Contains(low, "rule_id") {
			return &ValidationError{Message: fmt.Sprintf("outbound webhook rule_id %q already exists", ruleID)}
		}
		return &ValidationError{Message: fmt.Sprintf("outbound webhook name %q already exists", name)}
	}
	return fmt.Errorf("save outbound webhook: %w", err)
}

func mapUniqueInboundError(err error, name, ruleID string) error {
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "unique") {
		if strings.Contains(low, "rule_id") {
			return &ValidationError{Message: fmt.Sprintf("inbound webhook rule_id %q already exists", ruleID)}
		}
		return &ValidationError{Message: fmt.Sprintf("inbound webhook name %q already exists", name)}
	}
	return fmt.Errorf("save inbound webhook: %w", err)
}

func unwrapURLError(err error) string {
	var uErr *url.Error
	if errors.As(err, &uErr) && uErr.Err != nil {
		return uErr.Err.Error()
	}
	return err.Error()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
