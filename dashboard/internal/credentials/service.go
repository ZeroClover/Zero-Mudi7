package credentials

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/redact"
)

var (
	ErrNotFound     = errors.New("credential not found")
	ErrConflict     = errors.New("credential is in use")
	ErrValidation   = errors.New("validation failed")
	reTemplateToken = regexp.MustCompile(`\{\{[^}]+\}\}`)
)

// ValidationError carries a human-readable validation failure reason.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Is(target error) bool {
	return target == ErrValidation
}

// ConflictError lists active references preventing credential deletion.
type ConflictError struct {
	UsedBy []Reference
}

func (e *ConflictError) Error() string {
	return "credential cannot be deleted while referenced by active consumers"
}
func (e *ConflictError) Is(target error) bool {
	return target == ErrConflict
}

// Service manages encrypted credential persistence, duplication, reference checks, and host-key pinning.
type Service struct {
	db       *sql.DB
	vault    *crypto.Vault
	redactor *redact.Redactor

	mu        sync.RWMutex
	onUpdated []func(id string)
}

// NewService constructs a Credential Vault Service.
func NewService(db *sql.DB, vault *crypto.Vault, redactor *redact.Redactor) *Service {
	svc := &Service{
		db:       db,
		vault:    vault,
		redactor: redactor,
	}
	svc.registerExistingSecrets()
	return svc
}

// OnUpdate registers a callback fired whenever a credential is updated or its host key is reset.
func (s *Service) OnUpdate(fn func(id string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onUpdated = append(s.onUpdated, fn)
}

func (s *Service) notifyUpdated(id string) {
	s.mu.RLock()
	cbs := append([]func(string){}, s.onUpdated...)
	s.mu.RUnlock()
	for _, cb := range cbs {
		cb(id)
	}
}

func (s *Service) registerExistingSecrets() {
	rows, err := s.db.Query(`SELECT id, type, secret_ciphertext FROM credentials`)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, typ string
		var ct []byte
		if err := rows.Scan(&id, &typ, &ct); err != nil {
			continue
		}
		pt, err := s.vault.Decrypt(ct)
		if err != nil {
			continue
		}
		s.registerPlaintext(typ, pt)
	}
}

func (s *Service) registerPlaintext(typ string, pt []byte) {
	if s.redactor == nil {
		return
	}
	switch typ {
	case TypeSSH:
		var sec SSHSecret
		if json.Unmarshal(pt, &sec) == nil {
			s.redactor.AddSecrets(sec.Password, sec.PrivateKey, sec.Passphrase)
		}
	case TypeWebhook:
		var sec WebhookSecret
		if json.Unmarshal(pt, &sec) == nil {
			s.redactor.AddSecrets(sec.URL, sec.Token, sec.BasicPass)
			for _, v := range sec.SecretHeaders {
				s.redactor.AddSecrets(v)
			}
		}
	}
}

// List returns all credentials with write-only secret metadata and active references.
func (s *Service) List() ([]CredentialView, error) {
	refsMap, err := s.allReferences()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Query(`
		SELECT id, name, type, config_json, secret_meta_json, created_at, updated_at
		FROM credentials
		ORDER BY name COLLATE NOCASE ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []CredentialView
	for rows.Next() {
		var v CredentialView
		var cfgStr, metaStr string
		if err := rows.Scan(&v.ID, &v.Name, &v.Type, &cfgStr, &metaStr, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		v.Config = json.RawMessage(cfgStr)
		if err := json.Unmarshal([]byte(metaStr), &v.SecretMeta); err != nil {
			return nil, fmt.Errorf("unmarshal secret_meta for %s: %w", v.ID, err)
		}
		v.UsedBy = refsMap[v.ID]
		if v.UsedBy == nil {
			v.UsedBy = []Reference{}
		}
		out = append(out, v)
	}
	if out == nil {
		out = []CredentialView{}
	}
	return out, rows.Err()
}

// Get returns a single safe CredentialView by ID.
func (s *Service) Get(id string) (*CredentialView, error) {
	var v CredentialView
	var cfgStr, metaStr string
	err := s.db.QueryRow(`
		SELECT id, name, type, config_json, secret_meta_json, created_at, updated_at
		FROM credentials WHERE id = ?
	`, id).Scan(&v.ID, &v.Name, &v.Type, &cfgStr, &metaStr, &v.CreatedAt, &v.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.Config = json.RawMessage(cfgStr)
	if err := json.Unmarshal([]byte(metaStr), &v.SecretMeta); err != nil {
		return nil, err
	}
	refs, err := s.referencesFor(id)
	if err != nil {
		return nil, err
	}
	v.UsedBy = refs
	return &v, nil
}

// GetDecrypted returns decrypted credential secrets strictly for internal backend consumers.
func (s *Service) GetDecrypted(id string) (*DecryptedCredential, error) {
	var dc DecryptedCredential
	var cfgStr, metaStr string
	var ct []byte
	err := s.db.QueryRow(`
		SELECT id, name, type, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at
		FROM credentials WHERE id = ?
	`, id).Scan(&dc.ID, &dc.Name, &dc.Type, &cfgStr, &ct, &metaStr, &dc.CreatedAt, &dc.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(metaStr), &dc.SecretMeta); err != nil {
		return nil, err
	}
	pt, err := s.vault.Decrypt(ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt credential %s: %w", id, err)
	}
	switch dc.Type {
	case TypeSSH:
		var cfg SSHConfig
		if err := json.Unmarshal([]byte(cfgStr), &cfg); err != nil {
			return nil, err
		}
		var sec SSHSecret
		if err := json.Unmarshal(pt, &sec); err != nil {
			return nil, err
		}
		dc.SSHConfig = &cfg
		dc.SSHSecret = &sec
	case TypeWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal([]byte(cfgStr), &cfg); err != nil {
			return nil, err
		}
		var sec WebhookSecret
		if err := json.Unmarshal(pt, &sec); err != nil {
			return nil, err
		}
		dc.WebhookConfig = &cfg
		dc.WebhookSecret = &sec
	default:
		return nil, fmt.Errorf("unknown credential type %q", dc.Type)
	}
	s.registerPlaintext(dc.Type, pt)
	return &dc, nil
}

// Create inserts a new credential or duplicates an existing credential using server-side secret inheritance.
func (s *Service) Create(req SaveRequest) (*CredentialView, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "credential name is required"}
	}

	var src *DecryptedCredential
	if req.SourceCredentialID != "" {
		var err error
		src, err = s.GetDecrypted(req.SourceCredentialID)
		if err != nil {
			return nil, err
		}
		if req.Type == "" {
			req.Type = src.Type
		} else if req.Type != src.Type {
			return nil, &ValidationError{Message: "source_credential_id type mismatch"}
		}
	}

	typ := strings.ToLower(strings.TrimSpace(req.Type))
	if typ != TypeSSH && typ != TypeWebhook {
		return nil, &ValidationError{Message: "type must be 'ssh' or 'webhook'"}
	}

	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	cfgJSON, secCT, metaJSON, ptBytes, err := s.buildMaterialized(typ, req, src)
	if err != nil {
		return nil, err
	}

	_, err = s.db.Exec(`
		INSERT INTO credentials (id, name, type, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, typ, cfgJSON, secCT, metaJSON, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, &ValidationError{Message: fmt.Sprintf("credential name %q already exists", name)}
		}
		return nil, fmt.Errorf("insert credential: %w", err)
	}

	s.registerPlaintext(typ, ptBytes)
	return s.Get(id)
}

// Update modifies an existing credential while preserving inherited encrypted secrets.
func (s *Service) Update(id string, req SaveRequest) (*CredentialView, error) {
	existing, err := s.GetDecrypted(id)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "credential name is required"}
	}
	if req.Type != "" && strings.ToLower(strings.TrimSpace(req.Type)) != existing.Type {
		return nil, &ValidationError{Message: "credential type cannot be changed"}
	}

	cfgJSON, secCT, metaJSON, ptBytes, err := s.buildMaterialized(existing.Type, req, existing)
	if err != nil {
		return nil, err
	}
	if existing.Type == TypeSSH {
		var sshCfg SSHConfig
		if parseErr := json.Unmarshal([]byte(cfgJSON), &sshCfg); parseErr == nil {
			var poolCount int
			if qErr := s.db.QueryRow(`SELECT COUNT(*) FROM router_endpoints WHERE credential_id = ?`, id).Scan(&poolCount); qErr == nil && poolCount > 0 {
				if sshCfg.Shell != "sh" && sshCfg.Shell != "bash" {
					return nil, &ValidationError{
						Message: fmt.Sprintf("credential %q is assigned to router multi-path pool and must use shell sh or bash (got %q)", name, sshCfg.Shell),
					}
				}
			}
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		UPDATE credentials
		SET name = ?, config_json = ?, secret_ciphertext = ?, secret_meta_json = ?, updated_at = ?
		WHERE id = ?
	`, name, cfgJSON, secCT, metaJSON, now, id)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, &ValidationError{Message: fmt.Sprintf("credential name %q already exists", name)}
		}
		return nil, fmt.Errorf("update credential: %w", err)
	}

	s.registerPlaintext(existing.Type, ptBytes)
	s.notifyUpdated(id)
	return s.Get(id)
}

// Delete removes a credential unless referenced by router_endpoints or automation_rules.
func (s *Service) Delete(id string) error {
	if _, err := s.Get(id); err != nil {
		return err
	}
	refs, err := s.referencesFor(id)
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		return &ConflictError{UsedBy: refs}
	}
	res, err := s.db.Exec(`DELETE FROM credentials WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SavePinnedHostKey updates known_host_key after TOFU handshake without altering secrets.
func (s *Service) SavePinnedHostKey(id string, pubKey ssh.PublicKey) error {
	dc, err := s.GetDecrypted(id)
	if err != nil {
		return err
	}
	if dc.Type != TypeSSH || dc.SSHConfig == nil {
		return &ValidationError{Message: "not an ssh credential"}
	}
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
	dc.SSHConfig.KnownHostKey = authorized
	dc.SecretMeta.KnownHostKeyFingerprint = ssh.FingerprintSHA256(pubKey)

	cfgBytes, err := json.Marshal(dc.SSHConfig)
	if err != nil {
		return err
	}
	metaBytes, err := json.Marshal(dc.SecretMeta)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`UPDATE credentials SET config_json = ?, secret_meta_json = ?, updated_at = ? WHERE id = ?`,
		string(cfgBytes), string(metaBytes), now, id)
	return err
}

// ResetHostKey clears any pinned known_host_key on an ssh credential.
func (s *Service) ResetHostKey(id string) (*CredentialView, error) {
	dc, err := s.GetDecrypted(id)
	if err != nil {
		return nil, err
	}
	if dc.Type != TypeSSH || dc.SSHConfig == nil {
		return nil, &ValidationError{Message: "host key reset applies only to ssh credentials"}
	}
	dc.SSHConfig.KnownHostKey = ""
	dc.SecretMeta.KnownHostKeyFingerprint = ""
	cfgBytes, err := json.Marshal(dc.SSHConfig)
	if err != nil {
		return nil, err
	}
	metaBytes, err := json.Marshal(dc.SecretMeta)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`UPDATE credentials SET config_json = ?, secret_meta_json = ?, updated_at = ? WHERE id = ?`,
		string(cfgBytes), string(metaBytes), now, id)
	if err != nil {
		return nil, err
	}
	s.notifyUpdated(id)
	return s.Get(id)
}

func (s *Service) buildMaterialized(typ string, req SaveRequest, src *DecryptedCredential) (cfgJSON string, secCT []byte, metaJSON string, ptBytes []byte, err error) {
	switch typ {
	case TypeSSH:
		return s.buildSSHMaterialized(req, src)
	case TypeWebhook:
		return s.buildWebhookMaterialized(req, src)
	default:
		return "", nil, "", nil, &ValidationError{Message: "unsupported credential type"}
	}
}

func (s *Service) buildSSHMaterialized(req SaveRequest, src *DecryptedCredential) (string, []byte, string, []byte, error) {
	var baseCfg SSHConfig
	var baseSec SSHSecret
	if src != nil && src.SSHConfig != nil && src.SSHSecret != nil {
		baseCfg = *src.SSHConfig
		baseSec = *src.SSHSecret
	} else {
		baseCfg = SSHConfig{
			Port:     22,
			Username: "root",
			Shell:    "sh",
		}
	}

	cfg := baseCfg
	if req.SSHConfig != nil {
		if h := strings.TrimSpace(req.SSHConfig.Host); h != "" || src == nil {
			cfg.Host = h
		}
		if req.SSHConfig.Port != 0 {
			cfg.Port = req.SSHConfig.Port
		} else if cfg.Port == 0 {
			cfg.Port = 22
		}
		if u := strings.TrimSpace(req.SSHConfig.Username); u != "" {
			cfg.Username = u
		} else if cfg.Username == "" {
			cfg.Username = "root"
		}
		if sh := strings.TrimSpace(req.SSHConfig.Shell); sh != "" {
			cfg.Shell = strings.ToLower(sh)
		} else if cfg.Shell == "" {
			cfg.Shell = "sh"
		}
		if req.ResetHostKey {
			cfg.KnownHostKey = ""
		} else if explicitKey := strings.TrimSpace(req.SSHConfig.KnownHostKey); explicitKey != "" {
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(explicitKey)); err != nil {
				return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("invalid known_host_key: %v", err)}
			}
			cfg.KnownHostKey = explicitKey
		} else if src != nil && (cfg.Host != baseCfg.Host || cfg.Port != baseCfg.Port) {
			// Host or port changed without an explicit host key -> clear inherited pinned key
			cfg.KnownHostKey = ""
		}
	} else if req.ResetHostKey {
		cfg.KnownHostKey = ""
	}

	if cfg.Host == "" {
		return "", nil, "", nil, &ValidationError{Message: "ssh host is required"}
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return "", nil, "", nil, &ValidationError{Message: "ssh port must be between 1 and 65535"}
	}
	switch cfg.Shell {
	case "sh", "bash", "zsh", "fish":
	default:
		return "", nil, "", nil, &ValidationError{Message: "ssh shell must be one of sh, bash, zsh, or fish"}
	}

	sec := baseSec
	if req.SSHSecrets != nil {
		sec.Password = applySecretField(baseSec.Password, req.SSHSecrets.Password)
		sec.PrivateKey = applySecretField(baseSec.PrivateKey, req.SSHSecrets.PrivateKey)
		sec.Passphrase = applySecretField(baseSec.Passphrase, req.SSHSecrets.Passphrase)
	}

	if strings.TrimSpace(sec.Password) == "" && strings.TrimSpace(sec.PrivateKey) == "" {
		return "", nil, "", nil, &ValidationError{Message: "ssh credential requires at least one authentication method (password or private_key)"}
	}

	var pubFingerprint string
	if strings.TrimSpace(sec.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if sec.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		}
		if err != nil {
			return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("invalid ssh private_key/passphrase: %v", err)}
		}
		pubFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	}

	var hostFingerprint string
	if cfg.KnownHostKey != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.KnownHostKey))
		if err != nil {
			return "", nil, "", nil, &ValidationError{Message: fmt.Sprintf("invalid known_host_key: %v", err)}
		}
		hostFingerprint = ssh.FingerprintSHA256(pub)
	}

	meta := SecretMeta{
		HasPassword:             sec.Password != "",
		HasPrivateKey:           sec.PrivateKey != "",
		HasPassphrase:           sec.Passphrase != "",
		PublicKeyFingerprint:    pubFingerprint,
		KnownHostKeyFingerprint: hostFingerprint,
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

func (s *Service) buildWebhookMaterialized(req SaveRequest, src *DecryptedCredential) (string, []byte, string, []byte, error) {
	var baseCfg WebhookConfig
	var baseSec WebhookSecret
	if src != nil && src.WebhookConfig != nil && src.WebhookSecret != nil {
		baseCfg = *src.WebhookConfig
		baseSec = *src.WebhookSecret
	} else {
		baseCfg = WebhookConfig{
			Method:  http.MethodPost,
			Headers: map[string]string{},
		}
		baseSec = WebhookSecret{
			AuthType:      "none",
			SecretHeaders: map[string]string{},
		}
	}

	cfg := baseCfg
	if req.WebhookConfig != nil {
		if m := strings.ToUpper(strings.TrimSpace(req.WebhookConfig.Method)); m != "" {
			cfg.Method = m
		} else if cfg.Method == "" {
			cfg.Method = http.MethodPost
		}
		if req.WebhookConfig.Headers != nil {
			cfg.Headers = req.WebhookConfig.Headers
		}
		cfg.BodyTemplate = req.WebhookConfig.BodyTemplate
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
	if req.WebhookSecrets != nil {
		sec.URL = applySecretField(baseSec.URL, req.WebhookSecrets.URL)
		if at := strings.ToLower(strings.TrimSpace(req.WebhookSecrets.AuthType)); at != "" {
			sec.AuthType = at
		}
		sec.Token = applySecretField(baseSec.Token, req.WebhookSecrets.Token)
		if req.WebhookSecrets.BasicUser != nil {
			sec.BasicUser = *req.WebhookSecrets.BasicUser
		}
		sec.BasicPass = applySecretField(baseSec.BasicPass, req.WebhookSecrets.BasicPass)
		if req.WebhookSecrets.SecretHeaders != nil {
			nextHeaders := make(map[string]string)
			for k, input := range req.WebhookSecrets.SecretHeaders {
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				val := applySecretField(baseSec.SecretHeaders[k], input)
				if val != "" {
					nextHeaders[k] = val
				}
			}
			sec.SecretHeaders = nextHeaders
		}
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

	meta := SecretMeta{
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

func applySecretField(existing string, input *SecretInput) string {
	if input == nil {
		return existing
	}
	switch input.Mode {
	case "", ModeInherit:
		return existing
	case ModeReplace:
		return input.Value
	case ModeClear:
		return ""
	default:
		return existing
	}
}

// BuildURLPreview validates an HTTP/HTTPS webhook URL (allowing {{...}} placeholders) and produces
// a redacted <scheme>://<host>[/•••] preview without exposing paths, query strings, or embedded tokens.
func BuildURLPreview(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("webhook url is required")
	}
	sanitized := reTemplateToken.ReplaceAllString(trimmed, "PLACEHOLDER")
	u, err := url.Parse(sanitized)
	if err != nil {
		return "", errors.New("invalid webhook url format")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("webhook url must use http or https scheme")
	}
	if u.Host == "" {
		return "", errors.New("webhook url must include a valid host")
	}
	preview := scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		preview += "/•••"
	}
	return preview, nil
}

func (s *Service) allReferences() (map[string][]Reference, error) {
	refs := make(map[string][]Reference)

	epRows, err := s.db.Query(`SELECT id, credential_id, priority FROM router_endpoints ORDER BY priority ASC`)
	if err != nil {
		return nil, err
	}
	for epRows.Next() {
		var epID, credID string
		var prio int
		if err := epRows.Scan(&epID, &credID, &prio); err == nil {
			refs[credID] = append(refs[credID], Reference{
				Kind: "router_endpoint",
				ID:   epID,
				Name: fmt.Sprintf("Router Path #%d", prio),
			})
		}
	}
	_ = epRows.Close()

	ruleRows, err := s.db.Query(`SELECT id, name, actions_json FROM automation_rules ORDER BY priority ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ruleRows.Close() }()
	for ruleRows.Next() {
		var ruleID, ruleName, actionsJSON string
		if err := ruleRows.Scan(&ruleID, &ruleName, &actionsJSON); err != nil {
			continue
		}
		for _, credID := range extractRuleCredentialIDs(actionsJSON) {
			refs[credID] = append(refs[credID], Reference{
				Kind: "automation_rule",
				ID:   ruleID,
				Name: ruleName,
			})
		}
	}
	return refs, nil
}

func (s *Service) referencesFor(credID string) ([]Reference, error) {
	all, err := s.allReferences()
	if err != nil {
		return nil, err
	}
	if r := all[credID]; r != nil {
		return r, nil
	}
	return []Reference{}, nil
}

func extractRuleCredentialIDs(actionsJSON string) []string {
	var actions []struct {
		Type          string   `json:"type"`
		Target        string   `json:"target"`
		CredentialID  string   `json:"credential_id"`
		CredentialIDs []string `json:"credential_ids"`
		WebhookIDs    []string `json:"webhook_ids"`
	}
	if err := json.Unmarshal([]byte(actionsJSON), &actions); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, a := range actions {
		switch a.Type {
		case "exec_shell":
			if a.Target == "external_ssh" {
				add(a.CredentialID)
			}
		case "webhook":
			for _, id := range a.WebhookIDs {
				add(id)
			}
			for _, id := range a.CredentialIDs {
				add(id)
			}
		default:
			if a.Target == "" || a.Target == "external_ssh" {
				add(a.CredentialID)
			}
			for _, id := range a.CredentialIDs {
				add(id)
			}
			for _, id := range a.WebhookIDs {
				add(id)
			}
		}
	}
	return out
}
