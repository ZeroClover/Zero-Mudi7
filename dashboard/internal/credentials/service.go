package credentials

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/redact"
)

var (
	ErrNotFound   = errors.New("credential not found")
	ErrConflict   = errors.New("credential is in use")
	ErrValidation = errors.New("validation failed")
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

// Service manages encrypted SSH credential persistence, duplication, reference checks, and host-key pinning.
type Service struct {
	db       *sql.DB
	vault    *crypto.Vault
	redactor *redact.Redactor

	mu        sync.RWMutex
	refMu     *sync.Mutex
	onUpdated []func(id string)
}

// NewService constructs an SSH-only Credential Vault Service.
func NewService(db *sql.DB, vault *crypto.Vault, redactor *redact.Redactor) *Service {
	svc := &Service{
		db:       db,
		vault:    vault,
		redactor: redactor,
		refMu:    &sync.Mutex{},
	}
	svc.registerExistingSecrets()
	return svc
}

// SetMutationLock injects a shared mutex serializing reference-checked deletions with automation rule saves.
func (s *Service) SetMutationLock(mu *sync.Mutex) {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refMu = mu
}

// OnUpdate registers a callback fired whenever an SSH credential is updated or its host key is reset.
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
	rows, err := s.db.Query(`SELECT secret_ciphertext FROM credentials WHERE type = 'ssh'`)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ct []byte
		if err := rows.Scan(&ct); err != nil {
			continue
		}
		pt, err := s.vault.Decrypt(ct)
		if err != nil {
			continue
		}
		s.registerPlaintext(pt)
	}
}

func (s *Service) registerPlaintext(pt []byte) {
	if s.redactor == nil {
		return
	}
	var sec SSHSecret
	if json.Unmarshal(pt, &sec) == nil {
		s.redactor.AddSecrets(sec.Password, sec.PrivateKey, sec.Passphrase)
	}
}

// List returns all SSH credentials with write-only secret metadata and active references.
func (s *Service) List() ([]CredentialView, error) {
	refsMap, err := s.allReferences()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Query(`
		SELECT id, name, type, config_json, secret_meta_json, created_at, updated_at
		FROM credentials
		WHERE type = 'ssh'
		ORDER BY name COLLATE NOCASE ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []CredentialView{}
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
	return out, rows.Err()
}

// Get returns a single safe SSH CredentialView by ID.
func (s *Service) Get(id string) (*CredentialView, error) {
	var v CredentialView
	var cfgStr, metaStr string
	err := s.db.QueryRow(`
		SELECT id, name, type, config_json, secret_meta_json, created_at, updated_at
		FROM credentials WHERE id = ? AND type = 'ssh'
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

// GetDecrypted returns decrypted SSH credential secrets strictly for internal backend consumers.
func (s *Service) GetDecrypted(id string) (*DecryptedCredential, error) {
	var dc DecryptedCredential
	var cfgStr, metaStr string
	var ct []byte
	err := s.db.QueryRow(`
		SELECT id, name, type, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at
		FROM credentials WHERE id = ? AND type = 'ssh'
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
	s.registerPlaintext(pt)
	return &dc, nil
}

// Create inserts a new SSH credential or duplicates an existing SSH credential using server-side secret inheritance.
func (s *Service) Create(req SaveRequest) (*CredentialView, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "credential name is required"}
	}

	typ := strings.ToLower(strings.TrimSpace(req.Type))
	if typ == "" {
		typ = TypeSSH
	}
	if typ != TypeSSH {
		return nil, &ValidationError{Message: "only 'ssh' credentials are managed in Credential Vault; manage webhooks under Automation -> Webhooks"}
	}

	var src *DecryptedCredential
	if req.SourceCredentialID != "" {
		var err error
		src, err = s.GetDecrypted(req.SourceCredentialID)
		if err != nil {
			return nil, err
		}
	}

	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	cfgJSON, secCT, metaJSON, ptBytes, err := s.buildSSHMaterialized(req, src)
	if err != nil {
		return nil, err
	}

	_, err = s.db.Exec(`
		INSERT INTO credentials (id, name, type, config_json, secret_ciphertext, secret_meta_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, TypeSSH, cfgJSON, secCT, metaJSON, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, &ValidationError{Message: fmt.Sprintf("credential name %q already exists", name)}
		}
		return nil, fmt.Errorf("insert credential: %w", err)
	}

	s.registerPlaintext(ptBytes)
	return s.Get(id)
}

// Update modifies an existing SSH credential while preserving inherited encrypted secrets.
func (s *Service) Update(id string, req SaveRequest) (*CredentialView, error) {
	existing, err := s.GetDecrypted(id)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &ValidationError{Message: "credential name is required"}
	}
	if req.Type != "" && strings.ToLower(strings.TrimSpace(req.Type)) != TypeSSH {
		return nil, &ValidationError{Message: "only 'ssh' credentials are managed in Credential Vault"}
	}

	cfgJSON, secCT, metaJSON, ptBytes, err := s.buildSSHMaterialized(req, existing)
	if err != nil {
		return nil, err
	}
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

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`
		UPDATE credentials
		SET name = ?, config_json = ?, secret_ciphertext = ?, secret_meta_json = ?, updated_at = ?
		WHERE id = ? AND type = 'ssh'
	`, name, cfgJSON, secCT, metaJSON, now, id)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, &ValidationError{Message: fmt.Sprintf("credential name %q already exists", name)}
		}
		return nil, fmt.Errorf("update credential: %w", err)
	}

	s.registerPlaintext(ptBytes)
	s.notifyUpdated(id)
	return s.Get(id)
}

// GetTypeAndName returns a credential's name and type without scanning references.
func (s *Service) GetTypeAndName(id string) (name, credType string, err error) {
	err = s.db.QueryRow(`SELECT name, type FROM credentials WHERE id = ?`, id).Scan(&name, &credType)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return name, credType, err
}

// Delete removes an SSH credential unless referenced by router_endpoints or automation_rules external_ssh actions.
func (s *Service) Delete(id string) error {
	s.mu.RLock()
	m := s.refMu
	s.mu.RUnlock()
	if m != nil {
		m.Lock()
		defer m.Unlock()
	}

	existing, err := s.Get(id)
	if err != nil {
		return err
	}
	if len(existing.UsedBy) > 0 {
		return &ConflictError{UsedBy: existing.UsedBy}
	}
	res, err := s.db.Exec(`DELETE FROM credentials WHERE id = ? AND type = 'ssh'`, id)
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
	if dc.SSHConfig == nil {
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
	_, err = s.db.Exec(`UPDATE credentials SET config_json = ?, secret_meta_json = ?, updated_at = ? WHERE id = ? AND type = 'ssh'`,
		string(cfgBytes), string(metaBytes), now, id)
	return err
}

// ResetHostKey clears any pinned known_host_key on an ssh credential.
func (s *Service) ResetHostKey(id string) (*CredentialView, error) {
	dc, err := s.GetDecrypted(id)
	if err != nil {
		return nil, err
	}
	if dc.SSHConfig == nil {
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
	_, err = s.db.Exec(`UPDATE credentials SET config_json = ?, secret_meta_json = ?, updated_at = ? WHERE id = ? AND type = 'ssh'`,
		string(cfgBytes), string(metaBytes), now, id)
	if err != nil {
		return nil, err
	}
	s.notifyUpdated(id)
	return s.Get(id)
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

func applySecretField(existing string, input *SecretInput) string {
	return common.ApplySecretField(existing, input)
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
		for _, credID := range extractRuleSSHCredentialIDs(actionsJSON) {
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

func extractRuleSSHCredentialIDs(actionsJSON string) []string {
	var actions []struct {
		Type         string `json:"type"`
		Target       string `json:"target"`
		CredentialID string `json:"credential_id"`
	}
	if err := json.Unmarshal([]byte(actionsJSON), &actions); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, a := range actions {
		if a.Type == "exec_shell" && a.Target == "external_ssh" {
			id := strings.TrimSpace(a.CredentialID)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}
