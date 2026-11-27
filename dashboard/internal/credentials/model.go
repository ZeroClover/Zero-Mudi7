package credentials

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	TypeSSH = "ssh"

	ModeInherit = "inherit"
	ModeReplace = "replace"
	ModeClear   = "clear"
)

// SecretInput supports explicit inherit/replace/clear semantics as well as plain string values on creation.
type SecretInput struct {
	Mode  string `json:"mode"`
	Value string `json:"value,omitempty"`
}

// UnmarshalJSON accepts either {"mode":"...","value":"..."} or a plain JSON string.
func (s *SecretInput) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		if str == "" {
			s.Mode = ModeClear
			s.Value = ""
		} else {
			s.Mode = ModeReplace
			s.Value = str
		}
		return nil
	}
	type alias struct {
		Mode  string `json:"mode"`
		Value string `json:"value"`
	}
	var obj alias
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(obj.Mode))
	switch mode {
	case "", ModeInherit:
		s.Mode = ModeInherit
		s.Value = ""
	case ModeReplace:
		s.Mode = ModeReplace
		s.Value = obj.Value
	case ModeClear:
		s.Mode = ModeClear
		s.Value = ""
	default:
		return fmt.Errorf("invalid secret mode %q", obj.Mode)
	}
	return nil
}

// SSHConfig stores non-secret SSH connection attributes.
type SSHConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Shell        string `json:"shell"`
	KnownHostKey string `json:"known_host_key,omitempty"`
}

// SSHSecret stores encrypted SSH authentication material.
type SSHSecret struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// SecretMeta describes non-sensitive SSH secret presence flags and fingerprints exposed in API responses.
type SecretMeta struct {
	HasPassword             bool   `json:"has_password,omitempty"`
	HasPrivateKey           bool   `json:"has_private_key,omitempty"`
	HasPassphrase           bool   `json:"has_passphrase,omitempty"`
	PublicKeyFingerprint    string `json:"public_key_fingerprint,omitempty"`
	KnownHostKeyFingerprint string `json:"known_host_key_fingerprint,omitempty"`
}

// Reference identifies an active consumer referencing an SSH credential.
type Reference struct {
	Kind string `json:"kind"` // router_endpoint | automation_rule
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CredentialView is the safe write-only-secret API representation of an SSH credential.
type CredentialView struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Config     json.RawMessage `json:"config"`
	SecretMeta SecretMeta      `json:"secret_meta"`
	UsedBy     []Reference     `json:"used_by"`
	CreatedAt  string          `json:"created_at"`
	UpdatedAt  string          `json:"updated_at"`
}

// SaveRequest represents POST /api/credentials (create or duplicate) and PUT /api/credentials/:id.
type SaveRequest struct {
	Name               string           `json:"name"`
	Type               string           `json:"type"`
	SourceCredentialID string           `json:"source_credential_id,omitempty"`
	SSHConfig          *SSHConfig       `json:"ssh_config,omitempty"`
	SSHSecrets         *SSHSecretsInput `json:"ssh_secrets,omitempty"`
	ResetHostKey       bool             `json:"reset_host_key,omitempty"`
}

// SSHSecretsInput describes SSH secret updates with inherit/replace/clear modes.
type SSHSecretsInput struct {
	Password   *SecretInput `json:"password,omitempty"`
	PrivateKey *SecretInput `json:"private_key,omitempty"`
	Passphrase *SecretInput `json:"passphrase,omitempty"`
}

// DecryptedCredential is used strictly server-side by connectors, testers, and action runners.
type DecryptedCredential struct {
	ID         string
	Name       string
	Type       string
	SSHConfig  *SSHConfig
	SSHSecret  *SSHSecret
	SecretMeta SecretMeta
	CreatedAt  string
	UpdatedAt  string
}

// TestResult reports live SSH test outcomes without exposing secrets.
type TestResult struct {
	OK                 bool   `json:"ok"`
	RTTMS              int64  `json:"rtt_ms"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	HostKeyPinned      bool   `json:"host_key_pinned,omitempty"`
	Message            string `json:"message,omitempty"`
}
