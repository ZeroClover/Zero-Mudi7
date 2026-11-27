package webhooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	ModeInherit = "inherit"
	ModeReplace = "replace"
	ModeClear   = "clear"

	MaxInboundQueryBytes       = 8 * 1024
	MaxInboundBodyBytes        = 64 * 1024
	MaxInboundContentTypeBytes = 512
)

var (
	ErrNotFound   = errors.New("webhook not found")
	ErrConflict   = errors.New("webhook is in use")
	ErrValidation = errors.New("validation failed")

	ReRuleID        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`)
	ReTemplateToken = regexp.MustCompile(`\{\{[^}]+\}\}`)
)

// ValidationError carries a human-readable validation failure reason.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string        { return e.Message }
func (e *ValidationError) Is(target error) bool { return target == ErrValidation }

// ConflictError lists active references preventing webhook deletion or rule_id mutation.
type ConflictError struct {
	Message string
	UsedBy  []Reference
}

func (e *ConflictError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "webhook is referenced by active automation rules"
}
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// ValidateRuleID validates a webhook rule_id (1–64 chars, lowercase ASCII letters, digits, underscores,
// with no leading or trailing underscore).
func ValidateRuleID(ruleID string) error {
	if len(ruleID) < 1 || len(ruleID) > 64 || !ReRuleID.MatchString(ruleID) {
		return &ValidationError{
			Message: "rule_id must be 1–64 characters containing only lowercase letters, digits, and underscores without leading or trailing underscores",
		}
	}
	return nil
}

// SecretInput supports explicit inherit/replace/clear semantics as well as plain JSON strings.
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

// Reference identifies an automation rule referencing an Outbound or Inbound Webhook.
type Reference struct {
	Kind  string `json:"kind"`  // "automation_rule"
	Usage string `json:"usage"` // "action" | "expression" | "trigger"
	ID    string `json:"id"`
	Name  string `json:"name"`
}

// RefLookup breaks circular imports between internal/webhooks and internal/rules.
type RefLookup interface {
	// OutboundReferences returns action references keyed by outbound webhook UUID
	// and expression references keyed by outbound webhook rule_id.
	OutboundReferences() (actionRefsByID map[string][]Reference, exprRefsByRuleID map[string][]Reference, err error)
	// InboundReferences returns trigger references keyed by inbound webhook UUID.
	InboundReferences() (map[string][]Reference, error)
}

// OutboundConfig stores non-secret outbound webhook HTTP settings.
type OutboundConfig struct {
	Method       string            `json:"method"`
	Headers      map[string]string `json:"headers,omitempty"`
	BodyTemplate string            `json:"body_template,omitempty"`
}

// OutboundSecret stores encrypted outbound webhook URL, auth credentials, and secret headers.
type OutboundSecret struct {
	URL           string            `json:"url"`
	AuthType      string            `json:"auth_type"` // none | bearer | basic | header
	Token         string            `json:"token,omitempty"`
	BasicUser     string            `json:"basic_user,omitempty"`
	BasicPass     string            `json:"basic_pass,omitempty"`
	SecretHeaders map[string]string `json:"secret_headers,omitempty"`
}

// OutboundSecretMeta exposes only non-sensitive metadata and redacted URL previews.
type OutboundSecretMeta struct {
	HasURL           bool     `json:"has_url"`
	URLPreview       string   `json:"url_preview"`
	AuthType         string   `json:"auth_type"`
	HasToken         bool     `json:"has_token"`
	BasicUser        string   `json:"basic_user,omitempty"`
	HasBasicPass     bool     `json:"has_basic_pass"`
	SecretHeaderKeys []string `json:"secret_header_keys,omitempty"`
}

// OutboundWebhookView is the write-only-secret API representation of an Outbound Webhook.
type OutboundWebhookView struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	RuleID     string             `json:"rule_id"`
	Config     OutboundConfig     `json:"config"`
	SecretMeta OutboundSecretMeta `json:"secret_meta"`
	UsedBy     []Reference        `json:"used_by"`
	CreatedAt  string             `json:"created_at"`
	UpdatedAt  string             `json:"updated_at"`
}

// OutboundSecretsInput describes secret updates with inherit/replace/clear modes.
type OutboundSecretsInput struct {
	URL           *SecretInput            `json:"url,omitempty"`
	AuthType      string                  `json:"auth_type,omitempty"`
	Token         *SecretInput            `json:"token,omitempty"`
	BasicUser     *string                 `json:"basic_user,omitempty"`
	BasicPass     *SecretInput            `json:"basic_pass,omitempty"`
	SecretHeaders map[string]*SecretInput `json:"secret_headers,omitempty"`
}

// OutboundSaveRequest represents POST/PUT /api/automation/webhooks/outbound.
type OutboundSaveRequest struct {
	Name            string                `json:"name"`
	RuleID          string                `json:"rule_id"`
	SourceWebhookID string                `json:"source_webhook_id,omitempty"`
	Config          *OutboundConfig       `json:"config,omitempty"`
	Secrets         *OutboundSecretsInput `json:"secrets,omitempty"`
}

// DecryptedOutboundWebhook is used strictly server-side by testers, action dispatchers, and HTTP probes.
type DecryptedOutboundWebhook struct {
	ID         string
	Name       string
	RuleID     string
	Config     OutboundConfig
	Secret     OutboundSecret
	SecretMeta OutboundSecretMeta
	CreatedAt  string
	UpdatedAt  string
}

// TestResult reports live Outbound Webhook connectivity test results without exposing secrets.
type TestResult struct {
	OK         bool   `json:"ok"`
	RTTMS      int64  `json:"rtt_ms"`
	StatusCode int    `json:"status_code,omitempty"`
	Message    string `json:"message,omitempty"`
}

// InboundWebhookView is the token-omitted API representation of an Inbound Webhook.
type InboundWebhookView struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	RuleID          string      `json:"rule_id"`
	Enabled         bool        `json:"enabled"`
	HasToken        bool        `json:"has_token"`
	EndpointPath    string      `json:"endpoint_path"`
	UsedBy          []Reference `json:"used_by"`
	LastTriggeredAt string      `json:"last_triggered_at"`
	CreatedAt       string      `json:"created_at"`
	UpdatedAt       string      `json:"updated_at"`
}

// InboundCreateResponse returns the created Inbound Webhook view along with the initial Bearer token once.
type InboundCreateResponse struct {
	InboundWebhookView
	Token string `json:"token"`
}

// InboundSaveRequest represents POST/PUT /api/automation/webhooks/inbound.
type InboundSaveRequest struct {
	Name    string `json:"name"`
	RuleID  string `json:"rule_id"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// InboundWebhookEvent carries sanitized metadata and payload from an authenticated external inbound webhook call.
type InboundWebhookEvent struct {
	EventID     string
	WebhookID   string
	RuleID      string
	Name        string
	Method      string
	Body        string
	Query       string
	QueryParams map[string][]string
	Headers     map[string]string
	ContentType string
	ReceivedAt  time.Time
}

// BuildURLPreview validates an HTTP/HTTPS webhook URL (allowing {{...}} placeholders) and produces
// a redacted <scheme>://<host>[/•••] preview without exposing paths, query strings, or embedded tokens.
func BuildURLPreview(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("webhook url is required")
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("webhook url must not contain CR or LF characters")
	}
	sanitized := ReTemplateToken.ReplaceAllString(trimmed, "PLACEHOLDER")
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
