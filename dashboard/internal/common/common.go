package common

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

const (
	ModeInherit = "inherit"
	ModeReplace = "replace"
	ModeClear   = "clear"

	RuleIDErrorMessage = "rule_id must be 1–64 characters containing only lowercase letters, digits, and underscores without leading or trailing underscores"
)

// ReRuleID validates outbound/inbound webhook and monitor rule identifiers.
var ReRuleID = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`)

// RowScanner matches both *sql.Row and *sql.Rows for shared scan helpers.
type RowScanner interface {
	Scan(dest ...any) error
}

// BoolToInt converts a bool to SQLite integer representation (0 or 1).
func BoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ValidRuleID reports whether ruleID satisfies the 1-64 char lowercase identifier rule.
func ValidRuleID(ruleID string) bool {
	return len(ruleID) >= 1 && len(ruleID) <= 64 && ReRuleID.MatchString(ruleID)
}

// WriteJSON encodes payload as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteJSONError writes a standard {"error": msg} JSON error response.
func WriteJSONError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

// DecodeJSON reads up to maxBytes (default 1 MiB when <= 0) from r.Body into dst.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	return json.NewDecoder(r.Body).Decode(dst)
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
	switch strings.ToLower(strings.TrimSpace(obj.Mode)) {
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

// ApplySecretField resolves a write-only secret update against an existing secret value.
func ApplySecretField(existing string, in *SecretInput) string {
	if in == nil {
		return existing
	}
	switch in.Mode {
	case ModeReplace:
		return in.Value
	case ModeClear:
		return ""
	default:
		return existing
	}
}

// PosixQuote wraps s in single quotes safe for POSIX sh argument contexts.
func PosixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// CurlConfigEscape encodes a value for curl's `--config -` double-quoted parameter syntax.
func CurlConfigEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// CappedBuffer is a concurrency-safe io.Writer that retains at most limit bytes
// while tracking the total number of bytes written.
type CappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
	total int
}

// NewCappedBuffer constructs a CappedBuffer retaining at most limit bytes.
func NewCappedBuffer(limit int) *CappedBuffer {
	return &CappedBuffer{limit: limit}
}

func (c *CappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += len(p)
	if c.limit <= 0 {
		c.buf.Write(p)
		return len(p), nil
	}
	rem := c.limit - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

// Snapshot returns a copy of the retained bytes and the total bytes observed.
func (c *CappedBuffer) Snapshot() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...), c.total
}

// Bytes returns a snapshot copy of the retained bytes.
func (c *CappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

var _ io.Writer = (*CappedBuffer)(nil)
