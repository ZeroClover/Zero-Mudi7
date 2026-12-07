package redact

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var sensitiveKeys = map[string]struct{}{
	"password":              {},
	"current_password":      {},
	"new_password":          {},
	"passphrase":            {},
	"private_key":           {},
	"secret":                {},
	"token":                 {},
	"authorization":         {},
	"cookie":                {},
	"url":                   {},
	"webhook_url":           {},
	"webhook_body":          {},
	"probe_body":            {},
	"response_body":         {},
	"iccid":                 {},
	"imsi":                  {},
	"imei":                  {},
	"eid":                   {},
	"msisdn":                {},
	"phone_number":          {},
	"phone":                 {},
	"sender":                {},
	"recipient":             {},
	"to":                    {},
	"from":                  {},
	"body":                  {},
	"sms_body":              {},
	"message":               {},
	"stdout":                {},
	"stderr":                {},
	"sms_event_json":        {},
	"automation_event_json": {},
	"known_host_key":        {},
}

var (
	reURLWithSecret = regexp.MustCompile(`https?://[^\s"'<>]+`)
	rePlusPhone     = regexp.MustCompile(`\+[0-9]{7,15}`)
	reLongDigits    = regexp.MustCompile(`\b[0-9]{15,22}\b`)
	reEIDHex        = regexp.MustCompile(`\b89[0-9A-Fa-f]{30}\b`)
	reBearerToken   = regexp.MustCompile(`(?i)(bearer\s+)[^\s"']+`)
)

// Redactor tracks dynamic runtime secrets and unconditionally scrubs secrets and PII from logs and diagnostics.
type Redactor struct {
	mu       sync.RWMutex
	seen     map[string]struct{}
	secrets  []string
	replacer *strings.Replacer
}

// NewRedactor creates a Redactor initialized with any non-empty baseline secrets.
func NewRedactor(initialSecrets ...string) *Redactor {
	r := &Redactor{}
	r.AddSecrets(initialSecrets...)
	return r
}

// AddSecrets registers sensitive strings (passwords, keys, tokens, full URLs) for scrubbing.
// Fast-paths under RLock with zero allocations when all values are already registered.
func (r *Redactor) AddSecrets(vals ...string) {
	if r == nil || len(vals) == 0 {
		return
	}
	r.mu.RLock()
	hasNew := false
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if len(v) < 4 {
			continue
		}
		if _, ok := r.seen[v]; !ok {
			hasNew = true
			break
		}
	}
	r.mu.RUnlock()
	if !hasNew {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]struct{}, len(vals))
	}
	var added []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if len(v) < 4 {
			continue
		}
		if _, ok := r.seen[v]; !ok {
			r.seen[v] = struct{}{}
			added = append(added, v)
		}
	}
	if len(added) == 0 {
		return
	}
	next := make([]string, 0, len(r.secrets)+len(added))
	next = append(next, r.secrets...)
	next = append(next, added...)
	sort.Slice(next, func(i, j int) bool {
		if len(next[i]) != len(next[j]) {
			return len(next[i]) > len(next[j])
		}
		return next[i] < next[j]
	})
	pairs := make([]string, 0, len(next)*2)
	for _, sec := range next {
		pairs = append(pairs, sec, "[REDACTED]")
	}
	r.secrets = next
	r.replacer = strings.NewReplacer(pairs...)
}

// ScrubString replaces registered secrets, PII patterns, and token-bearing URLs in arbitrary text.
func (r *Redactor) ScrubString(s string) string {
	if s == "" {
		return s
	}
	if r != nil {
		r.mu.RLock()
		rep := r.replacer
		r.mu.RUnlock()
		if rep != nil {
			s = rep.Replace(s)
		}
	}
	if containsFoldASCII(s, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if strings.Contains(s, "://") {
		s = reURLWithSecret.ReplaceAllStringFunc(s, scrubURL)
	}
	if len(s) >= 32 && strings.Contains(s, "89") {
		s = reEIDHex.ReplaceAllString(s, "[REDACTED_EID]")
	}
	if hasDigitRun(s, 15) {
		s = reLongDigits.ReplaceAllString(s, "[REDACTED_ID]")
	}
	if strings.IndexByte(s, '+') >= 0 {
		s = rePlusPhone.ReplaceAllString(s, "[REDACTED_PHONE]")
	}
	return s
}

func containsFoldASCII(s, needle string) bool {
	if len(s) < len(needle) {
		return false
	}
	for i := 0; i <= len(s)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func hasDigitRun(s string, minRun int) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

func scrubURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[REDACTED_URL]"
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return u.Scheme + "://" + u.Host + "/[REDACTED]"
	}
	return u.Scheme + "://" + u.Host
}

// ScrubAttr redacts sensitive attribute keys and scrubs free-form string values.
func (r *Redactor) ScrubAttr(a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	if a.Value.Kind() == slog.KindGroup {
		attrs := a.Value.Group()
		out := make([]slog.Attr, len(attrs))
		for i, ga := range attrs {
			out[i] = r.ScrubAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if _, sensitive := sensitiveKeys[key]; sensitive {
		return slog.String(a.Key, "[REDACTED]")
	}
	if a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, r.ScrubString(a.Value.String()))
	}
	if a.Value.Kind() == slog.KindAny {
		if err, ok := a.Value.Any().(error); ok && err != nil {
			return slog.String(a.Key, r.ScrubString(err.Error()))
		}
	}
	return a
}

// Handler wraps an inner slog.Handler to scrub secrets and PII at every log level, including debug.
type Handler struct {
	inner    slog.Handler
	redactor *Redactor
}

// NewLogger constructs a structured JSON logger with unconditional redaction across all levels.
func NewLogger(w io.Writer, levelStr string, redactor *Redactor) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl})
	return slog.New(&Handler{inner: inner, redactor: redactor})
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, rec slog.Record) error {
	clean := slog.NewRecord(rec.Time, rec.Level, h.redactor.ScrubString(rec.Message), rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.redactor.ScrubAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cleaned := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		cleaned[i] = h.redactor.ScrubAttr(a)
	}
	return &Handler{inner: h.inner.WithAttrs(cleaned), redactor: h.redactor}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name), redactor: h.redactor}
}
