package redact

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestDebugLogRedactsSecretsPIIAndSMSBodies(t *testing.T) {
	var buf bytes.Buffer
	r := NewRedactor("MY_SUPER_SECRET_TOKEN", "https://api.telegram.org/botSYNTHETIC_TOKEN/sendMessage")
	logger := NewLogger(&buf, "debug", r)

	logger.Debug("processing sms event",
		slog.String("iccid", "89852000123456789012"),
		slog.String("imsi", "454120001234567"),
		slog.String("imei", "860123456789012"),
		slog.String("eid", "89049032000001000000001234567890"),
		slog.String("msisdn", "+85291234567"),
		slog.String("body", "Your OTP code is 991122"),
		slog.String("freeform", "sent to +85291234567 via https://api.telegram.org/botSYNTHETIC_TOKEN/sendMessage with MY_SUPER_SECRET_TOKEN"),
		slog.String("event_id", "evt-42"),
	)

	out := buf.String()
	forbidden := []string{
		"89852000123456789012",
		"454120001234567",
		"860123456789012",
		"89049032000001000000001234567890",
		"+85291234567",
		"991122",
		"SYNTHETIC_TOKEN",
		"MY_SUPER_SECRET_TOKEN",
	}
	for _, f := range forbidden {
		if strings.Contains(out, f) {
			t.Fatalf("debug log leaked forbidden value %q in %s", f, out)
		}
	}
	if !strings.Contains(out, "evt-42") {
		t.Fatalf("expected non-sensitive event_id to remain in log: %s", out)
	}
}
