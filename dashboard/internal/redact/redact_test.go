package redact

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func TestDebugLogRedactsSecretsPIIAndSMSBodies(t *testing.T) {
	var buf bytes.Buffer
	r := NewRedactor("MY_SUPER_SECRET_TOKEN", "https://hooks.example.com/v1/SYNTHETIC_TOKEN/notify")
	logger := NewLogger(&buf, "debug", r)

	logger.Debug("processing sms event",
		slog.String("iccid", "89010000123456789012"),
		slog.String("imsi", "001010001234567"),
		slog.String("imei", "860123456789012"),
		slog.String("eid", "89001012000001000000001234567890"),
		slog.String("msisdn", "+15550191234"),
		slog.String("body", "Your OTP code is 991122"),
		slog.String("current_password", "cur-secret-pass"),
		slog.String("new_password", "new-secret-pass"),
		slog.String("webhook_body", "secret-webhook-payload"),
		slog.String("probe_body", "secret-probe-payload"),
		slog.String("response_body", "secret-response-payload"),
		slog.String("automation_event_json", `{"secret":"evt-json"}`),
		slog.String("freeform", "sent to +15550191234 via https://hooks.example.com/v1/SYNTHETIC_TOKEN/notify with MY_SUPER_SECRET_TOKEN"),
		slog.String("event_id", "evt-42"),
	)

	out := buf.String()
	forbidden := []string{
		"89010000123456789012",
		"001010001234567",
		"860123456789012",
		"89001012000001000000001234567890",
		"+15550191234",
		"991122",
		"cur-secret-pass",
		"new-secret-pass",
		"secret-webhook-payload",
		"secret-probe-payload",
		"secret-response-payload",
		"evt-json",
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

func TestRedactorConcurrentAddSecretsAndScrubNoRace(t *testing.T) {
	// Pre-populate 3 secrets so initial slice has len=3, cap=4 (spare capacity),
	// exercising copy-on-write replacement under -race.
	r := NewRedactor("sec-a-1111", "sec-b-2222", "sec-c-3333")
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				select {
				case <-stop:
					return
				default:
				}
				out := r.ScrubString(fmt.Sprintf("worker=%d payload sec-a-1111 sec-b-2222 dynamic-secret-%03d", id, i%20))
				if strings.Contains(out, "sec-a-1111") || strings.Contains(out, "sec-b-2222") {
					t.Errorf("baseline secret leaked under concurrent AddSecrets: %s", out)
					return
				}
			}
		}(g)
	}

	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				// Mix new longer secrets (triggering sort reordering) and already-registered secrets.
				r.AddSecrets(
					fmt.Sprintf("dynamic-secret-%03d-%d-%s", i, id, strings.Repeat("x", i%32)),
					"sec-a-1111",
				)
			}
		}(w)
	}

	wg.Wait()
	close(stop)
}
