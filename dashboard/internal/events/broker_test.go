package events

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSSEBrokerDeliveryWithinOneSecond(t *testing.T) {
	broker := NewBroker()
	srv := httptest.NewServer(broker)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	scanner := bufio.NewScanner(resp.Body)
	gotConnected := false
	for scanner.Scan() {
		if scanner.Text() == "" && gotConnected {
			break
		}
		if strings.Contains(scanner.Text(), "event: connected") {
			gotConnected = true
		}
	}
	if broker.SubscriberCount() != 1 {
		t.Fatalf("expected SubscriberCount=1, got %d", broker.SubscriberCount())
	}

	start := time.Now()
	broker.Publish("sms.received", map[string]any{"slot": 1, "id": "sms-1"})

	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		lines = append(lines, line)
	}
	elapsed := time.Since(start)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "event: sms.received") || !strings.Contains(joined, `"id":"sms-1"`) {
		t.Fatalf("unexpected SSE event frame: %s", joined)
	}
	if elapsed > time.Second {
		t.Fatalf("SSE delivery took %v (>1s)", elapsed)
	}
}
