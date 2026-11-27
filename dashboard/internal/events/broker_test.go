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

func TestBrokerDisconnectAll(t *testing.T) {
	broker := NewBroker()
	var counts []int64
	broker.SetOnCountChange(func(n int64) {
		counts = append(counts, n)
	})
	srv := httptest.NewServer(broker)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		if scanner.Text() == "" {
			break
		}
	}
	if broker.SubscriberCount() != 1 {
		t.Fatalf("expected SubscriberCount=1, got %d", broker.SubscriberCount())
	}

	done := make(chan struct{})
	go func() {
		for scanner.Scan() {
		}
		close(done)
	}()

	broker.DisconnectAll()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected SSE stream to close after DisconnectAll")
	}

	if broker.SubscriberCount() != 0 {
		t.Fatalf("expected SubscriberCount=0 after DisconnectAll, got %d", broker.SubscriberCount())
	}
	// Calling DisconnectAll again when empty is a safe no-op
	broker.DisconnectAll()
	if len(counts) < 2 || counts[len(counts)-1] != 0 {
		t.Fatalf("unexpected count callbacks: %v", counts)
	}
}

type blockingFlusherRecorder struct {
	*httptest.ResponseRecorder
	connected   chan struct{}
	releaseGate chan struct{}
	once        bool
}

func (r *blockingFlusherRecorder) Flush() {
	if !r.once {
		r.once = true
		close(r.connected)
		<-r.releaseGate
	}
}

func TestBrokerDisconnectAllDropsBufferedFramesImmediately(t *testing.T) {
	broker := NewBroker()
	rec := &blockingFlusherRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		connected:        make(chan struct{}),
		releaseGate:      make(chan struct{}),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		broker.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/events", nil))
	}()

	<-rec.connected
	for i := 0; i < 10; i++ {
		broker.Publish("sensitive.pii", map[string]int{"seq": i})
	}
	broker.DisconnectAll()
	close(rec.releaseGate)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeHTTP did not exit promptly after DisconnectAll")
	}
	if strings.Contains(rec.Body.String(), "sensitive.pii") {
		t.Fatalf("revoked SSE subscriber drained queued frames after DisconnectAll: %q", rec.Body.String())
	}
}
