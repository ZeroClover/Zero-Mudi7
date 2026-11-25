package events

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Event represents a server-sent event pushed to connected browser clients.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// Broker manages active SSE subscribers and non-blocking event fan-out.
type Broker struct {
	mu          sync.RWMutex
	subscribers map[chan []byte]struct{}
	count       atomic.Int64
	onCount     func(int64)
}

// NewBroker creates an SSE Broker.
func NewBroker() *Broker {
	return &Broker{
		subscribers: make(map[chan []byte]struct{}),
	}
}

// SetOnCountChange registers a callback notified whenever subscriber count changes.
func (b *Broker) SetOnCountChange(fn func(int64)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onCount = fn
}

// SubscriberCount returns the number of active SSE clients.
func (b *Broker) SubscriberCount() int64 {
	return b.count.Load()
}

// Subscribe registers a new client channel and returns an unsubscribe cleanup function.
func (b *Broker) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 64)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	newCount := b.count.Add(1)
	cb := b.onCount
	b.mu.Unlock()
	if cb != nil {
		cb(newCount)
	}

	cleanup := func() {
		b.mu.Lock()
		if _, ok := b.subscribers[ch]; ok {
			delete(b.subscribers, ch)
			close(ch)
			newCount := b.count.Add(-1)
			cb := b.onCount
			b.mu.Unlock()
			if cb != nil {
				cb(newCount)
			}
			return
		}
		b.mu.Unlock()
	}
	return ch, cleanup
}

// Publish broadcasts an event to all active subscribers without blocking on slow clients.
func (b *Broker) Publish(eventType string, data any) {
	payload, err := json.Marshal(data)
	if err != nil {
		return
	}
	frame := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", eventType, payload))

	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subscribers {
		select {
		case ch <- frame:
		default:
		}
	}
}

// ServeHTTP streams SSE events to an authenticated browser client.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsubscribe := b.Subscribe()
	defer unsubscribe()

	_, _ = w.Write([]byte("event: connected\ndata: {}\n\n"))
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
