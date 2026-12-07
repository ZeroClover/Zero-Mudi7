package events

import (
	"encoding/json"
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
	subscribers map[chan []byte]chan struct{}
	count       atomic.Int64
	onCount     func(int64)
	authCheck   func(*http.Request) bool
}

// NewBroker creates an SSE Broker.
func NewBroker() *Broker {
	return &Broker{
		subscribers: make(map[chan []byte]chan struct{}),
	}
}

// SetOnCountChange registers a callback notified whenever subscriber count changes.
func (b *Broker) SetOnCountChange(fn func(int64)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onCount = fn
}

// SetAuthCheck registers an optional request authenticator invoked after Subscribe()
// and before streaming begins, closing any race between middleware authentication
// and a concurrent session-epoch revocation + DisconnectAll().
func (b *Broker) SetAuthCheck(fn func(*http.Request) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.authCheck = fn
}

// SubscriberCount returns the number of active SSE clients.
func (b *Broker) SubscriberCount() int64 {
	return b.count.Load()
}

// Subscribe registers a new client channel and returns an unsubscribe cleanup function.
func (b *Broker) Subscribe() (<-chan []byte, func()) {
	ch, _, cleanup := b.subscribeWithRevoke()
	return ch, cleanup
}

func (b *Broker) subscribeWithRevoke() (<-chan []byte, <-chan struct{}, func()) {
	ch := make(chan []byte, 64)
	revoked := make(chan struct{})
	b.mu.Lock()
	b.subscribers[ch] = revoked
	newCount := b.count.Add(1)
	cb := b.onCount
	b.mu.Unlock()
	if cb != nil {
		cb(newCount)
	}

	cleanup := func() {
		b.mu.Lock()
		if rev, ok := b.subscribers[ch]; ok {
			delete(b.subscribers, ch)
			close(rev)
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
	return ch, revoked, cleanup
}

// DisconnectAll immediately revokes and closes all active SSE subscriber streams
// without draining buffered frames.
func (b *Broker) DisconnectAll() {
	b.mu.Lock()
	removed := int64(len(b.subscribers))
	if removed == 0 {
		b.mu.Unlock()
		return
	}
	for ch, rev := range b.subscribers {
		delete(b.subscribers, ch)
		close(rev)
		close(ch)
	}
	newCount := b.count.Add(-removed)
	cb := b.onCount
	b.mu.Unlock()
	if cb != nil {
		cb(newCount)
	}
}

// Publish broadcasts an event to all active subscribers without blocking on slow clients.
func (b *Broker) Publish(eventType string, data any) {
	if b.count.Load() == 0 {
		return
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return
	}
	frame := make([]byte, 0, len(eventType)+len(payload)+16)
	frame = append(frame, "event: "...)
	frame = append(frame, eventType...)
	frame = append(frame, "\ndata: "...)
	frame = append(frame, payload...)
	frame = append(frame, "\n\n"...)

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

	ch, revoked, unsubscribe := b.subscribeWithRevoke()
	defer unsubscribe()

	b.mu.RLock()
	authCheck := b.authCheck
	b.mu.RUnlock()
	if authCheck != nil && !authCheck(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	select {
	case <-revoked:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return
	default:
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	_, _ = w.Write([]byte("event: connected\ndata: {}\n\n"))
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-revoked:
			return
		default:
		}
		select {
		case <-r.Context().Done():
			return
		case <-revoked:
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			select {
			case <-revoked:
				return
			default:
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			select {
			case <-revoked:
				return
			default:
			}
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
