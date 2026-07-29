package logging

import "sync"

type hub struct {
	mu          sync.Mutex
	nextID      uint64
	subscribers map[Stream]map[uint64]chan string
}

func newHub() *hub {
	return &hub{subscribers: make(map[Stream]map[uint64]chan string)}
}

// Subscription is a bounded live stream of persisted log lines.
type Subscription struct {
	hub    *hub
	stream Stream
	id     uint64
	events <-chan string
	once   sync.Once
}

// Events returns the subscription event channel.
func (s *Subscription) Events() <-chan string {
	return s.events
}

// Close releases this subscription.
func (s *Subscription) Close() {
	if s == nil || s.hub == nil {
		return
	}
	s.once.Do(func() {
		s.hub.unsubscribe(s.stream, s.id)
	})
}

func (h *hub) subscribe(stream Stream, capacity int) *Subscription {
	if capacity < 1 {
		capacity = 1
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	channel := make(chan string, capacity)
	if h.subscribers[stream] == nil {
		h.subscribers[stream] = make(map[uint64]chan string)
	}
	h.subscribers[stream][h.nextID] = channel
	return &Subscription{
		hub: h, stream: stream, id: h.nextID, events: channel,
	}
}

func (h *hub) unsubscribe(stream Stream, id uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	streamSubscribers := h.subscribers[stream]
	channel, exists := streamSubscribers[id]
	if !exists {
		return
	}
	delete(streamSubscribers, id)
	close(channel)
}

func (h *hub) publish(stream Stream, line string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, channel := range h.subscribers[stream] {
		select {
		case channel <- line:
		default:
			delete(h.subscribers[stream], id)
			close(channel)
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for stream, streamSubscribers := range h.subscribers {
		for id, channel := range streamSubscribers {
			delete(streamSubscribers, id)
			close(channel)
		}
		delete(h.subscribers, stream)
	}
}
