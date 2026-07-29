// Package activity provides process-local dashboard authentication metrics.
package activity

import (
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxEvents          = 10
	maxEventFieldRunes = 256
)

type Kind string

const (
	LoginSucceeded                Kind = "login_succeeded"
	LoginFailed                   Kind = "login_failed"
	SPRequestReceived             Kind = "sp_request_received"
	SPValidated                   Kind = "sp_validated"
	SessionReused                 Kind = "session_reused"
	SAMLHandoff                   Kind = "saml_handoff"
	SAMLFailed                    Kind = "saml_failed"
	AuthnRequestSignatureAssessed Kind = "authn_request_signature_assessed"
)

type Event struct {
	At         time.Time `json:"at"`
	Kind       Kind      `json:"kind"`
	Username   string    `json:"username,omitempty"`
	SPName     string    `json:"sp_name,omitempty"`
	SPEntityID string    `json:"sp_entity_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Summary    string    `json:"summary"`
}

type Counters struct {
	SuccessfulLogins         uint64 `json:"successful_logins"`
	FailedLogins             uint64 `json:"failed_logins"`
	SessionReuses            uint64 `json:"session_reuses"`
	SPRequestsReceived       uint64 `json:"sp_requests_received"`
	SPRequestsValidated      uint64 `json:"sp_requests_validated"`
	SAMLHandoffs             uint64 `json:"saml_handoffs"`
	SAMLFailures             uint64 `json:"saml_failures"`
	ValidRequestSignatures   uint64 `json:"valid_request_signatures"`
	InvalidRequestSignatures uint64 `json:"invalid_request_signatures"`
	UnsignedRequests         uint64 `json:"unsigned_requests"`
}

type Snapshot struct {
	Counters    Counters `json:"counters"`
	UniqueUsers int      `json:"unique_users"`
	UniqueSPs   int      `json:"unique_sps"`
	Events      []Event  `json:"events"`
}

type Hub struct {
	mu          sync.RWMutex
	clock       func() time.Time
	counters    Counters
	users       map[string]struct{}
	sps         map[string]struct{}
	events      []Event
	subscribers map[chan struct{}]struct{}
}

func New(clock func() time.Time) *Hub {
	if clock == nil {
		clock = time.Now
	}
	return &Hub{
		clock:       clock,
		users:       make(map[string]struct{}),
		sps:         make(map[string]struct{}),
		subscribers: make(map[chan struct{}]struct{}),
	}
}

func (h *Hub) Record(event Event) {
	event = sanitizeEvent(event)
	canonicalUsername := event.Username
	canonicalSPEntityID := event.SPEntityID
	event = boundEvent(event)
	h.mu.Lock()
	event.At = h.clock().UTC()
	switch event.Kind {
	case LoginSucceeded:
		h.counters.SuccessfulLogins++
		if canonicalUsername != "" {
			h.users[canonicalUsername] = struct{}{}
		}
	case LoginFailed:
		h.counters.FailedLogins++
	case SessionReused:
		h.counters.SessionReuses++
	case SPRequestReceived:
		h.counters.SPRequestsReceived++
	case SPValidated:
		h.counters.SPRequestsValidated++
		if canonicalSPEntityID != "" {
			h.sps[canonicalSPEntityID] = struct{}{}
		}
	case SAMLHandoff:
		h.counters.SAMLHandoffs++
	case SAMLFailed:
		h.counters.SAMLFailures++
	case AuthnRequestSignatureAssessed:
		switch event.Detail {
		case "valid":
			h.counters.ValidRequestSignatures++
		case "invalid":
			h.counters.InvalidRequestSignatures++
		case "unsigned":
			h.counters.UnsignedRequests++
		}
	}
	if event.Summary != "" {
		h.events = append([]Event{event}, h.events...)
		if len(h.events) > maxEvents {
			h.events = h.events[:maxEvents]
		}
	}
	for subscriber := range h.subscribers {
		select {
		case subscriber <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}

func sanitizeEvent(event Event) Event {
	event.Username = sanitizeScalar(event.Username)
	event.SPName = sanitizeScalar(event.SPName)
	event.SPEntityID = sanitizeScalar(event.SPEntityID)
	event.Detail = sanitizeScalar(event.Detail)
	event.Summary = sanitizeScalar(event.Summary)
	return event
}

func boundEvent(event Event) Event {
	event.Username = boundScalar(event.Username)
	event.SPName = boundScalar(event.SPName)
	event.SPEntityID = boundScalar(event.SPEntityID)
	event.Detail = boundScalar(event.Detail)
	event.Summary = boundScalar(event.Summary)
	return event
}

func boundScalar(value string) string {
	runes := 0
	for index := range value {
		if runes == maxEventFieldRunes {
			return value[:index]
		}
		runes++
	}
	return value
}

func sanitizeScalar(value string) string {
	withoutControls := strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, value)
	return strings.Join(strings.Fields(withoutControls), " ")
}

func (h *Hub) Snapshot() Snapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return Snapshot{
		Counters:    h.counters,
		UniqueUsers: len(h.users),
		UniqueSPs:   len(h.sps),
		Events:      append([]Event{}, h.events...),
	}
}

type Subscription struct {
	hub    *Hub
	events chan struct{}
	once   sync.Once
}

func (h *Hub) Subscribe() *Subscription {
	events := make(chan struct{}, 1)
	h.mu.Lock()
	h.subscribers[events] = struct{}{}
	h.mu.Unlock()
	return &Subscription{hub: h, events: events}
}

func (s *Subscription) Events() <-chan struct{} {
	return s.events
}

func (s *Subscription) Close() {
	s.once.Do(func() {
		s.hub.mu.Lock()
		delete(s.hub.subscribers, s.events)
		close(s.events)
		s.hub.mu.Unlock()
	})
}
