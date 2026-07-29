package sessions

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Session is one process-local authenticated browser session.
type Session struct {
	ID        string
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Store owns session records and the signed session cookie.
type Store struct {
	mu         sync.RWMutex
	sessions   map[string]Session
	cookieName string
	ttl        time.Duration
	macKey     []byte
	now        func() time.Time
}

// New creates an empty process-local session store.
func New(cookieName string, ttl time.Duration, key []byte) (*Store, error) {
	if strings.TrimSpace(cookieName) == "" {
		return nil, fmt.Errorf("cookie name is required")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("session TTL must be positive")
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("session MAC key must be at least 32 bytes")
	}
	return &Store{
		sessions:   make(map[string]Session),
		cookieName: cookieName,
		ttl:        ttl,
		macKey:     append([]byte(nil), key...),
		now:        time.Now,
	}, nil
}

// Create establishes a new session and writes its signed opaque cookie.
func (s *Store) Create(response http.ResponseWriter, username string) (*Session, error) {
	randomID := make([]byte, 32)
	if _, err := rand.Read(randomID); err != nil {
		return nil, fmt.Errorf("generate session ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(randomID)
	now := s.now().UTC()
	session := Session{
		ID: id, Username: username, CreatedAt: now, ExpiresAt: now.Add(s.ttl),
	}
	s.mu.Lock()
	s.sessions[id] = session
	s.mu.Unlock()
	http.SetCookie(response, s.cookie(s.signedValue(id), session.ExpiresAt, 0))
	copy := session
	return &copy, nil
}

// Get returns a current session when the cookie signature and record are valid.
func (s *Store) Get(request *http.Request) (*Session, bool) {
	cookie, err := request.Cookie(s.cookieName)
	if err != nil {
		return nil, false
	}
	id, ok := s.verify(cookie.Value)
	if !ok {
		return nil, false
	}
	s.mu.RLock()
	session, exists := s.sessions[id]
	s.mu.RUnlock()
	if !exists {
		return nil, false
	}
	if !s.now().Before(session.ExpiresAt) {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		return nil, false
	}
	copy := session
	return &copy, true
}

// Delete removes the server record and expires the browser cookie.
func (s *Store) Delete(response http.ResponseWriter, request *http.Request) {
	if cookie, err := request.Cookie(s.cookieName); err == nil {
		if id, ok := s.verify(cookie.Value); ok {
			s.mu.Lock()
			delete(s.sessions, id)
			s.mu.Unlock()
		}
	}
	http.SetCookie(response, s.cookie("", time.Unix(1, 0), -1))
}

// Count returns the current number of non-expired records.
func (s *Store) Count() int {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
	return len(s.sessions)
}

func (s *Store) signedValue(id string) string {
	mac := hmac.New(sha256.New, s.macKey)
	_, _ = mac.Write([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Store) verify(value string) (string, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, s.macKey)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return "", false
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || len(decoded) != 32 {
		return "", false
	}
	return parts[0], true
}

func (s *Store) cookie(value string, expires time.Time, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: s.cookieName, Value: value, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: false, Expires: expires, MaxAge: maxAge,
	}
}
