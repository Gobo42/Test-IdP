package config

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"testidp/internal/storage"
)

// Store owns the durable process configuration and its current runtime snapshot.
type Store struct {
	path     string
	mu       sync.Mutex
	snapshot atomic.Pointer[Config]
}

// Open loads one file-backed configuration store.
func Open(path string) (*Store, error) {
	loaded, err := Load(path)
	if err != nil {
		return nil, err
	}
	store := &Store{path: path}
	published := cloneConfig(loaded)
	store.snapshot.Store(&published)
	return store, nil
}

// Snapshot returns a deep copy of the current runtime configuration.
func (s *Store) Snapshot() Config {
	return cloneConfig(*s.snapshot.Load())
}

// UpdateLoginField parses the current file, atomically writes the change, then publishes it.
func (s *Store) UpdateLoginField(field string) error {
	if !ValidLoginField(field) {
		return fmt.Errorf("invalid login field %q", field)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	next, err := Load(s.path)
	if err != nil {
		return err
	}
	next.LoginField = field
	if err := storage.WriteAtomic(s.path, 0o600, func(writer io.Writer) error {
		return encode(writer, next)
	}); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	published := cloneConfig(next)
	s.snapshot.Store(&published)
	return nil
}

func cloneConfig(value Config) Config {
	if value.PublicBaseURL != nil {
		copiedURL := *value.PublicBaseURL
		value.PublicBaseURL = &copiedURL
	}
	return value
}
