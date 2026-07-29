package users

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"testidp/internal/storage"
)

// Store owns the durable users file and its current immutable snapshot.
type Store struct {
	path            string
	registryPath    string
	transactionPath string
	report          func(Diagnostic)
	mu              sync.Mutex
	snap            atomic.Pointer[Snapshot]
	registry        *nameIDRegistry
}

// Open loads a users store, creating a canonical empty file when absent.
func Open(
	path string,
	registryPath string,
	transactionPath string,
	report func(Diagnostic),
) (*Store, error) {
	if report == nil {
		report = func(Diagnostic) {}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create users directory: %w", err)
	}
	if err := recoverNameIDTransaction(path, registryPath, transactionPath); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		empty, snapshotErr := NewSnapshot(nil, nil, nil)
		if snapshotErr != nil {
			return nil, snapshotErr
		}
		if writeErr := storage.WriteAtomic(path, 0o600, func(writer io.Writer) error {
			return Write(writer, empty)
		}); writeErr != nil {
			return nil, fmt.Errorf("create users file: %w", writeErr)
		}
	} else if err != nil {
		return nil, fmt.Errorf("stat users file: %w", err)
	}

	_, registryStatErr := os.Stat(registryPath)
	registryMissing := errors.Is(registryStatErr, os.ErrNotExist)
	if registryStatErr != nil && !registryMissing {
		return nil, fmt.Errorf("stat persistent NameID registry: %w", registryStatErr)
	}
	registry, err := readNameIDRegistry(registryPath)
	if err != nil {
		return nil, err
	}
	store := &Store{
		path: path, registryPath: registryPath, transactionPath: transactionPath,
		report: report, registry: registry,
	}
	snapshot, diagnostics, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	if unusableSnapshot(snapshot, diagnostics) {
		return nil, fmt.Errorf("users file contains no usable records")
	}
	for _, diagnostic := range diagnostics {
		report(diagnostic)
	}
	if registryMissing {
		for _, username := range snapshot.UserOrder {
			user := snapshot.Users[username]
			registry.Active[user.NameIdentifier] = username
		}
		if err := writeNameIDRegistry(registryPath, registry); err != nil {
			return nil, err
		}
	} else {
		reconciled, nextRegistry, registryDiagnostics, reconcileErr :=
			reconcileNameIDs(nil, snapshot, registry, time.Now().UTC())
		for _, diagnostic := range registryDiagnostics {
			report(diagnostic)
		}
		if reconcileErr != nil {
			return nil, reconcileErr
		}
		if unusableSnapshot(reconciled, registryDiagnostics) {
			return nil, fmt.Errorf("users file contains no usable records")
		}
		if !reflect.DeepEqual(registry, nextRegistry) {
			if err := writeNameIDRegistry(registryPath, nextRegistry); err != nil {
				return nil, err
			}
		}
		snapshot = reconciled
		store.registry = nextRegistry
	}
	store.snap.Store(snapshot)
	return store, nil
}

// Snapshot returns the current immutable snapshot.
func (s *Store) Snapshot() *Snapshot {
	return s.snap.Load()
}

// Authenticate validates one selected identity field and plaintext test password.
func (s *Store) Authenticate(identifier, password, field string) (*User, bool) {
	snapshot := s.Snapshot()
	if snapshot == nil || identifier == "" {
		return nil, false
	}
	var (
		user   User
		exists bool
	)
	for _, username := range snapshot.UserOrder {
		candidate := snapshot.Users[username]
		value, valid := loginValue(candidate, field)
		if !valid {
			return nil, false
		}
		if value == identifier {
			user = candidate
			exists = true
			break
		}
	}
	expected := user.Password
	if !exists {
		expected = "\x00missing-user-password\x00"
	}
	matches := subtle.ConstantTimeCompare([]byte(expected), []byte(password)) == 1
	if !exists || !matches {
		return nil, false
	}
	copy := cloneUser(user)
	return &copy, true
}

func loginValue(user User, field string) (string, bool) {
	switch field {
	case "nameIdentifier":
		return user.NameIdentifier, true
	case "username":
		return user.Username, true
	case "email":
		return user.Email, true
	case "upn":
		return user.UPN, true
	default:
		return "", false
	}
}

// Reload parses the file and swaps the live snapshot only when usable.
func (s *Store) Reload() ([]Diagnostic, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.recoverPendingLocked(); err != nil {
		return nil, err
	}
	snapshot, diagnostics, err := loadFile(s.path)
	if err != nil {
		return diagnostics, err
	}
	reconciled, nextRegistry, registryDiagnostics, err := reconcileNameIDs(
		s.Snapshot(), snapshot, s.registry, time.Now().UTC(),
	)
	diagnostics = append(diagnostics, registryDiagnostics...)
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	if err != nil {
		return diagnostics, err
	}
	if unusableSnapshot(reconciled, diagnostics) {
		return diagnostics, fmt.Errorf("users reload contains no usable records")
	}
	if !reflect.DeepEqual(s.registry, nextRegistry) {
		if err := writeNameIDRegistry(s.registryPath, nextRegistry); err != nil {
			return diagnostics, err
		}
	}
	s.registry = nextRegistry
	s.snap.Store(reconciled)
	return diagnostics, nil
}

// Replace validates, writes, and publishes a complete proposed snapshot.
func (s *Store) Replace(next *Snapshot) error {
	validated, err := validatedClone(next)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.recoverPendingLocked(); err != nil {
		return err
	}
	nextRegistry, err := planNameIDTransition(
		s.Snapshot(), validated, s.registry, time.Now().UTC(),
	)
	if err != nil {
		return err
	}
	var usersBody bytes.Buffer
	if err := Write(&usersBody, validated); err != nil {
		return err
	}
	registryBody, err := encodeNameIDRegistry(nextRegistry)
	if err != nil {
		return err
	}
	if err := commitUsersAndRegistry(
		s.path, s.registryPath, s.transactionPath,
		usersBody.Bytes(), registryBody,
	); err != nil {
		return err
	}
	s.registry = nextRegistry
	s.snap.Store(validated)
	return nil
}

// ClearRetiredNameIDs forgets only retired identifiers, preserving active owners.
func (s *Store) ClearRetiredNameIDs() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.recoverPendingLocked(); err != nil {
		return 0, err
	}
	next := newNameIDRegistry()
	for _, username := range s.Snapshot().UserOrder {
		user := s.Snapshot().Users[username]
		next.Active[user.NameIdentifier] = username
	}
	cleared := len(s.registry.Retired)
	if err := writeNameIDRegistry(s.registryPath, next); err != nil {
		return 0, err
	}
	s.registry = next
	return cleared, nil
}

func (s *Store) recoverPendingLocked() error {
	if _, err := os.Stat(s.transactionPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("stat persistent NameID transaction: %w", err)
	}
	if err := recoverNameIDTransaction(
		s.path, s.registryPath, s.transactionPath,
	); err != nil {
		return err
	}
	snapshot, diagnostics, err := loadFile(s.path)
	if err != nil {
		return err
	}
	if unusableSnapshot(snapshot, diagnostics) {
		return fmt.Errorf("recovered users file contains no usable records")
	}
	registry, err := readNameIDRegistry(s.registryPath)
	if err != nil {
		return err
	}
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	s.registry = registry
	s.snap.Store(snapshot)
	return nil
}

func planNameIDTransition(
	current *Snapshot,
	next *Snapshot,
	registry *nameIDRegistry,
	now time.Time,
) (*nameIDRegistry, error) {
	proposed := registry.clone()
	nextByIdentifier := make(map[string]string, len(next.Users))
	for _, username := range next.UserOrder {
		user := next.Users[username]
		nextByIdentifier[user.NameIdentifier] = username
	}
	for identifier, owner := range proposed.Active {
		nextOwner, stillActive := nextByIdentifier[identifier]
		if stillActive {
			if nextOwner == owner {
				continue
			}
			if _, oldOwnerStillExists := next.Users[owner]; oldOwnerStillExists {
				return nil, fmt.Errorf(
					"name identifier %q is already owned by %q",
					identifier, owner,
				)
			}
			proposed.Active[identifier] = nextOwner
			continue
		}
		delete(proposed.Active, identifier)
		proposed.Retired[identifier] = now.UTC()
	}
	for identifier, username := range nextByIdentifier {
		if owner, active := proposed.Active[identifier]; active {
			if owner != username {
				return nil, fmt.Errorf(
					"name identifier %q is already owned by %q",
					identifier, owner,
				)
			}
			continue
		}
		if _, retired := proposed.Retired[identifier]; retired {
			return nil, fmt.Errorf("name identifier %q is retired", identifier)
		}
		proposed.Active[identifier] = username
	}
	return proposed, nil
}

func reconcileNameIDs(
	_ *Snapshot,
	parsed *Snapshot,
	registry *nameIDRegistry,
	now time.Time,
) (*Snapshot, *nameIDRegistry, []Diagnostic, error) {
	nextRegistry := registry.clone()
	kept := make([]User, 0, len(parsed.Users))
	keptIdentifiers := make(map[string]struct{}, len(parsed.Users))
	parsedIdentifiers := make(map[string]struct{}, len(parsed.Users))
	var diagnostics []Diagnostic
	for _, username := range parsed.UserOrder {
		user := parsed.Users[username]
		parsedIdentifiers[user.NameIdentifier] = struct{}{}
		switch owner, active := registry.Active[user.NameIdentifier]; {
		case active && owner != username:
			diagnostics = append(diagnostics, Diagnostic{
				Section: "persistent-nameids", Entry: username,
				Err: fmt.Errorf(
					"name identifier %q is reserved for %q",
					user.NameIdentifier, owner,
				),
			})
			continue
		case !active:
			if _, retired := registry.Retired[user.NameIdentifier]; retired {
				diagnostics = append(diagnostics, Diagnostic{
					Section: "persistent-nameids", Entry: username,
					Err: fmt.Errorf(
						"name identifier %q is retired",
						user.NameIdentifier,
					),
				})
				continue
			}
		}
		kept = append(kept, user)
		keptIdentifiers[user.NameIdentifier] = struct{}{}
		nextRegistry.Active[user.NameIdentifier] = username
	}
	for identifier := range registry.Active {
		if _, kept := keptIdentifiers[identifier]; kept {
			continue
		}
		if _, conflictingRecord := parsedIdentifiers[identifier]; conflictingRecord {
			continue
		}
		delete(nextRegistry.Active, identifier)
		nextRegistry.Retired[identifier] = now.UTC()
	}
	snapshot, err := NewSnapshot(parsed.Claims, parsed.Groups, kept)
	if err != nil {
		return nil, nil, diagnostics, err
	}
	return snapshot, nextRegistry, diagnostics, nil
}

// ValidateSnapshot verifies that a proposed snapshot is internally consistent.
func ValidateSnapshot(snapshot *Snapshot) error {
	_, err := validatedClone(snapshot)
	return err
}

func loadFile(path string) (*Snapshot, []Diagnostic, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open users file: %w", err)
	}
	defer file.Close()
	snapshot, diagnostics, err := Parse(file)
	if err != nil {
		return nil, diagnostics, fmt.Errorf("parse users file: %w", err)
	}
	return snapshot, diagnostics, nil
}

func validatedClone(snapshot *Snapshot) (*Snapshot, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	userList, err := orderedUsers(snapshot)
	if err != nil {
		return nil, err
	}
	validated, err := NewSnapshot(snapshot.Claims, snapshot.Groups, userList)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(snapshot.ClaimOrder, validated.ClaimOrder) {
		return nil, fmt.Errorf("claim order does not match claims")
	}
	if !reflect.DeepEqual(snapshot.UserOrder, validated.UserOrder) {
		return nil, fmt.Errorf("user order does not match users")
	}
	return validated, nil
}

func unusableSnapshot(snapshot *Snapshot, diagnostics []Diagnostic) bool {
	return len(diagnostics) > 0 &&
		len(snapshot.Claims) == 0 &&
		len(snapshot.Groups) == 0 &&
		len(snapshot.Users) == 0
}
