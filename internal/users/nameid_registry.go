package users

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/pelletier/go-toml/v2"

	"testidp/internal/storage"
)

const nameIDRegistryVersion = 1

type nameIDRegistry struct {
	Version int
	Active  map[string]string
	Retired map[string]time.Time
}

type nameIDRegistryFile struct {
	Version int                     `toml:"version"`
	Active  []nameIDRegistryActive  `toml:"active"`
	Retired []nameIDRegistryRetired `toml:"retired"`
}

type nameIDRegistryActive struct {
	Identifier string `toml:"identifier"`
	Username   string `toml:"username"`
}

type nameIDRegistryRetired struct {
	Identifier string    `toml:"identifier"`
	RetiredAt  time.Time `toml:"retired_at"`
}

func newNameIDRegistry() *nameIDRegistry {
	return &nameIDRegistry{
		Version: nameIDRegistryVersion,
		Active:  make(map[string]string),
		Retired: make(map[string]time.Time),
	}
}

func (r *nameIDRegistry) clone() *nameIDRegistry {
	copy := newNameIDRegistry()
	copy.Version = r.Version
	for identifier, username := range r.Active {
		copy.Active[identifier] = username
	}
	for identifier, retiredAt := range r.Retired {
		copy.Retired[identifier] = retiredAt
	}
	return copy
}

func readNameIDRegistry(path string) (*nameIDRegistry, error) {
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newNameIDRegistry(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read persistent NameID registry: %w", err)
	}
	var persisted nameIDRegistryFile
	if err := toml.Unmarshal(body, &persisted); err != nil {
		return nil, fmt.Errorf("parse persistent NameID registry: %w", err)
	}
	if persisted.Version != nameIDRegistryVersion {
		return nil, fmt.Errorf(
			"unsupported persistent NameID registry version %d", persisted.Version,
		)
	}
	registry := newNameIDRegistry()
	for _, entry := range persisted.Active {
		if entry.Identifier == "" || entry.Username == "" {
			return nil, fmt.Errorf("persistent NameID active entry is incomplete")
		}
		if _, exists := registry.Active[entry.Identifier]; exists {
			return nil, fmt.Errorf("duplicate active persistent NameID %q", entry.Identifier)
		}
		registry.Active[entry.Identifier] = entry.Username
	}
	for _, entry := range persisted.Retired {
		if entry.Identifier == "" || entry.RetiredAt.IsZero() {
			return nil, fmt.Errorf("persistent NameID retired entry is incomplete")
		}
		if _, active := registry.Active[entry.Identifier]; active {
			return nil, fmt.Errorf("persistent NameID %q is both active and retired", entry.Identifier)
		}
		if _, exists := registry.Retired[entry.Identifier]; exists {
			return nil, fmt.Errorf("duplicate retired persistent NameID %q", entry.Identifier)
		}
		registry.Retired[entry.Identifier] = entry.RetiredAt.UTC()
	}
	return registry, nil
}

func encodeNameIDRegistry(registry *nameIDRegistry) ([]byte, error) {
	if registry == nil {
		return nil, fmt.Errorf("persistent NameID registry is required")
	}
	persisted := nameIDRegistryFile{Version: nameIDRegistryVersion}
	for identifier, username := range registry.Active {
		persisted.Active = append(persisted.Active, nameIDRegistryActive{
			Identifier: identifier,
			Username:   username,
		})
	}
	for identifier, retiredAt := range registry.Retired {
		persisted.Retired = append(persisted.Retired, nameIDRegistryRetired{
			Identifier: identifier,
			RetiredAt:  retiredAt.UTC(),
		})
	}
	sort.Slice(persisted.Active, func(left, right int) bool {
		return persisted.Active[left].Identifier < persisted.Active[right].Identifier
	})
	sort.Slice(persisted.Retired, func(left, right int) bool {
		return persisted.Retired[left].Identifier < persisted.Retired[right].Identifier
	})
	body, err := toml.Marshal(persisted)
	if err != nil {
		return nil, fmt.Errorf("encode persistent NameID registry: %w", err)
	}
	return body, nil
}

func writeNameIDRegistry(path string, registry *nameIDRegistry) error {
	body, err := encodeNameIDRegistry(registry)
	if err != nil {
		return err
	}
	if err := storage.WriteAtomic(path, 0o600, func(writer io.Writer) error {
		_, writeErr := writer.Write(body)
		return writeErr
	}); err != nil {
		return fmt.Errorf("write persistent NameID registry: %w", err)
	}
	return nil
}
