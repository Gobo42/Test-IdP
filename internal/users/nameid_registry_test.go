package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNameIDRegistryRoundTripIsDeterministicAndOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistent-nameids.toml")
	registry := newNameIDRegistry()
	registry.Active["urn:test:z"] = "zoe"
	registry.Active["urn:test:a"] = "alice"
	registry.Retired["urn:test:retired"] = time.Date(
		2026, time.July, 29, 12, 30, 0, 0, time.FixedZone("offset", -7*60*60),
	)

	if err := writeNameIDRegistry(path, registry); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(string(first), `identifier = "urn:test:a"`) >
		strings.Index(string(first), `identifier = "urn:test:z"`) {
		t.Fatalf("active identifiers are not sorted:\n%s", first)
	}
	if !strings.Contains(string(first), "2026-07-29T19:30:00Z") {
		t.Fatalf("retirement time is not UTC:\n%s", first)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o want 600", info.Mode().Perm())
	}

	loaded, err := readNameIDRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Active["urn:test:a"] != "alice" ||
		!loaded.Retired["urn:test:retired"].Equal(
			time.Date(2026, time.July, 29, 19, 30, 0, 0, time.UTC),
		) {
		t.Fatalf("loaded registry=%#v", loaded)
	}
	if err := writeNameIDRegistry(path, loaded); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("registry encoding changed:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestMissingNameIDRegistryLoadsEmpty(t *testing.T) {
	registry, err := readNameIDRegistry(filepath.Join(t.TempDir(), "missing.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if registry.Version != nameIDRegistryVersion ||
		len(registry.Active) != 0 || len(registry.Retired) != 0 {
		t.Fatalf("registry=%#v", registry)
	}
}
