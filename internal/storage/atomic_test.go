package storage_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"testidp/internal/storage"
)

func TestWriteAtomicPreservesOldFileOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("write failed")

	err := storage.WriteAtomic(path, 0o600, func(w io.Writer) error {
		_, _ = io.WriteString(w, "new")
		return wantErr
	})

	if !errors.Is(err, wantErr) {
		t.Fatalf("got %v, want %v", err, wantErr)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("destination changed to %q", got)
	}
}

func TestWriteAtomicReplacesFileAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.txt")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := storage.WriteAtomic(path, 0o600, func(w io.Writer) error {
		_, err := io.WriteString(w, "new")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("contents = %q", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
}

func TestNewLayoutResolvesPathsFromConfigDirectory(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "etc", "config.toml")
	layout := storage.NewLayout(configPath)
	wantRoot := filepath.Join(filepath.Dir(configPath), "data")
	if layout.Root != wantRoot {
		t.Fatalf("root = %q, want %q", layout.Root, wantRoot)
	}
	if layout.ActiveCertificate() != filepath.Join(wantRoot, "certificates", "idp.crt") {
		t.Fatalf("certificate path = %q", layout.ActiveCertificate())
	}
	if layout.ActiveKey() != filepath.Join(wantRoot, "certificates", "idp.key") {
		t.Fatalf("key path = %q", layout.ActiveKey())
	}
	if layout.PersistentNameIDs != filepath.Join(wantRoot, "persistent-nameids.toml") {
		t.Fatalf("persistent NameIDs = %q", layout.PersistentNameIDs)
	}
	if layout.NameIDTransaction != filepath.Join(wantRoot, ".persistent-nameid-transaction.toml") {
		t.Fatalf("NameID transaction = %q", layout.NameIDTransaction)
	}
}
