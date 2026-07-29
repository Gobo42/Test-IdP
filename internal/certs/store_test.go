package certs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"testidp/internal/storage"
)

func TestOpenGeneratesOnlyWhenBothActiveFilesAreAbsent(t *testing.T) {
	layout := testLayout(t)
	store, err := Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	pair := store.Active()
	if pair.Certificate == nil || pair.Signer == nil {
		t.Fatal("missing generated pair")
	}
	if _, err := os.Stat(layout.ActiveCertificate()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(layout.ActiveKey()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{layout.ActiveCertificate(), layout.ActiveKey()} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
	}
}

func TestOpenRejectsIncompleteActivePair(t *testing.T) {
	layout := testLayout(t)
	if err := os.WriteFile(layout.ActiveCertificate(), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(layout, t.Logf); err == nil || !strings.Contains(err.Error(), "both exist") {
		t.Fatalf("error=%v", err)
	}
	body, err := os.ReadFile(layout.ActiveCertificate())
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "partial" {
		t.Fatal("incomplete file was overwritten")
	}
}

func TestRotateThenRestoreArchivesCurrentPair(t *testing.T) {
	store := openTestStore(t)
	first := store.Active().Fingerprint

	second, err := store.Rotate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if second.Fingerprint == first {
		t.Fatal("rotation retained fingerprint")
	}
	archives, err := store.Archives()
	if err != nil {
		t.Fatal(err)
	}
	firstArchive := archiveWithFingerprint(t, archives, first)

	restored, err := store.Restore(context.Background(), firstArchive.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Fingerprint != first {
		t.Fatalf("restored %s, want %s", restored.Fingerprint, first)
	}
	if !archiveListContains(t, store, second.Fingerprint) {
		t.Fatal("restore did not archive displaced active pair")
	}
}

func TestRestoreRejectsPathShapedArchiveID(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.Restore(context.Background(), "../idp"); err == nil {
		t.Fatal("path-shaped archive ID accepted")
	}
}

func TestRotateFailureRestoresOriginalPair(t *testing.T) {
	store := openTestStore(t)
	original := store.Active().Fingerprint
	realRename := store.rename
	call := 0
	store.rename = func(oldPath, newPath string) error {
		call++
		if call == 4 {
			return errors.New("injected activation failure")
		}
		return realRename(oldPath, newPath)
	}

	if _, err := store.Rotate(context.Background()); err == nil {
		t.Fatal("expected rotation failure")
	}
	reloaded, err := loadPair(store.layout.ActiveCertificate(), store.layout.ActiveKey())
	if err != nil {
		t.Fatalf("original pair was not restored: %v", err)
	}
	if reloaded.Fingerprint != original || store.Active().Fingerprint != original {
		t.Fatalf("active pair changed: disk=%s memory=%s want=%s",
			reloaded.Fingerprint, store.Active().Fingerprint, original)
	}
}

func testLayout(t *testing.T) storage.Layout {
	t.Helper()
	layout := storage.NewLayout(filepath.Join(t.TempDir(), "config.toml"))
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	return layout
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(testLayout(t), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func archiveWithFingerprint(t *testing.T, archives []Archive, fingerprint string) Archive {
	t.Helper()
	for _, archive := range archives {
		if archive.Fingerprint == fingerprint {
			return archive
		}
	}
	t.Fatalf("archive %s not found in %#v", fingerprint, archives)
	return Archive{}
}

func archiveListContains(t *testing.T, store *Store, fingerprint string) bool {
	t.Helper()
	archives, err := store.Archives()
	if err != nil {
		t.Fatal(err)
	}
	for _, archive := range archives {
		if archive.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}
