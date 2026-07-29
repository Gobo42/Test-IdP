package sps

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRenameRollbackRestoresArtifactsAfterSecondMoveFailure(t *testing.T) {
	store, old, root := openRenameRollbackStore(t)
	beforeSnapshot := store.Snapshot()
	beforeFiles := whiteBoxFileSnapshot(t, root)
	realRename := store.renameOps.rename
	moves := 0
	store.renameOps.rename = func(oldPath, newPath string) error {
		moves++
		if moves == 2 {
			return errInjectedRename
		}
		return realRename(oldPath, newPath)
	}
	proposed := cloneSP(old)
	proposed.Name = "New Name"
	proposed.Slug = "new-name"

	if err := store.RenameReplace("old-name", proposed); !errors.Is(err, errInjectedRename) {
		t.Fatalf("RenameReplace error=%v", err)
	}
	assertWhiteBoxRenameUnchanged(t, store, root, beforeSnapshot, beforeFiles)
}

func TestRenameRollbackLeavesStateUnchangedWhenStagingFails(t *testing.T) {
	store, old, root := openRenameRollbackStore(t)
	beforeSnapshot := store.Snapshot()
	beforeFiles := whiteBoxFileSnapshot(t, root)
	store.renameOps.mkdirTemp = func(string, string) (string, error) {
		return "", errors.New("injected staging failure")
	}
	proposed := cloneSP(old)
	proposed.Name = "New Name"
	proposed.Slug = "new-name"
	if err := store.RenameReplace("old-name", proposed); err == nil ||
		err.Error() != "injected staging failure" {
		t.Fatalf("RenameReplace error=%v", err)
	}
	assertWhiteBoxRenameUnchanged(t, store, root, beforeSnapshot, beforeFiles)
}

func TestRenameRollbackRestoresArtifactsWhenDefinitionWriteFails(t *testing.T) {
	store, old, root := openRenameRollbackStore(t)
	beforeSnapshot := store.Snapshot()
	beforeFiles := whiteBoxFileSnapshot(t, root)
	store.renameOps.writeAtomic = func(string, os.FileMode, func(io.Writer) error) error {
		return errors.New("injected definition write failure")
	}
	proposed := cloneSP(old)
	proposed.Name = "New Name"
	proposed.Slug = "new-name"
	if err := store.RenameReplace("old-name", proposed); err == nil ||
		err.Error() != "injected definition write failure" {
		t.Fatalf("RenameReplace error=%v", err)
	}
	assertWhiteBoxRenameUnchanged(t, store, root, beforeSnapshot, beforeFiles)
}

func TestRenameRollbackRetainsRecoveryStageWhenReverseMoveFails(t *testing.T) {
	store, old, root := openRenameRollbackStore(t)
	beforeSnapshot := store.Snapshot()
	oldDefinition := filepath.Join(root, "data", "service-providers", "old-name.toml")
	beforeDefinition, err := os.ReadFile(oldDefinition)
	if err != nil {
		t.Fatal(err)
	}
	realMkdirTemp := store.renameOps.mkdirTemp
	var recoveryStage string
	store.renameOps.mkdirTemp = func(parent, pattern string) (string, error) {
		stage, err := realMkdirTemp(parent, pattern)
		recoveryStage = stage
		return stage, err
	}
	realRename := store.renameOps.rename
	forwardErr := errors.New("injected forward failure")
	reverseErr := errors.New("injected reverse failure")
	moves := 0
	store.renameOps.rename = func(oldPath, newPath string) error {
		moves++
		switch moves {
		case 2:
			return forwardErr
		case 3:
			return reverseErr
		default:
			return realRename(oldPath, newPath)
		}
	}
	proposed := cloneSP(old)
	proposed.Name = "New Name"
	proposed.Slug = "new-name"

	err = store.RenameReplace("old-name", proposed)
	if !errors.Is(err, forwardErr) || !errors.Is(err, reverseErr) {
		t.Fatalf("RenameReplace error=%v, want joined forward and reverse failures", err)
	}
	if store.Snapshot() != beforeSnapshot {
		t.Fatal("failed rollback changed live snapshot")
	}
	if _, err := os.Stat(oldDefinition); !os.IsNotExist(err) {
		t.Fatalf("reverse failure unexpectedly restored old definition: %v", err)
	}
	recoveryDefinition := filepath.Join(recoveryStage, "old-name.toml")
	recovered, err := os.ReadFile(recoveryDefinition)
	if err != nil {
		t.Fatalf("recoverable staged definition missing at %s: %v", recoveryDefinition, err)
	}
	if string(recovered) != string(beforeDefinition) {
		t.Fatal("recoverable staged definition bytes changed")
	}
}

var errInjectedRename = errors.New("injected rename failure")

func openRenameRollbackStore(t *testing.T) (*Store, *ServiceProvider, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "data", "service-providers")
	store, err := Open(dir, nil, func(Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	old := &ServiceProvider{
		Name: "Old Name", Slug: "old-name",
		EntityID: "https://old.example.test/metadata", Source: "imported",
		MetadataFile:      "old-name-metadata.xml",
		NameIDSource:      AttributeUsername,
		NameIDFormat:      "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:       SignAssertion,
		AttributeMappings: StandardAttributeMappings(true),
		ACS: []ACSEndpoint{{
			Binding: HTTPPostBinding, Location: "https://old.example.test/acs",
			Index: 0, IsDefault: true,
		}},
	}
	if err := store.Replace(old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, old.MetadataFile), []byte("metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	return store, old, root
}

func assertWhiteBoxRenameUnchanged(
	t *testing.T,
	store *Store,
	root string,
	beforeSnapshot *Snapshot,
	beforeFiles map[string]string,
) {
	t.Helper()
	if store.Snapshot() != beforeSnapshot {
		t.Fatal("failed rename changed live snapshot")
	}
	afterFiles := whiteBoxFileSnapshot(t, root)
	if len(afterFiles) != len(beforeFiles) {
		t.Fatalf("failed rename changed files: before=%#v after=%#v", beforeFiles, afterFiles)
	}
	for name, contents := range beforeFiles {
		if afterFiles[name] != contents {
			t.Fatalf("failed rename changed %s: before=%q after=%q", name, contents, afterFiles[name])
		}
	}
}

func whiteBoxFileSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[relative] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
