package sps_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"testidp/internal/sps"
)

func TestOpenSkipsInvalidSPAndLoadsOthers(t *testing.T) {
	dir := t.TempDir()
	writeSP(t, dir, "valid.toml", validSP())
	invalidMapping := validSP()
	invalidMapping.Slug = "invalid-mapping"
	invalidMapping.EntityID = "https://invalid.example.test/metadata"
	invalidMapping.AttributeMappings[0].Claim = ""
	writeSP(t, dir, "invalid-mapping.toml", invalidMapping)
	if err := os.WriteFile(filepath.Join(dir, "broken.toml"), []byte("entity_id = ["), 0o600); err != nil {
		t.Fatal(err)
	}
	var diagnostics []sps.Diagnostic
	store, err := sps.Open(dir, knownClaims, func(d sps.Diagnostic) {
		diagnostics = append(diagnostics, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.ByEntityID(validSP().EntityID); !ok {
		t.Fatal("valid SP not loaded")
	}
	if len(diagnostics) != 2 {
		t.Fatalf("diagnostics=%#v", diagnostics)
	}
}

func TestOpenRejectsSPWithUnownedMetadataFile(t *testing.T) {
	dir := t.TempDir()
	victim := validSP()
	victim.Name = "Victim SP"
	victim.Slug = "victim-sp"
	writeSP(t, dir, "victim-sp.toml", victim)
	attacker := validSP()
	attacker.Name = "Old Name"
	attacker.Slug = "old-name"
	attacker.EntityID = "https://attacker.example.test/metadata"
	attacker.Source = "imported"
	attacker.MetadataFile = "victim-sp.toml"
	writeSP(t, dir, "old-name.toml", attacker)
	before := snapshotFileBytes(t, dir)

	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if store.Snapshot().BySlug["old-name"] != nil ||
		store.Snapshot().BySlug["victim-sp"] == nil ||
		len(store.Snapshot().Disabled) != 1 {
		t.Fatalf("unsafe metadata owner loaded: snapshot=%#v", store.Snapshot())
	}
	proposed := *attacker
	proposed.Name = "New Name"
	proposed.Slug = "new-name"
	if err := store.RenameReplace("old-name", &proposed); err == nil {
		t.Fatal("rename accepted disabled unsafe metadata owner")
	}
	after := snapshotFileBytes(t, dir)
	if !equalFileSnapshots(before, after) {
		t.Fatalf("unsafe metadata definition changed victim disk: before=%#v after=%#v", before, after)
	}
}

func TestReplaceValidatesBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	invalid := validSP()
	invalid.AttributeMappings[1].Claim = " " + invalid.AttributeMappings[0].Claim + " "
	before := store.Snapshot()
	if err := store.Replace(invalid); err == nil {
		t.Fatal("invalid SP accepted")
	}
	if store.Snapshot() != before {
		t.Fatal("invalid write replaced runtime snapshot")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid write created %#v", entries)
	}
}

func TestCreateRejectsExistingIdentityAndDisabledDestination(t *testing.T) {
	t.Run("same live slug and entity", func(t *testing.T) {
		dir := t.TempDir()
		store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
		if err != nil {
			t.Fatal(err)
		}
		existing := validSP()
		if err := store.Replace(existing); err != nil {
			t.Fatal(err)
		}
		beforeSnapshot := store.Snapshot()
		beforeFiles := snapshotFileBytes(t, dir)
		proposed := validSP()
		proposed.Name = "EXAMPLE-SP"
		if err := store.Create(proposed); err == nil || !strings.Contains(err.Error(), "Name") {
			t.Fatalf("Create collision error=%v, want Name conflict", err)
		}
		if store.Snapshot() != beforeSnapshot ||
			!equalFileSnapshots(beforeFiles, snapshotFileBytes(t, dir)) {
			t.Fatal("Create collision changed disk or live snapshot")
		}
	})

	t.Run("disabled canonical destination", func(t *testing.T) {
		dir := t.TempDir()
		store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "example-sp.toml")
		reserved := []byte("entity_id = [")
		if err := os.WriteFile(target, reserved, 0o600); err != nil {
			t.Fatal(err)
		}
		beforeSnapshot := store.Snapshot()
		if err := store.Create(validSP()); err == nil || !strings.Contains(err.Error(), "Name") {
			t.Fatalf("Create disabled destination error=%v, want Name conflict", err)
		}
		after, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, reserved) || store.Snapshot() != beforeSnapshot {
			t.Fatal("Create overwrote disabled destination or changed live snapshot")
		}
	})

	t.Run("dangling symlink destination", func(t *testing.T) {
		dir := t.TempDir()
		store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "example-sp.toml")
		if err := os.Symlink(filepath.Join(dir, "missing"), target); err != nil {
			t.Fatal(err)
		}
		if err := store.Create(validSP()); err == nil || !strings.Contains(err.Error(), "Name") {
			t.Fatalf("Create symlink destination error=%v, want Name conflict", err)
		}
		if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("Create replaced dangling symlink: info=%v error=%v", info, err)
		}
	})
}

func TestCreateRejectsAnySlugOwnedArtifact(t *testing.T) {
	tests := []struct {
		name   string
		target func(dir string) string
	}{
		{
			name: "metadata",
			target: func(dir string) string {
				return filepath.Join(dir, "example-sp-metadata.xml")
			},
		},
		{
			name: "certificate directory",
			target: func(dir string) string {
				return filepath.Join(
					filepath.Dir(dir), "certificates", "service-providers", "example-sp",
				)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data", "service-providers")
			store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
			if err != nil {
				t.Fatal(err)
			}
			target := test.target(dir)
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte("reserved"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := store.Create(validSP()); err == nil || !strings.Contains(err.Error(), "Name") {
				t.Fatalf("Create artifact conflict error=%v, want Name conflict", err)
			}
			if contents, err := os.ReadFile(target); err != nil || string(contents) != "reserved" {
				t.Fatalf("Create changed reserved artifact: contents=%q error=%v", contents, err)
			}
		})
	}
}

func TestReplaceUsesOneKnownClaimsSnapshotForValidationAndReload(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	changingClaims := func() map[string]struct{} {
		calls++
		if calls <= 2 {
			return map[string]struct{}{"department": {}}
		}
		return map[string]struct{}{}
	}
	store, err := sps.Open(dir, changingClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	sp := validSP()
	sp.AttributeMappings = sps.StandardAttributeMappings(false)
	sp.AttributeMappings = append(sp.AttributeMappings, sps.AttributeMapping{
		Name: "claim:department", Claim: "department",
		Format: sps.BasicAttributeNameFormat, Enabled: true,
	})
	if err := store.Replace(sp); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("knownClaims called %d times; validation and reload used different snapshots", calls)
	}
	if _, exists := store.Snapshot().BySlug[sp.Slug]; !exists {
		t.Fatal("Replace reported success but the saved SP was not published")
	}
}

func TestReplacePreflightsExactNextSnapshotBeforeChangingDisk(t *testing.T) {
	dir := t.TempDir()
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	shadow := validSP()
	shadow.Name = "Externally added shadow"
	writeSP(t, dir, "aaa-shadow.toml", shadow)

	before := store.Snapshot()
	proposed := validSP()
	proposed.Name = "Admin proposal"
	err = store.Replace(proposed)
	if err == nil {
		t.Fatal("Replace accepted a next snapshot containing a different duplicate definition")
	}
	if store.Snapshot() != before {
		t.Fatal("failed preflight changed the live snapshot")
	}
	if _, statErr := os.Stat(filepath.Join(dir, proposed.Slug+".toml")); !os.IsNotExist(statErr) {
		t.Fatalf("failed preflight changed canonical definition on disk: %v", statErr)
	}
}

func TestExternalStaleClaimLoadsWithWarning(t *testing.T) {
	dir := t.TempDir()
	sp := validSP()
	sp.AttributeMappings = append(sp.AttributeMappings, sps.AttributeMapping{
		Name: "claim:deleted", Enabled: true,
	})
	writeSP(t, dir, "stale.toml", sp)
	var diagnostics []sps.Diagnostic
	store, err := sps.Open(dir, knownClaims, func(d sps.Diagnostic) {
		diagnostics = append(diagnostics, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, ok := store.ByEntityID(sp.EntityID)
	if !ok {
		t.Fatal("stale claim disabled otherwise valid SP")
	}
	if len(diagnostics) != 1 || !diagnostics[0].Warning ||
		!strings.Contains(diagnostics[0].Err.Error(), "claim:deleted") {
		t.Fatalf("diagnostics=%#v", diagnostics)
	}
	if len(store.Snapshot().Disabled) != 0 {
		t.Fatalf("stale warning counted as disabled: %#v", store.Snapshot().Disabled)
	}
	if len(store.Snapshot().Warnings) != 1 {
		t.Fatalf("stale warning not retained separately: %#v", store.Snapshot().Warnings)
	}
	if len(loaded.AttributeMappings) != len(sp.AttributeMappings) {
		t.Fatalf("stale mapping was erased during load: %#v", loaded.AttributeMappings)
	}
	loaded.AttributeMappings[0].Claim = "mutated"
	again, ok := store.ByEntityID(sp.EntityID)
	if !ok || again.AttributeMappings[0].Claim == "mutated" {
		t.Fatal("returned mapping was not a deep copy")
	}
}

func TestReplaceNormalizesLegacyDefinitionBeforeCanonicalWrite(t *testing.T) {
	dir := t.TempDir()
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	legacy := validSP()
	legacy.AttributeMappings = nil
	legacy.ReleasedAttributes = []string{"username", "groups"}
	if err := store.Replace(legacy); err != nil {
		t.Fatal(err)
	}
	loaded, ok := store.ByEntityID(legacy.EntityID)
	if !ok || len(loaded.AttributeMappings) != 6 {
		t.Fatalf("loaded=%#v ok=%v", loaded, ok)
	}
	body, err := os.ReadFile(filepath.Join(dir, legacy.Slug+".toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "released_attributes") ||
		!strings.Contains(string(body), "[[attribute_mappings]]") {
		t.Fatalf("noncanonical legacy rewrite:\n%s", body)
	}
}

func TestRenameReplaceMovesImportedArtifactsAndSurvivesReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Import(validMetadataXML(t), "Old Name"); err != nil {
		t.Fatal(err)
	}
	proposed, ok := store.ByEntityID("https://sp.example.test/metadata")
	if !ok {
		t.Fatal("imported SP not loaded")
	}
	proposed.Name = "New Name"
	proposed.Slug = "new-name"

	if err := store.RenameReplace("old-name", proposed); err != nil {
		t.Fatal(err)
	}

	certificateRoot := filepath.Join(filepath.Dir(dir), "certificates", "service-providers")
	for _, oldPath := range []string{
		filepath.Join(dir, "old-name.toml"),
		filepath.Join(dir, "old-name-metadata.xml"),
		filepath.Join(certificateRoot, "old-name"),
	} {
		if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
			t.Fatalf("old artifact remains %s: %v", oldPath, err)
		}
	}
	for _, newPath := range []string{
		filepath.Join(dir, "new-name.toml"),
		filepath.Join(dir, "new-name-metadata.xml"),
		filepath.Join(certificateRoot, "new-name", "signing-1.crt"),
	} {
		if _, err := os.Stat(newPath); err != nil {
			t.Fatalf("new artifact missing %s: %v", newPath, err)
		}
	}
	definition, err := os.ReadFile(filepath.Join(dir, "new-name.toml"))
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := sps.ParseDefinition(definition)
	if err != nil {
		t.Fatal(err)
	}
	wantCertificate := filepath.Join(
		"..", "certificates", "service-providers", "new-name", "signing-1.crt",
	)
	if persisted.Slug != "new-name" ||
		persisted.MetadataFile != "new-name-metadata.xml" ||
		len(persisted.CertificateFiles) != 1 ||
		persisted.CertificateFiles[0] != wantCertificate {
		t.Fatalf("renamed definition=%#v", persisted)
	}
	assertOnlyRenamedSP(t, store.Snapshot(), "new-name")
	if _, err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	assertOnlyRenamedSP(t, store.Snapshot(), "new-name")
	reopened, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	assertOnlyRenamedSP(t, reopened.Snapshot(), "new-name")
}

func TestRenameReplaceSameSlugUpdatesWithoutMovingOwnedArtifacts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	sp := validSP()
	sp.Name = "Example SP"
	if err := store.Replace(sp); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "example-sp.toml"))
	if err != nil {
		t.Fatal(err)
	}
	proposed := *sp
	proposed.Name = "EXAMPLE SP!"
	if err := store.RenameReplace("example-sp", &proposed); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "example-sp.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) || store.Snapshot().BySlug["example-sp"].Name != "EXAMPLE SP!" {
		t.Fatalf("same-slug edit was not persisted: before=%s after=%s", before, after)
	}
}

func TestRenameReplaceConflictsLeaveDiskAndSnapshotUnchanged(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, store *sps.Store, dir string)
	}{
		{
			name: "loaded SP",
			setup: func(t *testing.T, store *sps.Store, _ string) {
				other := validSP()
				other.Name = "New Name"
				other.Slug = "new-name"
				other.EntityID = "https://other.example.test/metadata"
				if err := store.Replace(other); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "stored artifact",
			setup: func(t *testing.T, _ *sps.Store, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "new-name.toml"), []byte("reserved"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data", "service-providers")
			store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
			if err != nil {
				t.Fatal(err)
			}
			old := validSP()
			old.Name = "Old Name"
			old.Slug = "old-name"
			if err := store.Replace(old); err != nil {
				t.Fatal(err)
			}
			test.setup(t, store, dir)
			beforeSnapshot := store.Snapshot()
			beforeFiles := snapshotFileBytes(t, filepath.Dir(dir))
			proposed := *old
			proposed.Name = "New Name"
			proposed.Slug = "new-name"
			if err := store.RenameReplace("old-name", &proposed); err == nil ||
				!strings.Contains(err.Error(), "Name") {
				t.Fatalf("conflict error=%v, want Name conflict", err)
			}
			if store.Snapshot() != beforeSnapshot {
				t.Fatal("conflict changed live snapshot")
			}
			afterFiles := snapshotFileBytes(t, filepath.Dir(dir))
			if !equalFileSnapshots(beforeFiles, afterFiles) {
				t.Fatalf("conflict changed disk:\nbefore=%#v\nafter=%#v", beforeFiles, afterFiles)
			}
		})
	}
}

func TestRenameReplaceRejectsUnreloadableCertificateLayoutAndRollsBack(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, store *sps.Store, dir string)
	}{
		{
			name: "missing certificate",
			setup: func(t *testing.T, _ *sps.Store, dir string) {
				path := filepath.Join(
					filepath.Dir(dir), "certificates", "service-providers",
					"old-name", "signing-1.crt",
				)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "nested configured certificate",
			setup: func(t *testing.T, store *sps.Store, dir string) {
				certificateRoot := filepath.Join(
					filepath.Dir(dir), "certificates", "service-providers", "old-name",
				)
				nestedRoot := filepath.Join(certificateRoot, "nested")
				if err := os.MkdirAll(nestedRoot, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(
					filepath.Join(certificateRoot, "signing-1.crt"),
					filepath.Join(nestedRoot, "signing-1.crt"),
				); err != nil {
					t.Fatal(err)
				}
				loaded, ok := store.ByEntityID("https://sp.example.test/metadata")
				if !ok {
					t.Fatal("old SP not loaded")
				}
				nestedPath := filepath.Join(
					"..", "certificates", "service-providers",
					"old-name", "nested", "signing-1.crt",
				)
				loaded.CertificateFiles = []string{nestedPath}
				if err := store.Replace(loaded); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data", "service-providers")
			store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Import(validMetadataXML(t), "Old Name"); err != nil {
				t.Fatal(err)
			}
			test.setup(t, store, dir)
			beforeSnapshot := store.Snapshot()
			beforeFiles := snapshotFileBytes(t, filepath.Dir(dir))
			proposed, ok := store.ByEntityID("https://sp.example.test/metadata")
			if !ok {
				t.Fatal("old SP not loaded")
			}
			proposed.Name = "New Name"
			proposed.Slug = "new-name"
			if err := store.RenameReplace("old-name", proposed); err == nil {
				t.Fatal("RenameReplace accepted a definition that cannot reload from future paths")
			}
			if store.Snapshot() != beforeSnapshot ||
				!equalFileSnapshots(beforeFiles, snapshotFileBytes(t, filepath.Dir(dir))) {
				t.Fatal("unreloadable rename changed disk or live snapshot")
			}
		})
	}
}

func TestRenameReplaceMovesAnyOldCertificateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	old := validSP()
	old.Name = "Old Name"
	old.Slug = "old-name"
	if err := store.Replace(old); err != nil {
		t.Fatal(err)
	}
	oldRoot := filepath.Join(
		filepath.Dir(dir), "certificates", "service-providers", "old-name",
	)
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldRoot, "marker"), []byte("owned"), 0o600); err != nil {
		t.Fatal(err)
	}
	proposed := *old
	proposed.Name = "New Name"
	proposed.Slug = "new-name"
	if err := store.RenameReplace("old-name", &proposed); err != nil {
		t.Fatal(err)
	}
	newMarker := filepath.Join(
		filepath.Dir(dir), "certificates", "service-providers", "new-name", "marker",
	)
	if _, err := os.Stat(newMarker); err != nil {
		t.Fatalf("unconfigured certificate directory was not moved: %v", err)
	}
	if _, err := os.Stat(oldRoot); !os.IsNotExist(err) {
		t.Fatalf("old unconfigured certificate directory remains: %v", err)
	}
}

func TestRenameReplaceRejectsDanglingDestinationEntries(t *testing.T) {
	tests := []struct {
		name   string
		target func(dir string) string
	}{
		{
			name: "definition",
			target: func(dir string) string {
				return filepath.Join(dir, "new-name.toml")
			},
		},
		{
			name: "certificate directory",
			target: func(dir string) string {
				return filepath.Join(
					filepath.Dir(dir), "certificates", "service-providers", "new-name",
				)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data", "service-providers")
			store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
			if err != nil {
				t.Fatal(err)
			}
			old := validSP()
			old.Name = "Old Name"
			old.Slug = "old-name"
			if err := store.Replace(old); err != nil {
				t.Fatal(err)
			}
			target := test.target(dir)
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(filepath.Dir(target), "missing"), target); err != nil {
				t.Fatal(err)
			}
			beforeSnapshot := store.Snapshot()
			beforeFiles := snapshotFileBytes(t, filepath.Dir(dir))
			proposed := *old
			proposed.Name = "New Name"
			proposed.Slug = "new-name"
			if err := store.RenameReplace("old-name", &proposed); err == nil ||
				!strings.Contains(err.Error(), "Name") {
				t.Fatalf("dangling destination error=%v, want Name conflict", err)
			}
			if store.Snapshot() != beforeSnapshot ||
				!equalFileSnapshots(beforeFiles, snapshotFileBytes(t, filepath.Dir(dir))) {
				t.Fatal("dangling destination rename changed disk or live snapshot")
			}
			if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("dangling destination was replaced: info=%v error=%v", info, err)
			}
		})
	}
}

func TestRenameReplaceCanonicalizesLegacyPersistedSlugOnFirstEdit(t *testing.T) {
	dir := t.TempDir()
	legacy := validSP()
	legacy.Name = "Current Human Name"
	legacy.Slug = "legacy-sp"
	writeSP(t, dir, "legacy-sp.toml", legacy)
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if store.Snapshot().BySlug["legacy-sp"] == nil {
		t.Fatal("legacy mismatched persisted slug was not compatible before edit")
	}
	proposed := *legacy
	proposed.Slug, err = sps.SlugFromName(proposed.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RenameReplace("legacy-sp", &proposed); err != nil {
		t.Fatal(err)
	}
	if store.Snapshot().BySlug["current-human-name"] == nil ||
		store.Snapshot().BySlug["legacy-sp"] != nil {
		t.Fatalf("legacy slug was not canonicalized: %#v", store.Snapshot().BySlug)
	}
}

func assertOnlyRenamedSP(t *testing.T, snapshot *sps.Snapshot, slug string) {
	t.Helper()
	if len(snapshot.BySlug) != 1 || snapshot.BySlug[slug] == nil ||
		len(snapshot.BySlug[slug].SigningCertificates) != 1 {
		t.Fatalf("snapshot BySlug=%#v", snapshot.BySlug)
	}
	if _, exists := snapshot.BySlug["old-name"]; exists {
		t.Fatal("old slug remains loaded")
	}
}

func snapshotFileBytes(t *testing.T, root string) map[string]string {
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
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			files[relative] = "symlink:" + target
			return nil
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

func equalFileSnapshots(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for name, contents := range left {
		if right[name] != contents {
			return false
		}
	}
	return true
}

func knownClaims() map[string]struct{} {
	return map[string]struct{}{"department": {}, "manager": {}}
}

func writeSP(t *testing.T, dir, name string, sp *sps.ServiceProvider) {
	t.Helper()
	file, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := sps.WriteDefinition(file, sp); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
