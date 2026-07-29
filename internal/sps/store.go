package sps

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"testidp/internal/storage"
)

// Diagnostic describes one disabled file or nonfatal SP warning.
type Diagnostic struct {
	Path     string
	EntityID string
	Warning  bool
	Err      error
}

// Snapshot is an immutable lookup of valid SPs.
type Snapshot struct {
	ByEntity map[string]*ServiceProvider
	BySlug   map[string]*ServiceProvider
	Disabled []Diagnostic
	Warnings []Diagnostic
}

// Store owns normalized SP definition files and their runtime snapshot.
type Store struct {
	dir         string
	knownClaims func() map[string]struct{}
	report      func(Diagnostic)
	renameOps   renameFileOperations
	mu          sync.Mutex
	snapshot    atomic.Pointer[Snapshot]
}

// Open loads each SP definition independently.
func Open(
	dir string,
	knownClaims func() map[string]struct{},
	report func(Diagnostic),
) (*Store, error) {
	if knownClaims == nil {
		knownClaims = func() map[string]struct{} { return nil }
	}
	if report == nil {
		report = func(Diagnostic) {}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	store := &Store{
		dir: dir, knownClaims: knownClaims, report: report,
		renameOps: defaultRenameFileOperations(),
	}
	snapshot, diagnostics, err := loadDirectory(dir, knownClaims())
	if err != nil {
		return nil, err
	}
	for _, diagnostic := range diagnostics {
		report(diagnostic)
	}
	store.snapshot.Store(snapshot)
	return store, nil
}

// Snapshot returns the current immutable SP lookup.
func (s *Store) Snapshot() *Snapshot {
	return s.snapshot.Load()
}

// ByEntityID returns a defensive copy of a loaded SP.
func (s *Store) ByEntityID(entityID string) (*ServiceProvider, bool) {
	sp, exists := s.Snapshot().ByEntity[entityID]
	if !exists {
		return nil, false
	}
	return cloneSP(sp), true
}

// Reload rebuilds the full snapshot while isolating invalid files.
func (s *Store) Reload() ([]Diagnostic, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot, diagnostics, err := loadDirectory(s.dir, s.knownClaims())
	if err != nil {
		return diagnostics, err
	}
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	s.snapshot.Store(snapshot)
	return diagnostics, nil
}

// Replace validates and atomically writes one SP definition.
func (s *Store) Replace(sp *ServiceProvider) error {
	proposed := cloneSP(sp)
	NormalizeAttributeMappings(proposed)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(proposed, cloneClaimSet(s.knownClaims()))
}

// Create persists a new SP without replacing any loaded or stored definition.
func (s *Store) Create(sp *ServiceProvider) error {
	proposed := cloneSP(sp)
	NormalizeAttributeMappings(proposed)
	s.mu.Lock()
	defer s.mu.Unlock()

	knownClaims := cloneClaimSet(s.knownClaims())
	if err := ValidateForWrite(proposed, knownClaims); err != nil {
		return err
	}
	current := s.Snapshot()
	if other, exists := current.BySlug[proposed.Slug]; exists {
		return fmt.Errorf("Name conflicts with existing service provider %q; change Name", other.Name)
	}
	if other, exists := current.ByEntity[proposed.EntityID]; exists {
		return fmt.Errorf("entity ID is already used by %q", other.Name)
	}
	certificateRoot := filepath.Join(
		filepath.Dir(s.dir), "certificates", "service-providers", proposed.Slug,
	)
	for _, target := range []string{
		filepath.Join(s.dir, proposed.Slug+".toml"),
		filepath.Join(s.dir, proposed.Slug+"-metadata.xml"),
		certificateRoot,
	} {
		if _, err := os.Lstat(target); err == nil {
			return fmt.Errorf("Name conflicts with an existing stored artifact; change Name")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return s.replaceLocked(proposed, knownClaims)
}

func (s *Store) replaceLocked(proposed *ServiceProvider, knownClaims map[string]struct{}) error {
	if err := ValidateForWrite(proposed, knownClaims); err != nil {
		return err
	}
	current := s.Snapshot()
	if other, exists := current.ByEntity[proposed.EntityID]; exists && other.Slug != proposed.Slug {
		return fmt.Errorf("entity ID is already used by %q", other.Name)
	}
	if other, exists := current.BySlug[proposed.Slug]; exists && other.EntityID != proposed.EntityID {
		return fmt.Errorf("Name conflicts with existing service provider %q; change Name", other.Name)
	}
	path := filepath.Join(s.dir, proposed.Slug+".toml")
	var definition bytes.Buffer
	if err := WriteDefinition(&definition, proposed); err != nil {
		return err
	}
	snapshot, diagnostics, err := loadDirectoryWithOverride(
		s.dir, knownClaims, filepath.Base(path), definition.Bytes(),
	)
	if err != nil {
		return err
	}
	saved, exists := snapshot.BySlug[proposed.Slug]
	if !exists || !sameCanonicalDefinition(saved, definition.Bytes()) {
		return fmt.Errorf("proposed service provider %q would not be loaded exactly", proposed.Slug)
	}
	if err := storage.WriteAtomic(path, 0o600, func(writer io.Writer) error {
		_, writeErr := writer.Write(definition.Bytes())
		return writeErr
	}); err != nil {
		return err
	}
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	s.snapshot.Store(snapshot)
	return nil
}

func sameCanonicalDefinition(sp *ServiceProvider, expected []byte) bool {
	var actual bytes.Buffer
	return WriteDefinition(&actual, sp) == nil && bytes.Equal(actual.Bytes(), expected)
}

func cloneClaimSet(source map[string]struct{}) map[string]struct{} {
	cloned := make(map[string]struct{}, len(source))
	for name := range source {
		cloned[name] = struct{}{}
	}
	return cloned
}

// Import validates and persists one metadata-backed SP as a complete unit.
func (s *Store) Import(input []byte, name string) error {
	sp, certificates, err := ImportMetadata(input, name)
	if err != nil {
		return err
	}
	slug := sp.Slug
	sp.MetadataFile = slug + "-metadata.xml"
	certificateRoot := filepath.Join(filepath.Dir(s.dir), "certificates", "service-providers", slug)
	for index := range certificates {
		path := filepath.Join(certificateRoot, fmt.Sprintf("signing-%d.crt", index+1))
		relative, err := filepath.Rel(s.dir, path)
		if err != nil {
			return err
		}
		sp.CertificateFiles = append(sp.CertificateFiles, relative)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	knownClaims := cloneClaimSet(s.knownClaims())
	if err := ValidateForWrite(sp, knownClaims); err != nil {
		return err
	}
	current := s.Snapshot()
	if other, exists := current.BySlug[slug]; exists {
		return fmt.Errorf("Name conflicts with existing service provider %q; change Name", other.Name)
	}
	if _, exists := current.ByEntity[sp.EntityID]; exists {
		return fmt.Errorf("entity ID %q already exists", sp.EntityID)
	}
	targetMetadata := filepath.Join(s.dir, sp.MetadataFile)
	targetDefinition := filepath.Join(s.dir, slug+".toml")
	for _, target := range []string{targetDefinition, targetMetadata, certificateRoot} {
		if _, statErr := os.Lstat(target); statErr == nil {
			return fmt.Errorf("Name conflicts with existing service provider files; change Name")
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}

	stageRoot, err := os.MkdirTemp(filepath.Dir(s.dir), ".sp-import-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageRoot)
	stageCerts := filepath.Join(stageRoot, "certificates")
	if err := os.MkdirAll(stageCerts, 0o700); err != nil {
		return err
	}
	for index, certificate := range certificates {
		path := filepath.Join(stageCerts, fmt.Sprintf("signing-%d.crt", index+1))
		if err := os.WriteFile(path, certificate.PEM, 0o600); err != nil {
			return err
		}
	}
	stageMetadata := filepath.Join(stageRoot, sp.MetadataFile)
	if err := os.WriteFile(stageMetadata, input, 0o600); err != nil {
		return err
	}
	stageDefinition := filepath.Join(stageRoot, slug+".toml")
	file, err := os.OpenFile(stageDefinition, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := WriteDefinition(file, sp)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}

	if err := os.MkdirAll(filepath.Dir(certificateRoot), 0o700); err != nil {
		return err
	}
	rollback := func() {
		_ = os.RemoveAll(certificateRoot)
		_ = os.Remove(targetMetadata)
		_ = os.Remove(targetDefinition)
	}
	if err := os.Rename(stageCerts, certificateRoot); err != nil {
		return err
	}
	if err := os.Rename(stageMetadata, targetMetadata); err != nil {
		rollback()
		return err
	}
	if err := os.Rename(stageDefinition, targetDefinition); err != nil {
		rollback()
		return err
	}

	snapshot, diagnostics, err := loadDirectory(s.dir, knownClaims)
	if err != nil {
		rollback()
		return err
	}
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	s.snapshot.Store(snapshot)
	return nil
}

// Remove deletes one loaded SP definition and its retained metadata and certificates.
func (s *Store) Remove(slug string) error {
	if !slugPattern.MatchString(slug) {
		return fmt.Errorf("invalid slug %q", slug)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, exists := s.Snapshot().BySlug[slug]
	if !exists {
		return fmt.Errorf("service provider %q is not loaded", slug)
	}

	targets := []string{filepath.Join(s.dir, slug+".toml")}
	if sp.MetadataFile != "" {
		targets = append(targets, filepath.Join(s.dir, filepath.Base(sp.MetadataFile)))
	}
	targets = append(targets,
		filepath.Join(filepath.Dir(s.dir), "certificates", "service-providers", slug))
	stage, err := os.MkdirTemp(filepath.Dir(s.dir), ".sp-remove-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	type movedPath struct{ from, to string }
	var moved []movedPath
	rollback := func() error {
		var problems []error
		for index := len(moved) - 1; index >= 0; index-- {
			problems = append(problems, os.Rename(moved[index].to, moved[index].from))
		}
		return errors.Join(problems...)
	}
	for index, target := range targets {
		if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return errors.Join(err, rollback())
		}
		staged := filepath.Join(stage, fmt.Sprintf("%d-%s", index, filepath.Base(target)))
		if err := os.Rename(target, staged); err != nil {
			return errors.Join(err, rollback())
		}
		moved = append(moved, movedPath{from: target, to: staged})
	}
	snapshot, diagnostics, err := loadDirectory(s.dir, s.knownClaims())
	if err != nil {
		return errors.Join(err, rollback())
	}
	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	s.snapshot.Store(snapshot)
	return nil
}

func loadDirectory(dir string, knownClaims map[string]struct{}) (*Snapshot, []Diagnostic, error) {
	return loadDirectoryWithOverride(dir, knownClaims, "", nil)
}

func loadDirectoryWithOverride(
	dir string,
	knownClaims map[string]struct{},
	overrideName string,
	overrideDefinition []byte,
) (*Snapshot, []Diagnostic, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(entries)+1)
	overridePresent := false
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".toml" {
			continue
		}
		names = append(names, entry.Name())
		overridePresent = overridePresent || entry.Name() == overrideName
	}
	if overrideName != "" && !overridePresent {
		names = append(names, overrideName)
	}
	sort.Strings(names)
	snapshot := &Snapshot{
		ByEntity: make(map[string]*ServiceProvider),
		BySlug:   make(map[string]*ServiceProvider),
	}
	var diagnostics []Diagnostic
	for _, name := range names {
		path := filepath.Join(dir, name)
		var data []byte
		var readErr error
		if name == overrideName {
			data = overrideDefinition
		} else {
			data, readErr = os.ReadFile(path)
		}
		if readErr != nil {
			diagnostics = append(diagnostics, Diagnostic{Path: path, Err: readErr})
			continue
		}
		sp, err := ParseDefinition(data)
		if err == nil {
			err = loadSigningCertificates(dir, sp)
		}
		if err == nil {
			NormalizeAttributeMappings(sp)
			err = ValidateDefinition(definitionForLoadValidation(sp, knownClaims))
		}
		if err != nil {
			diagnostics = append(diagnostics, Diagnostic{Path: path, Err: err})
			continue
		}
		if _, exists := snapshot.ByEntity[sp.EntityID]; exists {
			diagnostics = append(diagnostics, Diagnostic{Path: path, EntityID: sp.EntityID, Err: fmt.Errorf("duplicate entity ID")})
			continue
		}
		if _, exists := snapshot.BySlug[sp.Slug]; exists {
			diagnostics = append(diagnostics, Diagnostic{Path: path, EntityID: sp.EntityID, Err: fmt.Errorf("duplicate slug")})
			continue
		}
		for _, warning := range staleClaimWarnings(sp, knownClaims) {
			diagnostic := Diagnostic{Path: path, EntityID: sp.EntityID, Warning: true, Err: warning}
			diagnostics = append(diagnostics, diagnostic)
		}
		copy := cloneSP(sp)
		snapshot.ByEntity[copy.EntityID] = copy
		snapshot.BySlug[copy.Slug] = copy
	}
	for _, diagnostic := range diagnostics {
		if diagnostic.Warning {
			snapshot.Warnings = append(snapshot.Warnings, diagnostic)
			continue
		}
		snapshot.Disabled = append(snapshot.Disabled, diagnostic)
	}
	return snapshot, diagnostics, nil
}

func loadSigningCertificates(dir string, sp *ServiceProvider) error {
	allowedRoot := filepath.Clean(filepath.Join(filepath.Dir(dir), "certificates", "service-providers", sp.Slug))
	for _, configured := range sp.CertificateFiles {
		path := configured
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		path = filepath.Clean(path)
		relative, err := filepath.Rel(allowedRoot, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("certificate path %q is outside the SP certificate directory", configured)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read signing certificate %q: %w", configured, err)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid signing certificate PEM %q", configured)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse signing certificate %q: %w", configured, err)
		}
		sp.SigningCertificates = append(sp.SigningCertificates, certificate)
	}
	return nil
}

func staleClaimWarnings(sp *ServiceProvider, knownClaims map[string]struct{}) []error {
	var warnings []error
	references := make([]string, 0, len(sp.AttributeMappings)+1)
	for _, mapping := range sp.AttributeMappings {
		references = append(references, mapping.Name)
	}
	references = append(references, sp.NameIDSource)
	seen := make(map[string]struct{})
	for _, reference := range references {
		if !strings.HasPrefix(reference, "claim:") {
			continue
		}
		name := strings.TrimPrefix(reference, "claim:")
		if _, exists := knownClaims[name]; exists {
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		warnings = append(warnings, fmt.Errorf("claim:%s does not exist and will be ignored", name))
	}
	return warnings
}

func definitionForLoadValidation(sp *ServiceProvider, knownClaims map[string]struct{}) *ServiceProvider {
	candidate := cloneSP(sp)
	candidate.AttributeMappings = candidate.AttributeMappings[:0]
	for _, mapping := range sp.AttributeMappings {
		if strings.HasPrefix(mapping.Name, "claim:") {
			name := strings.TrimPrefix(mapping.Name, "claim:")
			if _, exists := knownClaims[name]; !exists {
				continue
			}
		}
		candidate.AttributeMappings = append(candidate.AttributeMappings, mapping)
	}
	return candidate
}

func cloneSP(sp *ServiceProvider) *ServiceProvider {
	if sp == nil {
		return nil
	}
	copy := *sp
	copy.ACS = append([]ACSEndpoint(nil), sp.ACS...)
	copy.AttributeMappings = append([]AttributeMapping(nil), sp.AttributeMappings...)
	copy.ReleasedAttributes = append([]string(nil), sp.ReleasedAttributes...)
	copy.CertificateFiles = append([]string(nil), sp.CertificateFiles...)
	copy.SigningCertificates = append([]*x509.Certificate(nil), sp.SigningCertificates...)
	return &copy
}
