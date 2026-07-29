package sps

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"testidp/internal/storage"
)

type renameFileOperations struct {
	rename      func(string, string) error
	remove      func(string) error
	removeAll   func(string) error
	mkdirTemp   func(string, string) (string, error)
	writeAtomic func(string, fs.FileMode, func(io.Writer) error) error
}

func defaultRenameFileOperations() renameFileOperations {
	return renameFileOperations{
		rename: os.Rename, remove: os.Remove, removeAll: os.RemoveAll,
		mkdirTemp: os.MkdirTemp, writeAtomic: storage.WriteAtomic,
	}
}

type renamedArtifacts struct {
	oldDefinition   string
	newDefinition   string
	oldMetadata     string
	newMetadata     string
	oldCertificates string
	newCertificates string
	definition      []byte
	proposed        *ServiceProvider
	next            *Snapshot
}

type completedMove struct {
	from string
	to   string
}

// RenameReplace updates an existing SP and moves every slug-owned artifact.
func (s *Store) RenameReplace(originalSlug string, sp *ServiceProvider) error {
	submitted := cloneSP(sp)
	NormalizeAttributeMappings(submitted)

	s.mu.Lock()
	defer s.mu.Unlock()

	current := s.Snapshot()
	existing, exists := current.BySlug[originalSlug]
	if !exists {
		return fmt.Errorf("service provider %q is not loaded", originalSlug)
	}
	knownClaims := cloneClaimSet(s.knownClaims())
	proposed, err := renamedSP(s.dir, existing, submitted)
	if err != nil {
		return err
	}
	if err := ValidateForWrite(proposed, knownClaims); err != nil {
		return err
	}
	if other, exists := current.BySlug[proposed.Slug]; exists && other.Slug != originalSlug {
		return renameNameConflict()
	}
	if other, exists := current.ByEntity[proposed.EntityID]; exists && other.Slug != originalSlug {
		return fmt.Errorf("entity ID is already used by %q", other.Name)
	}
	if proposed.Slug == originalSlug {
		return s.replaceLocked(proposed, knownClaims)
	}

	artifacts, err := prepareRenamedSP(s.dir, originalSlug, existing, proposed)
	if err != nil {
		return err
	}
	for _, destination := range []string{
		artifacts.newDefinition,
		artifacts.newMetadata,
		artifacts.newCertificates,
	} {
		if destination == "" {
			continue
		}
		if _, statErr := os.Lstat(destination); statErr == nil {
			return renameNameConflict()
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}
	stage, err := s.renameOps.mkdirTemp(filepath.Dir(s.dir), ".sp-rename-*")
	if err != nil {
		return err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = s.renameOps.removeAll(stage)
		}
	}()

	var moves []completedMove
	rollback := func(operationErr error) error {
		var rollbackProblems []error
		for index := len(moves) - 1; index >= 0; index-- {
			rollbackProblems = append(rollbackProblems,
				s.renameOps.rename(moves[index].to, moves[index].from))
		}
		rollbackErr := errors.Join(rollbackProblems...)
		if rollbackErr != nil {
			cleanupStage = false
			return errors.Join(
				operationErr,
				rollbackErr,
				fmt.Errorf("recovery artifacts retained at %q", stage),
			)
		}
		return operationErr
	}
	move := func(from, to string) error {
		if err := s.renameOps.rename(from, to); err != nil {
			return err
		}
		moves = append(moves, completedMove{from: from, to: to})
		return nil
	}

	stagedDefinition := filepath.Join(stage, filepath.Base(artifacts.oldDefinition))
	if err := move(artifacts.oldDefinition, stagedDefinition); err != nil {
		return rollback(err)
	}
	if artifacts.oldMetadata != "" {
		if err := move(artifacts.oldMetadata, artifacts.newMetadata); err != nil {
			return rollback(err)
		}
	}
	if artifacts.oldCertificates != "" {
		if err := move(artifacts.oldCertificates, artifacts.newCertificates); err != nil {
			return rollback(err)
		}
	}
	next, diagnostics, err := loadDirectoryWithOverride(
		s.dir, knownClaims,
		filepath.Base(artifacts.newDefinition), artifacts.definition,
	)
	if err != nil {
		return rollback(err)
	}
	saved, exists := next.BySlug[artifacts.proposed.Slug]
	if !exists ||
		!sameCanonicalDefinition(saved, artifacts.definition) ||
		!sameSigningCertificates(saved, artifacts.proposed) ||
		!sameUnchangedSPs(current, next, originalSlug) {
		return rollback(fmt.Errorf(
			"renamed service provider %q would not reload exactly",
			artifacts.proposed.Name,
		))
	}
	if err := s.renameOps.writeAtomic(
		artifacts.newDefinition, 0o600,
		func(writer io.Writer) error {
			_, writeErr := writer.Write(artifacts.definition)
			return writeErr
		},
	); err != nil {
		return rollback(err)
	}

	for _, diagnostic := range diagnostics {
		s.report(diagnostic)
	}
	artifacts.next = next
	s.snapshot.Store(artifacts.next)
	return nil
}

func renamedSP(dir string, existing, submitted *ServiceProvider) (*ServiceProvider, error) {
	proposed := cloneSP(submitted)
	proposed.Source = existing.Source
	proposed.MetadataFile = existing.MetadataFile
	proposed.CertificateFiles = append([]string(nil), existing.CertificateFiles...)
	proposed.SigningCertificates = append(
		[]*x509.Certificate(nil), existing.SigningCertificates...,
	)
	if proposed.Slug == existing.Slug {
		return proposed, nil
	}
	if existing.MetadataFile != "" {
		proposed.MetadataFile = proposed.Slug + "-metadata.xml"
	}
	if len(existing.CertificateFiles) > 0 {
		certificateRoot := filepath.Join(
			filepath.Dir(dir), "certificates", "service-providers", proposed.Slug,
		)
		proposed.CertificateFiles = make([]string, len(existing.CertificateFiles))
		for index, configured := range existing.CertificateFiles {
			absolute := filepath.Join(certificateRoot, filepath.Base(configured))
			relative, err := filepath.Rel(dir, absolute)
			if err != nil {
				return nil, err
			}
			proposed.CertificateFiles[index] = relative
		}
	}
	return proposed, nil
}

func prepareRenamedSP(
	dir, originalSlug string,
	existing, submitted *ServiceProvider,
) (*renamedArtifacts, error) {
	proposed, err := renamedSP(dir, existing, submitted)
	if err != nil {
		return nil, err
	}
	var definition bytes.Buffer
	if err := WriteDefinition(&definition, proposed); err != nil {
		return nil, err
	}
	artifacts := &renamedArtifacts{
		oldDefinition: filepath.Join(dir, originalSlug+".toml"),
		newDefinition: filepath.Join(dir, proposed.Slug+".toml"),
		definition:    definition.Bytes(),
		proposed:      proposed,
	}
	if existing.MetadataFile != "" {
		artifacts.oldMetadata = filepath.Join(dir, filepath.Base(existing.MetadataFile))
		artifacts.newMetadata = filepath.Join(dir, proposed.MetadataFile)
	}
	root := filepath.Join(filepath.Dir(dir), "certificates", "service-providers")
	oldRoot := filepath.Join(root, originalSlug)
	artifacts.newCertificates = filepath.Join(root, proposed.Slug)
	if _, statErr := os.Lstat(oldRoot); statErr == nil {
		artifacts.oldCertificates = oldRoot
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	} else if len(existing.CertificateFiles) > 0 {
		return nil, statErr
	}
	return artifacts, nil
}

func sameSigningCertificates(actual, expected *ServiceProvider) bool {
	if len(actual.SigningCertificates) != len(expected.SigningCertificates) {
		return false
	}
	for index := range actual.SigningCertificates {
		if actual.SigningCertificates[index] == nil ||
			expected.SigningCertificates[index] == nil ||
			!bytes.Equal(
				actual.SigningCertificates[index].Raw,
				expected.SigningCertificates[index].Raw,
			) {
			return false
		}
	}
	return true
}

func sameUnchangedSPs(current, next *Snapshot, originalSlug string) bool {
	if len(current.BySlug) != len(next.BySlug) {
		return false
	}
	for slug, existing := range current.BySlug {
		if slug == originalSlug {
			continue
		}
		saved, exists := next.BySlug[slug]
		if !exists {
			return false
		}
		var definition bytes.Buffer
		if WriteDefinition(&definition, existing) != nil ||
			!sameCanonicalDefinition(saved, definition.Bytes()) ||
			!sameSigningCertificates(saved, existing) {
			return false
		}
	}
	return true
}

func renameNameConflict() error {
	return fmt.Errorf("Name conflicts with an existing service provider or stored artifact; change Name")
}
