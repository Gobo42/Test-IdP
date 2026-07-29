package certs

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"testidp/internal/storage"
)

var archiveIDPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[a-f0-9]{8}$`)

// Pair is one validated IdP signing certificate and private key.
type Pair struct {
	Certificate *x509.Certificate
	Signer      crypto.Signer
	TLS         tls.Certificate
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
}

// Archive describes one restorable archived key pair.
type Archive struct {
	ID              string
	Fingerprint     string
	CertificatePath string
	KeyPath         string
	NotBefore       time.Time
	NotAfter        time.Time
}

// Store owns the active signing pair and its archive.
type Store struct {
	mu     sync.RWMutex
	layout storage.Layout
	active Pair
	now    func() time.Time
	rename func(string, string) error
	report func(string, ...any)
}

// Open loads an active pair or generates one when both files are absent.
func Open(layout storage.Layout, report func(string, ...any)) (*Store, error) {
	if report == nil {
		report = func(string, ...any) {}
	}
	if err := layout.Ensure(); err != nil {
		return nil, err
	}
	certExists, err := fileExists(layout.ActiveCertificate())
	if err != nil {
		return nil, err
	}
	keyExists, err := fileExists(layout.ActiveKey())
	if err != nil {
		return nil, err
	}
	if certExists != keyExists {
		return nil, fmt.Errorf("active IdP certificate and key must both exist or both be absent")
	}

	store := &Store{
		layout: layout,
		now:    time.Now,
		rename: os.Rename,
		report: report,
	}
	if !certExists {
		pair, certPEM, keyPEM, err := generatePair(store.now())
		if err != nil {
			return nil, fmt.Errorf("generate initial IdP key pair: %w", err)
		}
		if err := writePair(layout, certPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("write initial IdP key pair: %w", err)
		}
		store.active = pair
		report("generated initial IdP certificate %s", pair.Fingerprint)
		return store, nil
	}

	pair, err := loadPair(layout.ActiveCertificate(), layout.ActiveKey())
	if err != nil {
		return nil, fmt.Errorf("load active IdP key pair: %w", err)
	}
	store.active = pair
	report("loaded IdP certificate %s", pair.Fingerprint)
	return store, nil
}

// Active returns the current immutable signing pair.
func (s *Store) Active() Pair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.active
}

// Rotate archives the current pair and activates a newly generated pair.
func (s *Store) Rotate(ctx context.Context) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	pair, certPEM, keyPEM, err := generatePair(s.now())
	if err != nil {
		return Pair{}, fmt.Errorf("generate replacement pair: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if err := s.replaceLocked(pair, certPEM, keyPEM); err != nil {
		return Pair{}, err
	}
	s.report("rotated IdP certificate to %s", pair.Fingerprint)
	return pair, nil
}

// Restore activates a validated archived pair after archiving the current pair.
func (s *Store) Restore(ctx context.Context, archiveID string) (Pair, error) {
	if !archiveIDPattern.MatchString(archiveID) {
		return Pair{}, fmt.Errorf("invalid archive ID")
	}
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	certPath, keyPath := s.archivePaths(archiveID)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return Pair{}, fmt.Errorf("read archived certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return Pair{}, fmt.Errorf("read archived key: %w", err)
	}
	pair, err := parsePair(certPEM, keyPEM)
	if err != nil {
		return Pair{}, fmt.Errorf("validate archived pair: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if err := s.replaceLocked(pair, certPEM, keyPEM); err != nil {
		return Pair{}, err
	}
	s.report("restored IdP certificate %s from archive %s", pair.Fingerprint, archiveID)
	return pair, nil
}

// Archives returns all complete, valid archived pairs, newest first.
func (s *Store) Archives() ([]Archive, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	matches, err := filepath.Glob(filepath.Join(s.layout.CertificateArchive, "*-idp.crt"))
	if err != nil {
		return nil, err
	}
	archives := make([]Archive, 0, len(matches))
	for _, certPath := range matches {
		base := filepath.Base(certPath)
		id := strings.TrimSuffix(base, "-idp.crt")
		if !archiveIDPattern.MatchString(id) {
			continue
		}
		keyPath := filepath.Join(s.layout.CertificateArchive, id+"-idp.key")
		pair, err := loadPair(certPath, keyPath)
		if err != nil {
			continue
		}
		archives = append(archives, Archive{
			ID: id, Fingerprint: pair.Fingerprint,
			CertificatePath: certPath, KeyPath: keyPath,
			NotBefore: pair.NotBefore, NotAfter: pair.NotAfter,
		})
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].ID > archives[j].ID })
	return archives, nil
}

func (s *Store) replaceLocked(pair Pair, certPEM, keyPEM []byte) error {
	stagedCert, err := writeTemp(s.layout.Certificates, ".idp-new-*.crt", certPEM)
	if err != nil {
		return err
	}
	defer os.Remove(stagedCert)
	stagedKey, err := writeTemp(s.layout.Certificates, ".idp-new-*.key", keyPEM)
	if err != nil {
		return err
	}
	defer os.Remove(stagedKey)

	archiveID, err := s.newArchiveID()
	if err != nil {
		return err
	}
	archiveCert, archiveKey := s.archivePaths(archiveID)
	activeCert, activeKey := s.layout.ActiveCertificate(), s.layout.ActiveKey()

	if err := s.rename(activeCert, archiveCert); err != nil {
		return fmt.Errorf("archive active certificate: %w", err)
	}
	if err := s.rename(activeKey, archiveKey); err != nil {
		restoreErr := s.rename(archiveCert, activeCert)
		return errors.Join(fmt.Errorf("archive active key: %w", err), restoreErr)
	}

	restoreOriginal := func() error {
		_ = os.Remove(activeCert)
		_ = os.Remove(activeKey)
		return errors.Join(
			s.rename(archiveCert, activeCert),
			s.rename(archiveKey, activeKey),
		)
	}
	if err := s.rename(stagedCert, activeCert); err != nil {
		return errors.Join(fmt.Errorf("activate certificate: %w", err), restoreOriginal())
	}
	if err := s.rename(stagedKey, activeKey); err != nil {
		return errors.Join(fmt.Errorf("activate key: %w", err), restoreOriginal())
	}
	s.active = pair
	return nil
}

func (s *Store) archivePaths(id string) (string, string) {
	return filepath.Join(s.layout.CertificateArchive, id+"-idp.crt"),
		filepath.Join(s.layout.CertificateArchive, id+"-idp.key")
}

func (s *Store) newArchiveID() (string, error) {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return s.now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(random), nil
}

func generatePair(now time.Time) (Pair, []byte, []byte, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return Pair{}, nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return Pair{}, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Test Identity Provider",
			Organization: []string{"Test Identity Provider"},
		},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return Pair{}, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return Pair{}, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := parsePair(certPEM, keyPEM)
	return pair, certPEM, keyPEM, err
}

func loadPair(certPath, keyPath string) (Pair, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return Pair{}, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return Pair{}, err
	}
	return parsePair(certPEM, keyPEM)
}

func parsePair(certPEM, keyPEM []byte) (Pair, error) {
	tlsPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return Pair{}, err
	}
	if len(tlsPair.Certificate) != 1 {
		return Pair{}, fmt.Errorf("expected exactly one certificate")
	}
	certificate, err := x509.ParseCertificate(tlsPair.Certificate[0])
	if err != nil {
		return Pair{}, err
	}
	signer, ok := tlsPair.PrivateKey.(crypto.Signer)
	if !ok {
		return Pair{}, fmt.Errorf("private key is not a signer")
	}
	certPublic, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return Pair{}, err
	}
	signerPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return Pair{}, err
	}
	if !strings.EqualFold(hex.EncodeToString(certPublic), hex.EncodeToString(signerPublic)) {
		return Pair{}, fmt.Errorf("certificate and private key do not match")
	}
	sum := sha256.Sum256(certificate.Raw)
	tlsPair.Leaf = certificate
	return Pair{
		Certificate: certificate,
		Signer:      signer,
		TLS:         tlsPair,
		Fingerprint: hex.EncodeToString(sum[:]),
		NotBefore:   certificate.NotBefore,
		NotAfter:    certificate.NotAfter,
	}, nil
}

func writePair(layout storage.Layout, certPEM, keyPEM []byte) error {
	if err := storage.WriteAtomic(layout.ActiveCertificate(), 0o600, func(writer io.Writer) error {
		_, err := writer.Write(certPEM)
		return err
	}); err != nil {
		return err
	}
	if err := storage.WriteAtomic(layout.ActiveKey(), 0o600, func(writer io.Writer) error {
		_, err := writer.Write(keyPEM)
		return err
	}); err != nil {
		_ = os.Remove(layout.ActiveCertificate())
		return err
	}
	return nil
}

func writeTemp(directory, pattern string, contents []byte) (string, error) {
	file, err := os.CreateTemp(directory, pattern)
	if err != nil {
		return "", err
	}
	path := file.Name()
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(path)
	}
	if err := file.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	if _, err := file.Write(contents); err != nil {
		cleanup()
		return "", err
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}
