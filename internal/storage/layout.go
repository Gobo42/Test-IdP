package storage

import (
	"fmt"
	"os"
	"path/filepath"
)

// Layout contains every persistent path used by the application.
type Layout struct {
	Config             string
	Root               string
	Users              string
	PersistentNameIDs  string
	NameIDTransaction  string
	SPs                string
	Certificates       string
	CertificateArchive string
	SPCertificates     string
	Logs               string
	DebugLog           string
	AuthLog            string
}

// NewLayout resolves the data directory relative to the configuration file.
func NewLayout(configPath string) Layout {
	configPath = filepath.Clean(configPath)
	root := filepath.Join(filepath.Dir(configPath), "data")
	certs := filepath.Join(root, "certificates")
	logs := filepath.Join(root, "logs")
	return Layout{
		Config:             configPath,
		Root:               root,
		Users:              filepath.Join(root, "users.txt"),
		PersistentNameIDs:  filepath.Join(root, "persistent-nameids.toml"),
		NameIDTransaction:  filepath.Join(root, ".persistent-nameid-transaction.toml"),
		SPs:                filepath.Join(root, "service-providers"),
		Certificates:       certs,
		CertificateArchive: filepath.Join(certs, "archive"),
		SPCertificates:     filepath.Join(certs, "service-providers"),
		Logs:               logs,
		DebugLog:           filepath.Join(logs, "debug.log"),
		AuthLog:            filepath.Join(logs, "auth.log"),
	}
}

// ActiveCertificate returns the active IdP certificate path.
func (l Layout) ActiveCertificate() string {
	return filepath.Join(l.Certificates, "idp.crt")
}

// ActiveKey returns the active IdP private key path.
func (l Layout) ActiveKey() string {
	return filepath.Join(l.Certificates, "idp.key")
}

// Ensure creates all persistent directories with owner-only permissions.
func (l Layout) Ensure() error {
	dirs := []string{
		l.Root,
		l.SPs,
		l.Certificates,
		l.CertificateArchive,
		l.SPCertificates,
		l.Logs,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	return nil
}
