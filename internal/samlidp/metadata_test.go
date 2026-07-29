package samlidp_test

import (
	"bytes"
	"encoding/xml"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/crewjam/saml"

	"testidp/internal/certs"
	"testidp/internal/samlidp"
	"testidp/internal/storage"
)

func TestGenerateMetadataUsesActiveCertificateAndPublicURLs(t *testing.T) {
	layout := storage.NewLayout(filepath.Join(t.TempDir(), "config.toml"))
	store, err := certs.Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	pair := store.Active()
	base, _ := url.Parse("http://idp.example.test:8080")
	xmlBytes, err := samlidp.GenerateMetadata(base, pair)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor saml.EntityDescriptor
	if err := xml.Unmarshal(xmlBytes, &descriptor); err != nil {
		t.Fatal(err)
	}
	if descriptor.EntityID != "http://idp.example.test:8080/entity" {
		t.Fatalf("entity ID=%q", descriptor.EntityID)
	}
	if !descriptor.ValidUntil.Equal(pair.NotAfter) {
		t.Fatalf("validUntil=%s want certificate expiry %s", descriptor.ValidUntil, pair.NotAfter)
	}
	if len(descriptor.IDPSSODescriptors) != 1 ||
		len(descriptor.IDPSSODescriptors[0].SingleSignOnServices) != 2 {
		t.Fatalf("descriptor=%#v", descriptor)
	}
	services := descriptor.IDPSSODescriptors[0].SingleSignOnServices
	for index, service := range services {
		if service.Location != "http://idp.example.test:8080/saml/sso" {
			t.Fatalf("SSO service %d location=%q", index, service.Location)
		}
	}
}

func TestEntityIDUsesWellKnownEntityRoute(t *testing.T) {
	base, err := url.Parse("https://idp.example.test/test-idp")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := samlidp.EntityID(base), "https://idp.example.test/test-idp/entity"; got != want {
		t.Fatalf("EntityID()=%q want %q", got, want)
	}
}

func TestGenerateMetadataIsStableForOneActiveCertificate(t *testing.T) {
	layout := storage.NewLayout(filepath.Join(t.TempDir(), "config.toml"))
	store, err := certs.Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse("http://idp.example.test:8080")
	first, err := samlidp.GenerateMetadata(base, store.Active())
	if err != nil {
		t.Fatal(err)
	}
	second, err := samlidp.GenerateMetadata(base, store.Active())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("metadata changed without a certificate change")
	}
}
