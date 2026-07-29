package sps_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"testidp/internal/sps"
)

func TestImportMetadataNormalizesACSAndSigningCertificates(t *testing.T) {
	xml := validMetadataXML(t)
	sp, certificates, err := sps.ImportMetadata(xml, "Example Test SP")
	if err != nil {
		t.Fatal(err)
	}
	if sp.EntityID != "https://sp.example.test/metadata" {
		t.Fatalf("entity ID=%q", sp.EntityID)
	}
	if sp.Slug != "example-test-sp" {
		t.Fatalf("slug=%q, want example-test-sp", sp.Slug)
	}
	if len(sp.ACS) != 2 || len(certificates) != 1 || certificates[0].Use != "signing" {
		t.Fatalf("sp=%#v certificates=%#v", sp, certificates)
	}
	if sp.Source != "imported" || sp.SigningMode != sps.SignBoth ||
		sp.CanonicalizationMethod != sps.CanonicalizationExclusive10 ||
		sp.NameIDFormat != "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" ||
		sp.RequireSignedAuthnRequest {
		t.Fatalf("defaults=%#v", sp)
	}
	if len(sp.SigningCertificates) != 1 {
		t.Fatalf("normalized signing certs=%d, want 1", len(sp.SigningCertificates))
	}
	if want := sps.StandardAttributeMappings(true); !reflect.DeepEqual(sp.AttributeMappings, want) {
		t.Fatalf("mapping defaults:\nwant %#v\ngot  %#v", want, sp.AttributeMappings)
	}
	if sp.ReleasedAttributes != nil {
		t.Fatalf("legacy defaults retained=%#v", sp.ReleasedAttributes)
	}
}

func TestImportMetadataUsesFirstNameIDFormatAndSignedRequestPolicy(t *testing.T) {
	const (
		persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		transient  = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	)
	input := metadataWithDescriptorOptions(t, "true", persistent, transient)
	sp, certificates, err := sps.ImportMetadata(input, "Secure Test SP")
	if err != nil {
		t.Fatal(err)
	}
	if sp.SigningMode != sps.SignBoth {
		t.Fatalf("signing mode=%q, want both", sp.SigningMode)
	}
	if sp.NameIDFormat != persistent {
		t.Fatalf("NameID format=%q, want first %q", sp.NameIDFormat, persistent)
	}
	if sp.NameIDSource != sps.AttributeNameIdentifier {
		t.Fatalf("NameID source=%q, want Name Identifier", sp.NameIDSource)
	}
	if !sp.RequireSignedAuthnRequest {
		t.Fatal("AuthnRequestsSigned=true was not enforced")
	}
	if len(certificates) != 1 || len(sp.SigningCertificates) != 1 {
		t.Fatalf("extracted=%d attached=%d, want 1 each",
			len(certificates), len(sp.SigningCertificates))
	}
}

func TestImportMetadataSignedRequestFalseAndAbsentRemainOptional(t *testing.T) {
	for _, test := range []struct {
		name, value string
	}{
		{name: "false", value: "false"},
		{name: "absent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := metadataWithDescriptorOptions(t, test.value)
			sp, _, err := sps.ImportMetadata(input, "Optional Test SP")
			if err != nil {
				t.Fatal(err)
			}
			if sp.RequireSignedAuthnRequest {
				t.Fatal("signed AuthnRequests unexpectedly required")
			}
			const unspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
			if sp.NameIDFormat != unspecified {
				t.Fatalf("NameID format=%q, want %q", sp.NameIDFormat, unspecified)
			}
		})
	}
}

func TestStoreImportRequiredSignatureWithoutCertificateWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	input := metadataWithoutSigningKey(
		t,
		metadataWithDescriptorOptions(
			t,
			"true",
			"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
		),
	)
	before := snapshotFiles(t, filepath.Dir(dir))
	if err := store.Import(input, "Missing Key SP"); err == nil ||
		!strings.Contains(err.Error(), "signing certificate") {
		t.Fatalf("missing signing certificate error=%v", err)
	}
	after := snapshotFiles(t, filepath.Dir(dir))
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("rejected import wrote files:\nbefore %#v\nafter  %#v", before, after)
	}
}

func TestImportMetadataRejectsOversizedAndMalformedXML(t *testing.T) {
	oversized := make([]byte, 2<<20+1)
	if _, _, err := sps.ImportMetadata(oversized, "Large"); err == nil {
		t.Fatal("oversized metadata accepted")
	}
	if _, _, err := sps.ImportMetadata([]byte("<EntityDescriptor>"), "Broken"); err == nil {
		t.Fatal("malformed metadata accepted")
	}
}

func TestImportMetadataRejectsNameWithoutUsableSlug(t *testing.T) {
	if sp, _, err := sps.ImportMetadata(validMetadataXML(t), "!!!"); err == nil ||
		!strings.Contains(err.Error(), "Name") || sp != nil {
		t.Fatalf("ImportMetadata unusable Name returned sp=%#v error=%v", sp, err)
	}
}

func TestStoreImportWritesNothingWhenMetadataIsInvalid(t *testing.T) {
	dir := t.TempDir()
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotFiles(t, filepath.Dir(dir))
	if err := store.Import([]byte(`<EntityDescriptor entityID="">`), "Broken"); err == nil {
		t.Fatal("expected import error")
	}
	after := snapshotFiles(t, filepath.Dir(dir))
	if len(before) != len(after) {
		t.Fatalf("invalid import wrote files: before=%#v after=%#v", before, after)
	}
}

func TestStoreImportPersistsNormalizedDefinitionMetadataAndCertificate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Import(validMetadataXML(t), "Example SP"); err != nil {
		t.Fatal(err)
	}
	sp, ok := store.ByEntityID("https://sp.example.test/metadata")
	if !ok {
		t.Fatal("imported SP not loaded")
	}
	if len(sp.SigningCertificates) != 1 {
		t.Fatalf("signing certs=%d", len(sp.SigningCertificates))
	}
	for _, path := range []string{
		filepath.Join(dir, "example-sp.toml"),
		filepath.Join(dir, "example-sp-metadata.xml"),
		filepath.Join(filepath.Dir(dir), "certificates", "service-providers", "example-sp", "signing-1.crt"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

func TestStoreImportDerivesSlugAndRejectsDerivedConflict(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	metadata := validMetadataXML(t)
	if err := store.Import(metadata, "Uploaded SP"); err != nil {
		t.Fatal(err)
	}
	if _, exists := store.Snapshot().BySlug["uploaded-sp"]; !exists {
		t.Fatal("derived slug was not published")
	}
	before := store.Snapshot()
	if err := store.Import(metadata, "Uploaded-SP"); err == nil ||
		!strings.Contains(err.Error(), "Name") {
		t.Fatalf("derived conflict error=%v, want Name conflict", err)
	}
	if store.Snapshot() != before {
		t.Fatal("conflicting import changed live snapshot")
	}
}

func TestStoreImportRejectsDanglingSlugOwnedDestination(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "service-providers")
	store, err := sps.Open(dir, knownClaims, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "uploaded-sp.toml")
	if err := os.Symlink(filepath.Join(dir, "missing"), target); err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	if err := store.Import(validMetadataXML(t), "Uploaded SP"); err == nil ||
		!strings.Contains(err.Error(), "Name") {
		t.Fatalf("dangling import destination error=%v, want Name conflict", err)
	}
	if store.Snapshot() != before {
		t.Fatal("dangling import destination changed live snapshot")
	}
	if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("import replaced dangling destination: info=%v error=%v", info, err)
	}
}

func validMetadataXML(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Example SP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Example SP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := base64.StdEncoding.EncodeToString(der)
	return []byte(fmt.Sprintf(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.test/metadata">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:AssertionConsumerService Binding="%s" Location="https://sp.example.test/acs" index="0" isDefault="true"/>
    <md:AssertionConsumerService Binding="%s" Location="https://sp.example.test/acs-redirect" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`, certificate, sps.HTTPPostBinding, sps.HTTPRedirectBinding))
}

func metadataWithDescriptorOptions(
	t *testing.T,
	authnRequestsSigned string,
	nameIDFormats ...string,
) []byte {
	t.Helper()
	input := string(validMetadataXML(t))
	const opening = `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`
	attribute := ""
	if authnRequestsSigned != "" {
		attribute = ` AuthnRequestsSigned="` + authnRequestsSigned + `"`
	}
	var formats strings.Builder
	for _, format := range nameIDFormats {
		fmt.Fprintf(&formats, "    <md:NameIDFormat>%s</md:NameIDFormat>\n", format)
	}
	replacement := `<md:SPSSODescriptor` + attribute +
		` protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		"\n" + formats.String()
	updated := strings.Replace(input, opening, replacement, 1)
	if updated == input {
		t.Fatal("SPSSODescriptor fixture opening was not replaced")
	}
	return []byte(updated)
}

func metadataWithoutSigningKey(t *testing.T, input []byte) []byte {
	t.Helper()
	text := string(input)
	start := strings.Index(text, "    <md:KeyDescriptor")
	end := strings.Index(text, "</md:KeyDescriptor>")
	if start < 0 || end < start {
		t.Fatal("signing KeyDescriptor fixture missing")
	}
	end += len("</md:KeyDescriptor>")
	return []byte(text[:start] + text[end:])
}

func snapshotFiles(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			relative, _ := filepath.Rel(root, path)
			paths = append(paths, relative)
		}
		return nil
	})
	return paths
}
