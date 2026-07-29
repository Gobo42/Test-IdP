package sps

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/crewjam/saml"
	xrv "github.com/mattermost/xml-roundtrip-validator"
)

const maxMetadataBytes = 2 << 20

const unspecifiedNameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"

// ExtractedCertificate is a validated certificate extracted from metadata.
type ExtractedCertificate struct {
	Use         string
	Fingerprint string
	Certificate *x509.Certificate
	PEM         []byte
}

// ImportMetadata validates and normalizes one SP EntityDescriptor.
func ImportMetadata(input []byte, name string) (*ServiceProvider, []ExtractedCertificate, error) {
	slug, err := SlugFromName(name)
	if err != nil {
		return nil, nil, err
	}
	if len(input) == 0 || len(input) > maxMetadataBytes {
		return nil, nil, fmt.Errorf("metadata must be between 1 byte and 2 MiB")
	}
	if err := xrv.Validate(bytes.NewReader(input)); err != nil {
		return nil, nil, fmt.Errorf("validate metadata XML: %w", err)
	}
	var descriptor saml.EntityDescriptor
	if err := xml.Unmarshal(input, &descriptor); err != nil {
		return nil, nil, fmt.Errorf("parse metadata XML: %w", err)
	}
	if descriptor.EntityID == "" {
		return nil, nil, fmt.Errorf("metadata entity ID is required")
	}
	if len(descriptor.SPSSODescriptors) != 1 {
		return nil, nil, fmt.Errorf("metadata must contain exactly one SPSSODescriptor")
	}
	sso := descriptor.SPSSODescriptors[0]
	nameIDFormat := unspecifiedNameIDFormat
	if len(sso.NameIDFormats) > 0 {
		nameIDFormat = string(sso.NameIDFormats[0])
	}
	nameIDSource := AttributeUsername
	if nameIDFormat == PersistentNameIDFormat {
		nameIDSource = AttributeNameIdentifier
	}
	requireSignedAuthnRequest := sso.AuthnRequestsSigned != nil &&
		*sso.AuthnRequestsSigned
	sp := &ServiceProvider{
		Name: name, Slug: slug, EntityID: descriptor.EntityID,
		Source:                    "imported",
		NameIDSource:              nameIDSource,
		NameIDFormat:              nameIDFormat,
		SigningMode:               SignBoth,
		CanonicalizationMethod:    DefaultCanonicalizationMethod,
		RequireSignedAuthnRequest: requireSignedAuthnRequest,
		AttributeMappings:         StandardAttributeMappings(true),
	}
	for _, endpoint := range sso.AssertionConsumerServices {
		isDefault := endpoint.IsDefault != nil && *endpoint.IsDefault
		sp.ACS = append(sp.ACS, ACSEndpoint{
			Binding: endpoint.Binding, Location: endpoint.Location,
			Index: endpoint.Index, IsDefault: isDefault,
		})
	}

	var certificates []ExtractedCertificate
	seen := make(map[string]struct{})
	for _, descriptor := range sso.KeyDescriptors {
		if descriptor.Use != "" && descriptor.Use != "signing" {
			continue
		}
		for _, encoded := range descriptor.KeyInfo.X509Data.X509Certificates {
			extracted, err := parseMetadataCertificate(encoded.Data, "signing")
			if err != nil {
				return nil, nil, err
			}
			if _, exists := seen[extracted.Fingerprint]; exists {
				continue
			}
			seen[extracted.Fingerprint] = struct{}{}
			certificates = append(certificates, extracted)
			sp.SigningCertificates = append(sp.SigningCertificates, extracted.Certificate)
		}
	}
	if err := ValidateDefinition(sp); err != nil {
		return nil, nil, fmt.Errorf("validate imported metadata: %w", err)
	}
	return sp, certificates, nil
}

func parseMetadataCertificate(raw, use string) (ExtractedCertificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), ""))
	if err != nil {
		return ExtractedCertificate{}, fmt.Errorf("decode %s certificate: %w", use, err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return ExtractedCertificate{}, fmt.Errorf("parse %s certificate: %w", use, err)
	}
	sum := sha256.Sum256(certificate.Raw)
	return ExtractedCertificate{
		Use: use, Certificate: certificate,
		Fingerprint: hex.EncodeToString(sum[:]),
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}
