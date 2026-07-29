package samlidp_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"testidp/internal/samlidp"
	"testidp/internal/sps"
)

const (
	validIssuer = "https://sp.example.test/metadata"
	validACS    = "https://sp.example.test/acs"
	validSSO    = "http://idp.example.test/saml/sso"
)

func TestValidateAuthnRequest(t *testing.T) {
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		issuer      string
		acs         string
		destination string
		issued      time.Time
		wantError   string
	}{
		{name: "valid", issuer: validIssuer, acs: validACS, destination: validSSO, issued: now},
		{name: "unknown issuer", issuer: "https://unknown.example/metadata", acs: validACS, destination: validSSO, issued: now, wantError: "unknown service provider"},
		{name: "unregistered ACS", issuer: validIssuer, acs: "https://attacker.example/acs", destination: validSSO, issued: now, wantError: "ACS is not registered"},
		{name: "wrong destination", issuer: validIssuer, acs: validACS, destination: "http://other.example/sso", issued: now, wantError: "destination"},
		{name: "expired", issuer: validIssuer, acs: validACS, destination: validSSO, issued: now.Add(-10 * time.Minute), wantError: "issue instant"},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := decodedRequest(t, authnXML(test.issued, "_request-"+string(rune('a'+index)), test.issuer, test.acs, test.destination))
			validator := samlidp.NewValidator(validSSO, samlidp.NewReplayCache(func() time.Time { return now }), func() time.Time { return now })
			_, assessment, err := validator.Validate(context.Background(), request, spSnapshot(false))
			if test.wantError == "" && err != nil {
				t.Fatal(err)
			}
			if test.wantError == "" && assessment.Status != samlidp.SignatureUnsigned {
				t.Fatalf("signature status=%q want unsigned", assessment.Status)
			}
			if test.wantError != "" && (err == nil || !strings.Contains(err.Error(), test.wantError)) {
				t.Fatalf("err=%v want %q", err, test.wantError)
			}
		})
	}
}

func TestReplayIsRejected(t *testing.T) {
	now := time.Now().UTC()
	request := decodedRequest(t, authnXML(now, "_replay", validIssuer, validACS, validSSO))
	validator := samlidp.NewValidator(validSSO, samlidp.NewReplayCache(func() time.Time { return now }), func() time.Time { return now })
	if _, _, err := validator.Validate(context.Background(), request, spSnapshot(false)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validator.Validate(context.Background(), request, spSnapshot(false)); err == nil {
		t.Fatal("replayed request accepted")
	}
}

func TestValidatedRequestContainsDeepCopiedMappings(t *testing.T) {
	now := time.Now().UTC()
	request := decodedRequest(t, authnXML(now, "_mapping-clone", validIssuer, validACS, validSSO))
	snapshot := spSnapshot(false)
	original := snapshot.ByEntity[validIssuer]
	original.AttributeMappings = sps.StandardAttributeMappings(true)
	validator := samlidp.NewValidator(
		validSSO, samlidp.NewReplayCache(func() time.Time { return now }), func() time.Time { return now },
	)
	validated, _, err := validator.Validate(context.Background(), request, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	validated.SP.AttributeMappings[0].Claim = "mutated"
	if original.AttributeMappings[0].Claim == "mutated" {
		t.Fatal("validated SP mapping mutated source snapshot")
	}
}

func TestRedirectSignature(t *testing.T) {
	now := time.Now().UTC()
	privateKey, certificate := signingPair(t)
	xmlText := authnXML(now, "_signed", validIssuer, validACS, validSSO)
	var compressed bytes.Buffer
	writer, _ := flate.NewWriter(&compressed, flate.DefaultCompression)
	_, _ = writer.Write([]byte(xmlText))
	_ = writer.Close()
	rawRequest := url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))
	rawAlgorithm := url.QueryEscape("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
	signed := "SAMLRequest=" + rawRequest + "&RelayState=opaque&SigAlg=" + rawAlgorithm
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	target := "/saml/sso?" + signed + "&Signature=" +
		url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
	httpRequest := httptest.NewRequest(http.MethodGet, target, nil)
	decoded, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), httpRequest, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := spSnapshot(true)
	snapshot.ByEntity[validIssuer].SigningCertificates = []*x509.Certificate{certificate}
	validator := samlidp.NewValidator(validSSO, samlidp.NewReplayCache(func() time.Time { return now }), func() time.Time { return now })
	if _, assessment, err := validator.Validate(context.Background(), decoded, snapshot); err != nil {
		t.Fatalf("valid signed request rejected: %v", err)
	} else if assessment.Status != samlidp.SignatureValid {
		t.Fatalf("signature status=%q want valid", assessment.Status)
	}
}

func TestPOSTXMLSignature(t *testing.T) {
	now := time.Now().UTC()
	privateKey, certificate := signingPair(t)
	document := etree.NewDocument()
	if err := document.ReadFromString(authnXML(now, "_post-signed", validIssuer, validACS, validSSO)); err != nil {
		t.Fatal(err)
	}
	signing, err := dsig.NewSigningContext(privateKey, [][]byte{certificate.Raw})
	if err != nil {
		t.Fatal(err)
	}
	signing.IdAttribute = "ID"
	if err := signing.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		t.Fatal(err)
	}
	signed, err := signing.SignEnveloped(document.Root())
	if err != nil {
		t.Fatal(err)
	}
	document.SetRoot(signed)
	wire, err := document.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(wire)}}
	httpRequest := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(form.Encode()))
	httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decoded, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), httpRequest, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := spSnapshot(true)
	snapshot.ByEntity[validIssuer].SigningCertificates = []*x509.Certificate{certificate}
	validator := samlidp.NewValidator(validSSO,
		samlidp.NewReplayCache(func() time.Time { return now }),
		func() time.Time { return now })
	if _, assessment, err := validator.Validate(context.Background(), decoded, snapshot); err != nil {
		t.Fatalf("valid POST XML signature rejected: %v", err)
	} else if assessment.Status != samlidp.SignatureValid {
		t.Fatalf("signature status=%q want valid", assessment.Status)
	}
}

func TestAuthnRequestSignatureAssessmentAndPolicy(t *testing.T) {
	now := time.Now().UTC()
	request := decodedRequest(t, authnXML(
		now, "_observed-invalid", validIssuer, validACS, validSSO,
	))
	request.RawSigAlg = url.QueryEscape(
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
	)
	request.RawSignature = "not-base64"
	request.Binding = samlidp.RedirectBinding

	validator := samlidp.NewValidator(validSSO, nil, func() time.Time { return now })
	if _, assessment, err := validator.Validate(
		context.Background(), request, spSnapshot(false),
	); err != nil {
		t.Fatalf("optional invalid signature rejected: %v", err)
	} else {
		if assessment.Status != samlidp.SignatureInvalid {
			t.Fatalf("signature status=%q want invalid", assessment.Status)
		}
		if assessment.Reason == "" {
			t.Fatal("invalid signature reason is blank")
		}
	}
	request.AuthnRequest.Destination = "http://wrong.example.test/saml/sso"
	if _, assessment, err := validator.Validate(
		context.Background(), request, spSnapshot(false),
	); err == nil || !strings.Contains(err.Error(), "destination") {
		t.Fatalf("optional invalid signature bypassed destination validation: %v", err)
	} else if assessment.Status != samlidp.SignatureInvalid {
		t.Fatalf("signature status=%q want invalid", assessment.Status)
	}
	request.AuthnRequest.Destination = validSSO

	if _, assessment, err := validator.Validate(
		context.Background(), request, spSnapshot(true),
	); err == nil {
		t.Fatal("required invalid signature accepted")
	} else if assessment.Status != samlidp.SignatureInvalid {
		t.Fatalf("signature status=%q want invalid", assessment.Status)
	}

	unsigned := decodedRequest(t, authnXML(
		now, "_required-unsigned", validIssuer, validACS, validSSO,
	))
	if _, assessment, err := validator.Validate(
		context.Background(), unsigned, spSnapshot(true),
	); err == nil {
		t.Fatal("required unsigned request accepted")
	} else if assessment.Status != samlidp.SignatureUnsigned {
		t.Fatalf("signature status=%q want unsigned", assessment.Status)
	}
}

func decodedRequest(t *testing.T, xml string) *samlidp.Request {
	t.Helper()
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(xml))}}
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decoded, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), request, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func spSnapshot(requireSignature bool) *sps.Snapshot {
	sp := &sps.ServiceProvider{
		Name: "Example SP", Slug: "example-sp", EntityID: validIssuer, Source: "manual",
		NameIDSource: "username", NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode: sps.SignAssertion, RequireSignedAuthnRequest: requireSignature,
		ACS: []sps.ACSEndpoint{{Binding: sps.HTTPPostBinding, Location: validACS, Index: 0, IsDefault: true}},
	}
	return &sps.Snapshot{
		ByEntity: map[string]*sps.ServiceProvider{validIssuer: sp},
		BySlug:   map[string]*sps.ServiceProvider{"example-sp": sp},
	}
}

func authnXML(issued time.Time, id, issuer, acs, destination string) string {
	return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id + `" Version="2.0" IssueInstant="` + issued.Format(time.RFC3339Nano) + `" Destination="` + destination + `" AssertionConsumerServiceURL="` + acs + `" ProtocolBinding="` + sps.HTTPPostBinding + `"><saml:Issuer>` + issuer + `</saml:Issuer></samlp:AuthnRequest>`
}

func signingPair(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Example SP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, certificate
}
