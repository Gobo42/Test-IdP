package app_test

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"testidp/internal/app"
	"testidp/internal/sps"
	"testidp/internal/storage"
)

func TestEndToEndSPInitiatedSSO(t *testing.T) {
	captured := make(chan string, 1)
	acs := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if err := request.ParseForm(); err != nil {
			http.Error(response, err.Error(), http.StatusBadRequest)
			return
		}
		captured <- request.PostForm.Get("SAMLResponse")
		response.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(acs.Close)

	idp := httptest.NewUnstartedServer(nil)
	idpURL := "http://" + idp.Listener.Addr().String()
	_, portText, err := net.SplitHostPort(idp.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	configPath := writeConfig(t, fmt.Sprintf(
		"port = %s\npublic_base_url = %q\n", portText, idpURL,
	))
	spKey := prepareEndToEndFiles(t, storage.NewLayout(configPath), acs.URL)
	application, err := app.New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Close() })
	idp.Config.Handler = application.Handler()
	idp.Start()
	t.Cleanup(idp.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	renameEndToEndSPThroughAdmin(
		t, client, idpURL, application.Layout(), acs.URL,
	)
	rootResponse, err := client.Get(idpURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	rootBody := readResponse(t, rootResponse)
	csrf := hiddenField(t, rootBody, "csrf_token")
	loginResponse, err := client.PostForm(idpURL+"/login", url.Values{
		"identifier": {"alice"}, "password": {"secret"}, "csrf_token": {csrf},
	})
	if err != nil {
		t.Fatal(err)
	}
	if body := readResponse(t, loginResponse); !strings.Contains(body, "Signed in as Alice Example") {
		t.Fatalf("login body=%s", body)
	}
	sessionCookie := ""
	idpParsed, _ := url.Parse(idpURL)
	for _, cookie := range jar.Cookies(idpParsed) {
		if cookie.Name == "testidp_session" {
			sessionCookie = cookie.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("session cookie missing")
	}

	target := signedRedirectURL(t, idpURL, acs.URL, spKey)
	interstitialResponse, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	interstitial := readResponse(t, interstitialResponse)
	if !strings.Contains(interstitial, `data-countdown-seconds="10"`) {
		t.Fatalf("countdown missing: %s", interstitial)
	}
	if !strings.Contains(interstitial, "Renamed End-to-end SP") {
		t.Fatalf("renamed SP missing from interstitial: %s", interstitial)
	}
	encodedResponse := hiddenField(t, interstitial, "SAMLResponse")
	relayState := hiddenField(t, interstitial, "RelayState")
	acsResponse, err := client.PostForm(acs.URL, url.Values{
		"SAMLResponse": {encodedResponse}, "RelayState": {relayState},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = acsResponse.Body.Close()
	select {
	case posted := <-captured:
		if posted != encodedResponse {
			t.Fatal("ACS received a different SAML response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ACS did not receive SAML response")
	}

	assertion := validateEndToEndAssertion(t, application.Layout(), encodedResponse)
	if assertion.Subject == nil || assertion.Subject.NameID == nil ||
		assertion.Subject.NameID.Value != "alice" {
		t.Fatalf("subject=%#v", assertion.Subject)
	}
	gotAttributes := make(map[string][]string)
	gotMetadata := make(map[string][2]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			gotMetadata[attribute.Name] = [2]string{attribute.FriendlyName, attribute.NameFormat}
			for _, value := range attribute.Values {
				gotAttributes[attribute.Name] = append(gotAttributes[attribute.Name], value.Value)
			}
		}
	}
	wantAttributes := map[string][]string{
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier": {"alice-id"},
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name":           {"alice"},
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname":      {"Alice Example"},
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress":   {"alice@example.test"},
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn":            {"alice@example.test"},
		"http://schemas.xmlsoap.org/claims/Group":                              {"admins"},
	}
	if !reflect.DeepEqual(gotAttributes, wantAttributes) {
		t.Fatalf("attributes=%#v want=%#v", gotAttributes, wantAttributes)
	}
	for index, mapping := range sps.StandardAttributeMappings(true) {
		if got := gotMetadata[mapping.Claim]; got != [2]string{mapping.Name, mapping.Format} {
			t.Fatalf("attribute %d metadata=%#v want FriendlyName=%q NameFormat=%q",
				index, got, mapping.Name, mapping.Format)
		}
	}

	authLog := readFile(t, application.Layout().AuthLog)
	position := 0
	for _, event := range []string{
		"request received", "request validated", "session reused",
		"response signed", "ACS handoff prepared",
	} {
		next := strings.Index(authLog[position:], event)
		if next < 0 {
			t.Fatalf("missing ordered event %q in %s", event, authLog)
		}
		position += next + len(event)
	}
	allLogs := readFile(t, application.Layout().DebugLog) + authLog
	for label, forbidden := range map[string]string{
		"password": "secret", "private key": "PRIVATE KEY",
		"session cookie": sessionCookie, "SAML response": encodedResponse,
	} {
		if strings.Contains(allLogs, forbidden) {
			t.Fatalf("logs contain %s", label)
		}
	}
}

func renameEndToEndSPThroughAdmin(
	t *testing.T,
	client *http.Client,
	idpURL string,
	layout storage.Layout,
	acsURL string,
) {
	t.Helper()
	editResponse, err := client.Get(idpURL + "/admin/service-providers/e2e-sp/edit")
	if err != nil {
		t.Fatal(err)
	}
	editBody := readResponse(t, editResponse)
	values := url.Values{
		"csrf_token":                   {hiddenField(t, editBody, "csrf_token")},
		"name":                         {"Renamed End-to-end SP"},
		"entity_id":                    {"https://sp.example.test/metadata"},
		"acs_url":                      {acsURL},
		"acs_binding":                  {sps.HTTPPostBinding},
		"name_id_source":               {sps.AttributeUsername},
		"name_id_format":               {"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"},
		"sign_assertion":               {"true"},
		"sign_response":                {"true"},
		"canonicalization_method":      {sps.CanonicalizationExclusive10},
		"mapping_count":                {strconv.Itoa(len(sps.StandardAttributeMappings(true)))},
		"require_signed_authn_request": {"true"},
	}
	for index, mapping := range sps.StandardAttributeMappings(true) {
		values.Add("mapping_name", mapping.Name)
		values.Add("mapping_claim", mapping.Claim)
		values.Add("mapping_format", mapping.Format)
		values.Set(fmt.Sprintf("mapping_enabled_%d", index), "true")
	}
	saveResponse, err := client.PostForm(
		idpURL+"/admin/service-providers/e2e-sp", values,
	)
	if err != nil {
		t.Fatal(err)
	}
	if body := readResponse(t, saveResponse); !strings.Contains(body, "Renamed End-to-end SP") {
		t.Fatalf("renamed SP missing after admin save: %s", body)
	}
	if _, err := os.Stat(filepath.Join(layout.SPs, "e2e-sp.toml")); !os.IsNotExist(err) {
		t.Fatalf("old e2e SP definition remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(
		layout.SPs, "renamed-end-to-end-sp.toml",
	)); err != nil {
		t.Fatalf("renamed e2e SP definition missing: %v", err)
	}
	newEdit, err := client.Get(
		idpURL + "/admin/service-providers/renamed-end-to-end-sp/edit",
	)
	if err != nil {
		t.Fatal(err)
	}
	if newEdit.StatusCode != http.StatusOK {
		t.Fatalf("renamed e2e edit status=%d", newEdit.StatusCode)
	}
	_ = newEdit.Body.Close()
}

func TestEndToEndLogsContainNoSecrets(t *testing.T) {
	TestEndToEndSPInitiatedSSO(t)
}

func prepareEndToEndFiles(t *testing.T, layout storage.Layout, acsURL string) *rsa.PrivateKey {
	t.Helper()
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	usersBody := `# Format: claim-name | entry-comment
[claims]

# Format: group-name | entry-comment
[groups]
admins | Administrators

# Format: name-identifier | username | plaintext-password | display-name | email | upn | comma-separated-groups | entry-comment
[users]
alice-id | alice | secret | Alice Example | alice@example.test | alice@example.test | admins | Demo user
`
	if err := os.WriteFile(layout.Users, []byte(usersBody), 0o600); err != nil {
		t.Fatal(err)
	}
	privateKey, certificatePEM := testSigningPair(t)
	certificateDir := filepath.Join(layout.SPCertificates, "e2e-sp")
	if err := os.MkdirAll(certificateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(certificateDir, "signing-1.crt")
	if err := os.WriteFile(certificatePath, certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	relativeCertificate, err := filepath.Rel(layout.SPs, certificatePath)
	if err != nil {
		t.Fatal(err)
	}
	definition := &sps.ServiceProvider{
		Name: "End-to-end SP", Slug: "e2e-sp",
		EntityID: "https://sp.example.test/metadata", Source: "manual",
		ACS: []sps.ACSEndpoint{{
			Binding: sps.HTTPPostBinding, Location: acsURL, Index: 0, IsDefault: true,
		}},
		NameIDSource:              "username",
		NameIDFormat:              "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:               sps.SignAssertion,
		RequireSignedAuthnRequest: true,
		AttributeMappings:         sps.StandardAttributeMappings(true),
		CertificateFiles:          []string{relativeCertificate},
	}
	var encoded bytes.Buffer
	if err := sps.WriteDefinition(&encoded, definition); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.SPs, "e2e-sp.toml"), encoded.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return privateKey
}

func testSigningPair(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "End-to-end SP"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func signedRedirectURL(t *testing.T, idpURL, acsURL string, privateKey *rsa.PrivateKey) string {
	t.Helper()
	requestXML := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_e2e-request" Version="2.0" IssueInstant="` +
		time.Now().UTC().Format(time.RFC3339Nano) + `" Destination="` + idpURL +
		`/saml/sso" AssertionConsumerServiceURL="` + acsURL + `" ProtocolBinding="` +
		sps.HTTPPostBinding + `"><saml:Issuer>https://sp.example.test/metadata</saml:Issuer></samlp:AuthnRequest>`
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = writer.Write([]byte(requestXML))
	_ = writer.Close()
	rawRequest := url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))
	rawAlgorithm := url.QueryEscape("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
	signed := "SAMLRequest=" + rawRequest + "&RelayState=e2e-relay&SigAlg=" + rawAlgorithm
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return idpURL + "/saml/sso?" + signed + "&Signature=" +
		url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
}

func validateEndToEndAssertion(t *testing.T, layout storage.Layout, encoded string) *saml.Assertion {
	t.Helper()
	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM, err := os.ReadFile(layout.ActiveCertificate())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificatePEM)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	document := etree.NewDocument()
	if err := document.ReadFromBytes(wire); err != nil {
		t.Fatal(err)
	}
	assertionElement := document.Root().FindElement(".//Assertion")
	validation := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
		Roots: []*x509.Certificate{certificate},
	})
	validation.IdAttribute = "ID"
	if _, err := validation.Validate(assertionElement); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	var response saml.Response
	if err := xml.Unmarshal(wire, &response); err != nil {
		t.Fatal(err)
	}
	if response.Assertion == nil {
		t.Fatal("assertion missing")
	}
	return response.Assertion
}

func hiddenField(t *testing.T, body, name string) string {
	t.Helper()
	expression := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`)
	match := expression.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("hidden %s missing from %s", name, body)
	}
	return html.UnescapeString(match[1])
}

func readResponse(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	var body bytes.Buffer
	if _, err := body.ReadFrom(response.Body); err != nil {
		t.Fatal(err)
	}
	return body.String()
}
