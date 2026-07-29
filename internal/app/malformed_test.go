package app_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"testidp/internal/app"
	"testidp/internal/sps"
	"testidp/internal/storage"
)

func TestExternallyMalformedRecordsAreIsolated(t *testing.T) {
	configPath := writeConfig(t, "port = 8080\n")
	layout := storage.NewLayout(configPath)
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	usersFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "users-partially-invalid.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.Users, usersFixture, 0o600); err != nil {
		t.Fatal(err)
	}
	valid := &sps.ServiceProvider{
		Name: "Valid SP", Slug: "valid-sp", EntityID: "https://valid.example/metadata",
		Source: "manual", NameIDSource: "username",
		NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:  sps.SignAssertion,
		AttributeMappings: []sps.AttributeMapping{
			sps.StandardAttributeMappings(true)[1],
			sps.StandardAttributeMappings(true)[5],
			{Name: "claim:department", Claim: "department", Format: sps.BasicAttributeNameFormat, Enabled: true},
		},
		ACS: []sps.ACSEndpoint{{
			Binding: sps.HTTPPostBinding, Location: "https://valid.example/acs",
			Index: 0, IsDefault: true,
		}},
	}
	var definition bytes.Buffer
	if err := sps.WriteDefinition(&definition, valid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.SPs, "valid-sp.toml"), definition.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.SPs, "broken.toml"), []byte("entity_id = ["), 0o600); err != nil {
		t.Fatal(err)
	}

	application, err := app.New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Close() })
	root := httptest.NewRecorder()
	application.Handler().ServeHTTP(root, httptest.NewRequest(http.MethodGet, "/", nil))
	csrfCookie := responseCookie(t, root.Result().Cookies(), "testidp_csrf")
	loginForm := url.Values{
		"identifier": {"alice"}, "password": {"secret"},
		"csrf_token": {hiddenField(t, root.Body.String(), "csrf_token")},
	}
	loginRequest := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(loginForm.Encode()))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.AddCookie(csrfCookie)
	login := httptest.NewRecorder()
	application.Handler().ServeHTTP(login, loginRequest)
	if !strings.Contains(login.Body.String(), "Signed in as Alice Example") {
		t.Fatalf("valid user could not log in: %s", login.Body.String())
	}
	sessionCookie := responseCookie(t, login.Result().Cookies(), "testidp_session")

	validResponse := sendSAMLRequest(t, application.Handler(), sessionCookie,
		"_valid-external", valid.EntityID, valid.ACS[0].Location)
	if validResponse.Code != http.StatusOK ||
		!strings.Contains(validResponse.Body.String(), `name="SAMLResponse"`) {
		t.Fatalf("valid SP flow failed: status=%d body=%s", validResponse.Code, validResponse.Body.String())
	}
	if !strings.Contains(validResponse.Body.String(), ">admins</td>") ||
		strings.Contains(validResponse.Body.String(), ">missing</td>") {
		t.Fatalf("unknown group was not retained as inactive: %s", validResponse.Body.String())
	}
	brokenResponse := sendSAMLRequest(t, application.Handler(), sessionCookie,
		"_broken-external", "https://broken.example/metadata", "https://broken.example/acs")
	if brokenResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid SP became available: status=%d", brokenResponse.Code)
	}
	debug := readFile(t, layout.DebugLog)
	for _, want := range []string{
		"skipping invalid user record", "skipping invalid service provider",
	} {
		if !strings.Contains(debug, want) {
			t.Fatalf("missing %q in %s", want, debug)
		}
	}
}

func sendSAMLRequest(t *testing.T, handler http.Handler, session *http.Cookie, id, issuer, acs string) *httptest.ResponseRecorder {
	t.Helper()
	requestXML := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` +
		id + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(time.RFC3339Nano) +
		`" Destination="http://localhost:8080/saml/sso" AssertionConsumerServiceURL="` +
		acs + `" ProtocolBinding="` + sps.HTTPPostBinding + `"><saml:Issuer>` +
		issuer + `</saml:Issuer></samlp:AuthnRequest>`
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(requestXML))}}
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(session)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func responseCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %s missing", name)
	return nil
}
