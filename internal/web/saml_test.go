package web_test

import (
	"bytes"
	"encoding/xml"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"testidp/internal/activity"
	"testidp/internal/certs"
	"testidp/internal/config"
	"testidp/internal/logging"
	"testidp/internal/samlidp"
	"testidp/internal/sessions"
	"testidp/internal/sps"
	"testidp/internal/storage"
	"testidp/internal/users"
	"testidp/internal/web"
)

type webFixture struct {
	Handler  http.Handler
	Now      time.Time
	Logger   *logging.Logger
	Activity *activity.Hub
	Config   *config.Store
	Sessions *sessions.Store
	AuthPath string
}

func TestEntityAndMetadataRoutesServeTheCanonicalDescriptor(t *testing.T) {
	fixture := newWebFixture(t)
	var firstBody string
	for _, path := range []string{"/entity", "/saml/metadata"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if got := response.Header().Get("Content-Type"); got != "application/samlmetadata+xml" {
				t.Fatalf("Content-Type=%q", got)
			}
			var descriptor saml.EntityDescriptor
			if err := xml.Unmarshal(response.Body.Bytes(), &descriptor); err != nil {
				t.Fatal(err)
			}
			if got, want := descriptor.EntityID, "http://idp.example.test/entity"; got != want {
				t.Fatalf("entity ID=%q want %q", got, want)
			}
			if firstBody == "" {
				firstBody = response.Body.String()
			} else if response.Body.String() != firstBody {
				t.Fatal("metadata routes returned different documents")
			}
		})
	}
}

func TestPathPrefixedPublicBaseServesCanonicalSAMLRoutes(t *testing.T) {
	fixture := newWebFixtureWithBaseURL(t, "http://idp.example.test/test-idp")
	var firstBody string
	for _, path := range []string{"/test-idp/entity", "/test-idp/saml/metadata"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		fixture.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, response.Code, response.Body.String())
		}
		var descriptor saml.EntityDescriptor
		if err := xml.Unmarshal(response.Body.Bytes(), &descriptor); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got, want := descriptor.EntityID, "http://idp.example.test/test-idp/entity"; got != want {
			t.Fatalf("%s entity ID=%q want %q", path, got, want)
		}
		if len(descriptor.IDPSSODescriptors) != 1 ||
			len(descriptor.IDPSSODescriptors[0].SingleSignOnServices) != 2 {
			t.Fatalf("%s descriptor=%#v", path, descriptor)
		}
		services := descriptor.IDPSSODescriptors[0].SingleSignOnServices
		for index, service := range services {
			if got, want := service.Location, "http://idp.example.test/test-idp/saml/sso"; got != want {
				t.Fatalf("%s SSO service %d=%q want %q", path, index, got, want)
			}
		}
		if firstBody == "" {
			firstBody = response.Body.String()
		} else if response.Body.String() != firstBody {
			t.Fatal("path-prefixed metadata routes returned different documents")
		}
	}

	sessionCookie := login(t, fixture.Handler)
	form := samlFormForDestination(
		fixture.Now, false, "http://idp.example.test/test-idp/saml/sso",
	)
	request := httptest.NewRequest(
		http.MethodPost, "/test-idp/saml/sso", strings.NewReader(form),
	)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(sessionCookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), `name="SAMLResponse"`) {
		t.Fatalf("prefixed SSO status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestInterstitialShowsExactOutgoingIdentityAndCountdown(t *testing.T) {
	fixture := newWebFixture(t)
	sessionCookie := login(t, fixture.Handler)
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(samlForm(fixture.Now, false)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(sessionCookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	for _, want := range []string{
		"Signed in as Alice Example",
		"Redirecting in 10 seconds",
		"<th>Friendly name</th>",
		"<th>Claim</th>",
		"<th>Format</th>",
		"<th>Values</th>",
		"nameIdentifier",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier",
		sps.URIAttributeNameFormat,
		"Group",
		"http://schemas.xmlsoap.org/claims/Group",
		"Engineering",
		`data-countdown-seconds="10"`,
		`Continue now`,
		`name="SAMLResponse"`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Fatalf("missing %q in %s", want, response.Body.String())
		}
	}
	authLog, err := os.ReadFile(fixture.AuthPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(authLog),
		`nameIdentifier=>http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`) {
		t.Fatalf("mapping-aware attribute summary missing from auth log: %s", authLog)
	}
	if !strings.Contains(string(authLog), `signing_mode="assertion"`) {
		t.Fatalf("selected signing mode missing from auth log: %s", authLog)
	}
	if !strings.Contains(string(authLog),
		`message="AuthnRequest signature assessed" authn_request_signature_status="unsigned"`) {
		t.Fatalf("signature assessment missing from auth log: %s", authLog)
	}
	match := regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`).
		FindStringSubmatch(response.Body.String())
	if len(match) != 2 {
		t.Fatal("encoded SAMLResponse missing from interstitial")
	}
	encodedResponse := html.UnescapeString(match[1])
	for _, secretValue := range []string{
		"alice-id", "Alice Example", "alice@example.test", "alice@upn.test",
		"admins", "Engineering", encodedResponse,
	} {
		if strings.Contains(string(authLog), secretValue) {
			t.Fatalf("auth log contains an assertion value or response payload")
		}
	}
}

func TestForceAuthnRequiresFreshLogin(t *testing.T) {
	fixture := newWebFixture(t)
	sessionCookie := login(t, fixture.Handler)
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(samlForm(fixture.Now, true)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(sessionCookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `class="login"`) {
		t.Fatalf("ForceAuthn reused session: %s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), `name="SAMLResponse"`) {
		t.Fatal("ForceAuthn produced response before fresh login")
	}
}

func newWebFixture(t *testing.T) webFixture {
	return newWebFixtureWithBaseURL(t, "http://idp.example.test")
}

func newWebFixtureWithBaseURL(t *testing.T, publicBaseURL string) webFixture {
	t.Helper()
	root := t.TempDir()
	layout := storage.NewLayout(filepath.Join(root, "config.toml"))
	configBody := "port = 8080\npublic_base_url = \"" + publicBaseURL + "\"\n"
	if err := os.WriteFile(layout.Config, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	configStore, err := config.Open(layout.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	userBody := `[claims]
department | note
[groups]
admins | note
[users]
alice-id | alice | secret | Alice Example | alice@example.test | alice@upn.test | admins | Engineering | demo
bob-id | bob | bob-secret | Bob Example | bob@example.test | alice@upn.test | admins | Operations | duplicate UPN
`
	if err := os.WriteFile(layout.Users, []byte(userBody), 0o600); err != nil {
		t.Fatal(err)
	}
	userStore, err := users.Open(
		layout.Users, layout.PersistentNameIDs, layout.NameIDTransaction,
		func(users.Diagnostic) {},
	)
	if err != nil {
		t.Fatal(err)
	}
	spStore, err := sps.Open(layout.SPs, func() map[string]struct{} {
		return map[string]struct{}{"department": {}}
	}, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	sp := &sps.ServiceProvider{
		Name: "Example SP", Slug: "example-sp", EntityID: "https://sp.example.test/metadata",
		Source: "manual", NameIDSource: "username",
		NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:  sps.SignAssertion,
		AttributeMappings: append(sps.StandardAttributeMappings(true), sps.AttributeMapping{
			Name: "claim:department", Claim: "urn:test:department",
			Format: sps.BasicAttributeNameFormat, Enabled: true,
		}),
		ACS: []sps.ACSEndpoint{{Binding: sps.HTTPPostBinding, Location: "https://sp.example.test/acs", Index: 0, IsDefault: true}},
	}
	if err := spStore.Replace(sp); err != nil {
		t.Fatal(err)
	}
	sessionStore, err := sessions.New("testidp_session", time.Hour, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	certificateStore, err := certs.Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := logging.Open(layout.DebugLog, layout.AuthLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	now := time.Now().UTC()
	activityHub := activity.New(func() time.Time { return now })
	baseURL, _ := url.Parse(publicBaseURL)
	handler, err := web.New(web.Dependencies{
		Users: userStore, SPs: spStore, Sessions: sessionStore, Config: configStore,
		Validator: samlidp.NewValidator(strings.TrimRight(publicBaseURL, "/")+"/saml/sso",
			samlidp.NewReplayCache(func() time.Time { return now }),
			func() time.Time { return now }),
		ActiveCertificate: certificateStore.Active,
		BaseURL:           baseURL, Logger: logger, Activity: activityHub,
		CSRFKey: bytes.Repeat([]byte{2}, 32),
		Clock:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return webFixture{
		Handler: handler, Now: now, Logger: logger, Activity: activityHub,
		Config: configStore, Sessions: sessionStore, AuthPath: layout.AuthLog,
	}
}

func login(t *testing.T, handler http.Handler) *http.Cookie {
	t.Helper()
	csrfCookie, token := getCSRF(t, handler)
	form := url.Values{"identifier": {"alice"}, "password": {"secret"}, "csrf_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return cookieNamed(t, response.Result().Cookies(), "testidp_session")
}
