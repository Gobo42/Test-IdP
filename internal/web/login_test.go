package web_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"testidp/internal/config"
)

func TestRootLoginCreatesReusableSession(t *testing.T) {
	fixture := newWebFixture(t)
	get := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(get.Body.String(), "Test Identity Provider — Not for Production") {
		t.Fatal("missing warning")
	}
	csrfCookie := cookieNamed(t, get.Result().Cookies(), "testidp_csrf")
	csrfToken := hiddenValue(t, get.Body.String(), "csrf_token")

	form := url.Values{
		"identifier": {"alice"}, "password": {"secret"}, "csrf_token": {csrfToken},
	}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "Signed in as Alice Example") {
		t.Fatalf("body=%s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), "secret") {
		t.Fatal("password leaked")
	}
	if cookieNamed(t, response.Result().Cookies(), "testidp_session").Value == "" {
		t.Fatal("session cookie missing")
	}
}

func TestInvalidCredentialsShowSafeError(t *testing.T) {
	fixture := newWebFixture(t)
	csrfCookie, csrfToken := getCSRF(t, fixture.Handler)
	form := url.Values{"identifier": {"alice"}, "password": {"wrong"}, "csrf_token": {csrfToken}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "Invalid identifier or password") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "wrong") {
		t.Fatal("submitted password echoed")
	}
}

func TestSignedInPageCanLogOutWithCSRFProtection(t *testing.T) {
	fixture := newWebFixture(t)
	csrfCookie, csrfToken := getCSRF(t, fixture.Handler)
	form := url.Values{
		"identifier": {"alice"}, "password": {"secret"}, "csrf_token": {csrfToken},
	}
	loginRequest := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.AddCookie(csrfCookie)
	loginResponse := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(loginResponse, loginRequest)
	sessionCookie := cookieNamed(t, loginResponse.Result().Cookies(), "testidp_session")

	rootRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	rootRequest.AddCookie(csrfCookie)
	rootRequest.AddCookie(sessionCookie)
	rootResponse := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(rootResponse, rootRequest)
	if !strings.Contains(rootResponse.Body.String(), `action="/logout"`) {
		t.Fatalf("logout form missing: %s", rootResponse.Body.String())
	}
	logoutToken := hiddenValue(t, rootResponse.Body.String(), "csrf_token")

	logoutForm := url.Values{"csrf_token": {logoutToken}}
	logoutRequest := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(logoutForm.Encode()))
	logoutRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutRequest.AddCookie(csrfCookie)
	logoutRequest.AddCookie(sessionCookie)
	logoutResponse := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(logoutResponse, logoutRequest)
	if logoutResponse.Code != http.StatusSeeOther || logoutResponse.Header().Get("Location") != "/" {
		t.Fatalf("status=%d location=%q", logoutResponse.Code, logoutResponse.Header().Get("Location"))
	}
	if deleted := cookieNamed(t, logoutResponse.Result().Cookies(), "testidp_session"); deleted.MaxAge >= 0 {
		t.Fatalf("session cookie was not deleted: %#v", deleted)
	}
}

func TestLoginFormAndAuthenticationFollowActiveField(t *testing.T) {
	fixture := newWebFixture(t)
	tests := []struct {
		field, label, identifier string
	}{
		{field: config.LoginNameIdentifier, label: "Name Identifier", identifier: "alice-id"},
		{field: config.LoginUsername, label: "Username", identifier: "alice"},
		{field: config.LoginEmail, label: "Email", identifier: "alice@example.test"},
		{field: config.LoginUPN, label: "UPN", identifier: "alice@upn.test"},
	}
	for _, test := range tests {
		t.Run(test.field, func(t *testing.T) {
			if err := fixture.Config.UpdateLoginField(test.field); err != nil {
				t.Fatal(err)
			}
			csrfCookie, csrfToken := getCSRF(t, fixture.Handler)
			page := httptest.NewRecorder()
			pageRequest := httptest.NewRequest(http.MethodGet, "/", nil)
			pageRequest.AddCookie(csrfCookie)
			fixture.Handler.ServeHTTP(page, pageRequest)
			if !strings.Contains(page.Body.String(), "<label>"+test.label+" ") ||
				!strings.Contains(page.Body.String(), `name="identifier"`) {
				t.Fatalf("field=%s body=%s", test.field, page.Body.String())
			}

			form := url.Values{
				"identifier": {test.identifier}, "password": {"secret"}, "csrf_token": {csrfToken},
			}
			request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(csrfCookie)
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, request)
			sessionCookie := cookieNamed(t, response.Result().Cookies(), "testidp_session")
			sessionRequest := httptest.NewRequest(http.MethodGet, "/", nil)
			sessionRequest.AddCookie(sessionCookie)
			session, ok := fixture.Sessions.Get(sessionRequest)
			if !ok || session.Username != "alice" {
				t.Fatalf("session=%#v ok=%v", session, ok)
			}
		})
	}
}

func TestLoginMatchingIsExactAndDoesNotBypassFirstDuplicate(t *testing.T) {
	fixture := newWebFixture(t)
	if err := fixture.Config.UpdateLoginField(config.LoginUPN); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, identifier, password string
	}{
		{name: "later duplicate password", identifier: "alice@upn.test", password: "bob-secret"},
		{name: "case mismatch", identifier: "ALICE@upn.test", password: "secret"},
		{name: "leading whitespace", identifier: " alice@upn.test", password: "secret"},
		{name: "trailing whitespace", identifier: "alice@upn.test ", password: "secret"},
		{name: "blank", identifier: "", password: "secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			csrfCookie, csrfToken := getCSRF(t, fixture.Handler)
			form := url.Values{
				"identifier": {test.identifier}, "password": {test.password}, "csrf_token": {csrfToken},
			}
			request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(csrfCookie)
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestFailedLoginLogsSubmittedIdentifierWithoutCanonicalUsername(t *testing.T) {
	fixture := newWebFixture(t)
	if err := fixture.Config.UpdateLoginField(config.LoginEmail); err != nil {
		t.Fatal(err)
	}
	csrfCookie, csrfToken := getCSRF(t, fixture.Handler)
	form := url.Values{
		"identifier": {"unknown@example.test"}, "password": {"wrong"}, "csrf_token": {csrfToken},
	}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	fixture.Handler.ServeHTTP(httptest.NewRecorder(), request)

	body, err := os.ReadFile(fixture.AuthPath)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(body)
	for _, want := range []string{`identifier="unknown@example.test"`, `login_field="email"`} {
		if !strings.Contains(logged, want) {
			t.Fatalf("missing %q in %s", want, logged)
		}
	}
	if strings.Contains(logged, `username="unknown@example.test"`) || strings.Contains(logged, "wrong") {
		t.Fatalf("failed identifier or password mislabeled/leaked in %s", logged)
	}
	activity := fixture.Activity.Snapshot()
	if len(activity.Events) != 1 || activity.Events[0].Username != "unknown@example.test" {
		t.Fatalf("activity=%#v", activity)
	}
}

func getCSRF(t *testing.T, handler http.Handler) (*http.Cookie, string) {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	return cookieNamed(t, response.Result().Cookies(), "testidp_csrf"),
		hiddenValue(t, response.Body.String(), "csrf_token")
}

func hiddenValue(t *testing.T, body, name string) string {
	t.Helper()
	expression := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`)
	match := expression.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("hidden %s missing from %s", name, body)
	}
	return match[1]
}

func cookieNamed(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %s missing from %#v", name, cookies)
	return nil
}

func samlForm(now time.Time, force bool) string {
	return samlFormForDestination(now, force, "http://idp.example.test/saml/sso")
}

func samlFormForDestination(now time.Time, force bool, destination string) string {
	forceAttribute := ""
	if force {
		forceAttribute = ` ForceAuthn="true"`
	}
	xml := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_web-request" Version="2.0" IssueInstant="` +
		now.Format(time.RFC3339Nano) + `" Destination="` + destination + `" AssertionConsumerServiceURL="https://sp.example.test/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"` +
		forceAttribute + `><saml:Issuer>https://sp.example.test/metadata</saml:Issuer></samlp:AuthnRequest>`
	return url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(xml))}, "RelayState": {"opaque"}}.Encode()
}
