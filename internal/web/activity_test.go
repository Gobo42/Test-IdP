package web_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginActivitySeparatesSuccessAndFailure(t *testing.T) {
	fixture := newWebFixture(t)
	for _, attempt := range []struct {
		username, password string
	}{
		{"alice", "wrong"},
		{"alice", "secret"},
	} {
		cookie, token := getCSRF(t, fixture.Handler)
		values := url.Values{
			"identifier": {attempt.username}, "password": {attempt.password}, "csrf_token": {token},
		}
		request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		fixture.Handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	snapshot := fixture.Activity.Snapshot()
	if snapshot.Counters.SuccessfulLogins != 1 || snapshot.Counters.FailedLogins != 1 ||
		snapshot.UniqueUsers != 1 {
		t.Fatalf("activity=%#v", snapshot)
	}
}

func TestSAMLActivityTracksReceivedValidatedReuseAndHandoff(t *testing.T) {
	fixture := newWebFixture(t)
	sessionCookie := login(t, fixture.Handler)
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(samlForm(fixture.Now, false)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(sessionCookie)
	fixture.Handler.ServeHTTP(httptest.NewRecorder(), request)
	snapshot := fixture.Activity.Snapshot()
	if snapshot.Counters.SPRequestsReceived != 1 ||
		snapshot.Counters.SPRequestsValidated != 1 ||
		snapshot.Counters.SessionReuses != 1 ||
		snapshot.Counters.SAMLHandoffs != 1 ||
		snapshot.Counters.SAMLFailures != 0 ||
		snapshot.Counters.UnsignedRequests != 1 ||
		snapshot.Counters.ValidRequestSignatures != 0 ||
		snapshot.Counters.InvalidRequestSignatures != 0 ||
		snapshot.UniqueSPs != 1 {
		t.Fatalf("activity=%#v", snapshot)
	}
}

func TestMalformedSAMLActivityFailsOnceWithoutValidation(t *testing.T) {
	fixture := newWebFixture(t)
	values := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("<bad"))}}
	request := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fixture.Handler.ServeHTTP(httptest.NewRecorder(), request)
	snapshot := fixture.Activity.Snapshot()
	if snapshot.Counters.SPRequestsReceived != 1 ||
		snapshot.Counters.SPRequestsValidated != 0 ||
		snapshot.Counters.SAMLFailures != 1 {
		t.Fatalf("activity=%#v", snapshot)
	}
	if len(snapshot.Events) != 1 || snapshot.Events[0].Detail != "malformed request" {
		t.Fatalf("events=%#v", snapshot.Events)
	}
}
