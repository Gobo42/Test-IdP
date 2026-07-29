package admin_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"testidp/internal/activity"
)

func TestDashboardRendersAuthoritativeGaugesAndActivity(t *testing.T) {
	fixture := newAdminFixture(t)
	fixture.Activity.Record(activity.Event{
		Kind: activity.LoginSucceeded, Username: "alice", Summary: "alice signed in",
	})
	fixture.Activity.Record(activity.Event{
		Kind: activity.AuthnRequestSignatureAssessed, Detail: "valid",
	})
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin", nil))
	for _, expected := range []string{
		"Configuration",
		`id="loaded-users">1</dd>`,
		`id="groups">1</dd>`,
		`id="claims">2</dd>`,
		`id="loaded-sps">0</dd>`,
		`id="disabled-sps">0</dd>`,
		`id="active-sessions">0</dd>`,
		`id="valid-request-signatures">1</strong> valid`,
		`id="invalid-request-signatures">0</strong> invalid/unverifiable`,
		`id="unsigned-requests">0</strong> unsigned`,
		"Logins since restart", "alice signed in", "Recent activity",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("missing %q in %s", expected, response.Body.String())
		}
	}
}

func TestDashboardRendersTenNewestActivityRowsInOrder(t *testing.T) {
	fixture := newAdminFixture(t)
	for index := 0; index < 12; index++ {
		fixture.Activity.Record(activity.Event{
			Kind: activity.LoginFailed, Summary: fmt.Sprintf("event-%02d", index),
		})
	}
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin", nil))
	body := response.Body.String()
	if strings.Contains(body, "event-01") || !strings.Contains(body, "event-02") ||
		!strings.Contains(body, "event-11") ||
		strings.Index(body, "event-11") > strings.Index(body, "event-02") {
		t.Fatalf("activity order/retention wrong in %s", body)
	}
}

func TestDashboardWebSocketSendsInitialAndReplacementSnapshots(t *testing.T) {
	fixture := newAdminFixture(t)
	server := httptest.NewServer(fixture.Handler)
	t.Cleanup(server.Close)
	connection, response, err := websocket.Dial(
		context.Background(),
		"ws"+strings.TrimPrefix(server.URL, "http")+"/admin/dashboard/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {fixture.BaseURL.String()}}},
	)
	if err != nil {
		t.Fatalf("dial response=%v err=%v", response, err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var initial map[string]any
	if err := wsjson.Read(ctx, connection, &initial); err != nil {
		t.Fatal(err)
	}
	initialActivity, ok := initial["activity"].(map[string]any)
	if !ok {
		t.Fatalf("initial activity=%#v", initial["activity"])
	}
	initialEvents, ok := initialActivity["events"].([]any)
	if !ok || len(initialEvents) != 0 {
		t.Fatalf("initial events must be an empty JSON array: %#v", initialActivity["events"])
	}
	fixture.Activity.Record(activity.Event{
		Kind: activity.LoginFailed, Username: "bad", Summary: "login failed",
	})
	fixture.Activity.Record(activity.Event{
		Kind: activity.AuthnRequestSignatureAssessed, Detail: "invalid",
	})
	var replacement map[string]any
	if err := wsjson.Read(ctx, connection, &replacement); err != nil {
		t.Fatal(err)
	}
	activityValue := replacement["activity"].(map[string]any)
	counters := activityValue["counters"].(map[string]any)
	if replacement["loaded_users"].(float64) != 1 ||
		replacement["groups"].(float64) != 1 ||
		counters["failed_logins"].(float64) != 1 ||
		counters["invalid_request_signatures"].(float64) != 1 {
		t.Fatalf("replacement=%#v", replacement)
	}
}

func TestDashboardWebSocketRejectsCrossOrigin(t *testing.T) {
	fixture := newAdminFixture(t)
	server := httptest.NewServer(fixture.Handler)
	t.Cleanup(server.Close)
	connection, response, err := websocket.Dial(
		context.Background(),
		"ws"+strings.TrimPrefix(server.URL, "http")+"/admin/dashboard/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://attacker.example"}}},
	)
	if connection != nil {
		_ = connection.CloseNow()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("connection=%v response=%v err=%v", connection, response, err)
	}
}

func TestDashboardScriptIsServed(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response, httptest.NewRequest(http.MethodGet, "/admin/static/dashboard.js", nil),
	)
	if response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "/admin/dashboard/ws") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}
