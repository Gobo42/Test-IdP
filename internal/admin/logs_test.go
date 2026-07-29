package admin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type logMessage struct {
	Kind string `json:"kind"`
	Line string `json:"line"`
}

func TestLogsWebSocketSendsTailThenLiveEvent(t *testing.T) {
	fixture := newAdminFixture(t)
	server := httptest.NewServer(fixture.Handler)
	t.Cleanup(server.Close)
	fixture.Logger.Debug(context.Background(), "before connect")
	connection, response, err := websocket.Dial(context.Background(),
		"ws"+strings.TrimPrefix(server.URL, "http")+"/admin/logs/ws?stream=debug",
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {fixture.BaseURL.String()}}},
	)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("dial status=%d: %v", status, err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var first logMessage
	if err := wsjson.Read(ctx, connection, &first); err != nil {
		t.Fatal(err)
	}
	if first.Kind != "tail" || !strings.Contains(first.Line, "before connect") {
		t.Fatalf("first=%#v", first)
	}
	fixture.Logger.Debug(context.Background(), "after connect")
	var second logMessage
	if err := wsjson.Read(ctx, connection, &second); err != nil {
		t.Fatal(err)
	}
	if second.Kind != "event" || !strings.Contains(second.Line, "after connect") {
		t.Fatalf("second=%#v", second)
	}
}

func TestLogsWebSocketRejectsUnknownStreamAndCrossOrigin(t *testing.T) {
	fixture := newAdminFixture(t)
	server := httptest.NewServer(fixture.Handler)
	t.Cleanup(server.Close)
	if status := dialLogStatus(t, server.URL, "private-key", fixture.BaseURL.String()); status != http.StatusBadRequest {
		t.Fatalf("unknown stream status=%d", status)
	}
	if status := dialLogStatus(t, server.URL, "debug", "https://attacker.example"); status != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d", status)
	}
}

func dialLogStatus(t *testing.T, serverURL, stream, origin string) int {
	t.Helper()
	connection, response, err := websocket.Dial(context.Background(),
		"ws"+strings.TrimPrefix(serverURL, "http")+"/admin/logs/ws?stream="+stream,
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {origin}}},
	)
	if connection != nil {
		_ = connection.CloseNow()
	}
	if err == nil {
		return http.StatusSwitchingProtocols
	}
	if response == nil {
		t.Fatalf("dial %s: %v", stream, err)
	}
	return response.StatusCode
}
