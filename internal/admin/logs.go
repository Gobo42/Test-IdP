package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"testidp/internal/logging"
)

type logMessage struct {
	Kind string `json:"kind"`
	Line string `json:"line"`
}

func (h *handler) logsPage(response http.ResponseWriter, request *http.Request) {
	stream := request.URL.Query().Get("stream")
	if stream == "" {
		stream = "debug"
	}
	if _, ok := logStream(stream); !ok {
		http.Error(response, "Unknown log stream", http.StatusBadRequest)
		return
	}
	h.render(response, request, "logs.html", http.StatusOK, pageData{
		Title: "Live logs", Stream: stream,
	})
}

func (h *handler) logsWebSocket(response http.ResponseWriter, request *http.Request) {
	stream, ok := logStream(request.URL.Query().Get("stream"))
	if !ok {
		http.Error(response, "Unknown log stream", http.StatusBadRequest)
		return
	}
	if request.Header.Get("Origin") != h.configuredOrigin() {
		http.Error(response, "WebSocket origin is not allowed", http.StatusForbidden)
		return
	}
	connection, err := websocket.Accept(response, request, &websocket.AcceptOptions{
		OriginPatterns:  []string{h.configuredOrigin()},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer connection.CloseNow()
	ctx := connection.CloseRead(request.Context())
	tail, subscription, err := h.deps.Logger.Listen(stream, 128, 200)
	if err != nil {
		_ = connection.Close(websocket.StatusInternalError, "unable to read log")
		return
	}
	defer subscription.Close()
	for _, line := range tail {
		if !writeLogMessage(ctx, connection, logMessage{Kind: "tail", Line: line}) {
			return
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case line, open := <-subscription.Events():
			if !open {
				_ = connection.Close(websocket.StatusNormalClosure, "log stream closed")
				return
			}
			if !writeLogMessage(ctx, connection, logMessage{Kind: "event", Line: line}) {
				return
			}
		}
	}
}

func writeLogMessage(parent context.Context, connection *websocket.Conn, message logMessage) bool {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	return wsjson.Write(ctx, connection, message) == nil
}

func logStream(value string) (logging.Stream, bool) {
	switch value {
	case "debug":
		return logging.DebugStream, true
	case "auth":
		return logging.AuthStream, true
	default:
		return 0, false
	}
}

func (h *handler) configuredOrigin() string {
	return h.deps.BaseURL.Scheme + "://" + h.deps.BaseURL.Host
}
