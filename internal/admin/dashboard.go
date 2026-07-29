package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"testidp/internal/activity"
	"testidp/internal/logging"
	"testidp/internal/users"
)

type dashboardSnapshot struct {
	LoadedUsers    int               `json:"loaded_users"`
	Groups         int               `json:"groups"`
	Claims         int               `json:"claims"`
	LoadedSPs      int               `json:"loaded_sps"`
	DisabledSPs    int               `json:"disabled_sps"`
	ActiveSessions int               `json:"active_sessions"`
	Activity       activity.Snapshot `json:"activity"`
}

func (h *handler) dashboard(response http.ResponseWriter, request *http.Request) {
	h.statusMu.RLock()
	diagnostics := append([]users.Diagnostic(nil), h.diagnostics...)
	reloadError := h.reloadError
	h.statusMu.RUnlock()
	h.render(response, request, "dashboard.html", http.StatusOK, pageData{
		Title: "Admin dashboard", Snapshot: h.deps.Users.Snapshot(),
		Diagnostics: diagnostics, ReloadError: reloadError, Skipped: len(diagnostics),
		Dashboard: h.dashboardState(),
	})
}

func (h *handler) dashboardState() dashboardSnapshot {
	userSnapshot := h.deps.Users.Snapshot()
	spSnapshot := h.deps.SPs.Snapshot()
	return dashboardSnapshot{
		LoadedUsers:    len(userSnapshot.Users),
		Groups:         len(userSnapshot.Groups),
		Claims:         len(userSnapshot.Claims),
		LoadedSPs:      len(spSnapshot.BySlug),
		DisabledSPs:    len(spSnapshot.Disabled),
		ActiveSessions: h.deps.Sessions.Count(),
		Activity:       h.deps.Activity.Snapshot(),
	}
}

func (h *handler) dashboardWebSocket(response http.ResponseWriter, request *http.Request) {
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
	subscription := h.deps.Activity.Subscribe()
	defer subscription.Close()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	if !h.writeDashboardState(ctx, connection) {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-subscription.Events():
			if !open {
				return
			}
		case <-ticker.C:
		}
		if !h.writeDashboardState(ctx, connection) {
			return
		}
	}
}

func (h *handler) writeDashboardState(parent context.Context, connection *websocket.Conn) bool {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	return wsjson.Write(ctx, connection, h.dashboardState()) == nil
}

func (h *handler) reloadUsers(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	diagnostics, err := h.deps.Users.Reload()
	for _, diagnostic := range diagnostics {
		h.deps.Logger.Debug(request.Context(), "skipping invalid user record",
			logging.String("section", diagnostic.Section),
			logging.String("entry", diagnostic.Entry),
			logging.String("reason", diagnostic.Err.Error()))
	}
	h.statusMu.Lock()
	h.diagnostics = append([]users.Diagnostic(nil), diagnostics...)
	h.reloadError = ""
	if err != nil {
		h.reloadError = err.Error()
		h.deps.Logger.Debug(request.Context(), "users reload failed",
			logging.String("error", err.Error()))
	} else {
		h.usersReloadedAt = time.Now().UTC()
	}
	h.statusMu.Unlock()
	http.Redirect(response, request, "/admin", http.StatusSeeOther)
}
