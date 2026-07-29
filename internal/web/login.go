package web

import (
	"context"
	"net/http"

	"testidp/internal/activity"
	"testidp/internal/config"
	"testidp/internal/logging"
)

type pageData struct {
	Warning    string
	CSRFToken  string
	Pending    string
	Error      string
	SignedInAs string
	LoginField string
	LoginLabel string
}

func (h *handler) root(response http.ResponseWriter, request *http.Request) {
	if session, ok := h.deps.Sessions.Get(request); ok {
		if user, exists := h.deps.Users.Snapshot().Users[session.Username]; exists {
			h.renderSignedIn(response, request, displayName(user.DisplayName, user.Username))
			return
		}
		h.deps.Sessions.Delete(response, request)
	}
	h.renderLogin(response, request, "", "", http.StatusOK)
}

func (h *handler) login(response http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		http.Error(response, "Invalid form", http.StatusBadRequest)
		return
	}
	pending := request.PostForm.Get("pending")
	if !h.csrf.validate(request) {
		h.deps.Logger.Debug(context.Background(), "admin validation failed",
			logging.String("field", "csrf_token"))
		h.renderLogin(response, request, pending, "Invalid form token", http.StatusForbidden)
		return
	}
	activeConfig := h.deps.Config.Snapshot()
	identifier := request.PostForm.Get("identifier")
	user, ok := h.deps.Users.Authenticate(identifier, request.PostForm.Get("password"), activeConfig.LoginField)
	if !ok {
		h.deps.Logger.Auth(context.Background(), "login failed",
			logging.String("identifier", identifier),
			logging.String("login_field", activeConfig.LoginField))
		h.deps.Activity.Record(activity.Event{
			Kind: activity.LoginFailed, Username: identifier,
			Detail:  "login field: " + activeConfig.LoginField,
			Summary: "Login failed for " + identifier,
		})
		h.renderLogin(response, request, pending, "Invalid identifier or password", http.StatusUnauthorized)
		return
	}
	session, err := h.deps.Sessions.Create(response, user.Username)
	if err != nil {
		http.Error(response, "Unable to create session", http.StatusInternalServerError)
		return
	}
	h.deps.Logger.Auth(context.Background(), "login succeeded", logging.String("username", user.Username))
	h.deps.Activity.Record(activity.Event{
		Kind: activity.LoginSucceeded, Username: user.Username,
		Summary: user.Username + " signed in",
	})
	if pendingRequest, ok := h.takePending(pending); ok {
		ctx := logging.WithCorrelationID(request.Context(), pendingRequest.CorrelationID)
		h.renderSAMLResponse(response, request.WithContext(ctx), pendingRequest.Request, *user, session)
		return
	}
	h.renderSignedIn(response, request, displayName(user.DisplayName, user.Username))
}

func (h *handler) logout(response http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil || !h.csrf.validate(request) {
		http.Error(response, "Invalid form token", http.StatusForbidden)
		return
	}
	h.deps.Sessions.Delete(response, request)
	http.Redirect(response, request, "/", http.StatusSeeOther)
}

func (h *handler) renderLogin(response http.ResponseWriter, request *http.Request, pending, message string, status int) {
	token, err := h.csrf.ensure(response, request)
	if err != nil {
		http.Error(response, "Unable to create form token", http.StatusInternalServerError)
		return
	}
	activeConfig := h.deps.Config.Snapshot()
	render(response, h.templates, "login.html", status, pageData{
		Warning:   "Test Identity Provider — Not for Production",
		CSRFToken: token, Pending: pending, Error: message,
		LoginField: activeConfig.LoginField, LoginLabel: loginLabel(activeConfig.LoginField),
	})
}

func (h *handler) renderSignedIn(response http.ResponseWriter, request *http.Request, signedInAs string) {
	token, err := h.csrf.ensure(response, request)
	if err != nil {
		http.Error(response, "Unable to create form token", http.StatusInternalServerError)
		return
	}
	render(response, h.templates, "signed_in.html", http.StatusOK, pageData{
		Warning: "Test Identity Provider — Not for Production", CSRFToken: token,
		SignedInAs: signedInAs,
	})
}

func displayName(display, username string) string {
	if display != "" {
		return display
	}
	return username
}

func loginLabel(field string) string {
	switch field {
	case config.LoginNameIdentifier:
		return "Name Identifier"
	case config.LoginEmail:
		return "Email"
	case config.LoginUPN:
		return "UPN"
	default:
		return "Username"
	}
}
