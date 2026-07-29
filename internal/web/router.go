package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"testidp/internal/activity"
	"testidp/internal/certs"
	"testidp/internal/config"
	"testidp/internal/logging"
	"testidp/internal/samlidp"
	"testidp/internal/sessions"
	"testidp/internal/sps"
	"testidp/internal/users"
)

// Dependencies contains the public application's concrete services.
type Dependencies struct {
	Users             *users.Store
	SPs               *sps.Store
	Sessions          *sessions.Store
	Validator         *samlidp.Validator
	ActiveCertificate func() certs.Pair
	BaseURL           *url.URL
	Logger            *logging.Logger
	Activity          *activity.Hub
	Config            *config.Store
	CSRFKey           []byte
	Clock             func() time.Time
}

type handler struct {
	deps      Dependencies
	templates *template.Template
	csrf      *csrfGuard
	pendingMu sync.Mutex
	pending   map[string]pendingRequest
}

type pendingRequest struct {
	Request       *samlidp.ValidatedRequest
	CorrelationID string
	ExpiresAt     time.Time
}

// New constructs the public HTTP handler.
func New(dependencies Dependencies) (http.Handler, error) {
	if dependencies.Users == nil || dependencies.SPs == nil ||
		dependencies.Sessions == nil || dependencies.Validator == nil ||
		dependencies.ActiveCertificate == nil || dependencies.BaseURL == nil ||
		dependencies.Logger == nil || dependencies.Activity == nil ||
		dependencies.Config == nil ||
		len(dependencies.CSRFKey) < 32 {
		return nil, fmt.Errorf("complete web dependencies are required")
	}
	if dependencies.Clock == nil {
		dependencies.Clock = time.Now
	}
	templates, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	app := &handler{
		deps: dependencies, templates: templates,
		csrf:    &csrfGuard{key: append([]byte(nil), dependencies.CSRFKey...)},
		pending: make(map[string]pendingRequest),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", app.root)
	mux.HandleFunc("POST /login", app.login)
	mux.HandleFunc("POST /logout", app.logout)
	registerSAMLRoutes(mux, app, "")
	if basePath := strings.TrimRight(dependencies.BaseURL.Path, "/"); basePath != "" {
		registerSAMLRoutes(mux, app, basePath)
	}
	mux.Handle("GET /static/", http.FileServer(http.FS(assets)))
	return requestMiddleware(securityHeaders(mux)), nil
}

func registerSAMLRoutes(mux *http.ServeMux, app *handler, prefix string) {
	mux.HandleFunc("GET "+prefix+"/saml/sso", app.sso)
	mux.HandleFunc("POST "+prefix+"/saml/sso", app.sso)
	mux.HandleFunc("GET "+prefix+"/entity", app.metadata)
	mux.HandleFunc("GET "+prefix+"/saml/metadata", app.metadata)
}

func requestMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requestID, err := randomToken()
		if err != nil {
			http.Error(response, "Unable to create request ID", http.StatusInternalServerError)
			return
		}
		response.Header().Set("X-Request-ID", requestID)
		request.Body = http.MaxBytesReader(response, request.Body, 2<<20)
		next.ServeHTTP(response, request.WithContext(
			logging.WithCorrelationID(request.Context(), requestID),
		))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; form-action 'self' https: http:")
		defer func() {
			if recovered := recover(); recovered != nil {
				http.Error(response, "Internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(response, request)
	})
}

type csrfGuard struct {
	key []byte
}

func (g *csrfGuard) ensure(response http.ResponseWriter, request *http.Request) (string, error) {
	if cookie, err := request.Cookie("testidp_csrf"); err == nil {
		if token, ok := g.verify(cookie.Value); ok {
			return token, nil
		}
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	http.SetCookie(response, &http.Cookie{
		Name: "testidp_csrf", Value: g.sign(token), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return token, nil
}

func (g *csrfGuard) validate(request *http.Request) bool {
	cookie, err := request.Cookie("testidp_csrf")
	if err != nil {
		return false
	}
	token, ok := g.verify(cookie.Value)
	if !ok {
		return false
	}
	return hmac.Equal([]byte(token), []byte(request.PostFormValue("csrf_token")))
}

func (g *csrfGuard) sign(token string) string {
	mac := hmac.New(sha256.New, g.key)
	_, _ = mac.Write([]byte(token))
	return token + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (g *csrfGuard) verify(value string) (string, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return "", false
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, g.key)
	_, _ = mac.Write([]byte(parts[0]))
	return parts[0], hmac.Equal(provided, mac.Sum(nil))
}
