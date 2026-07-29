package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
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
	"testidp/internal/sessions"
	"testidp/internal/sps"
	"testidp/internal/storage"
	"testidp/internal/users"
)

// Dependencies contains services required by the unauthenticated admin portal.
type Dependencies struct {
	Users        *users.Store
	SPs          *sps.Store
	Certificates *certs.Store
	BaseURL      *url.URL
	Layout       storage.Layout
	Logger       *logging.Logger
	Sessions     *sessions.Store
	Activity     *activity.Hub
	Config       *config.Store
	CSRFKey      []byte
}

type handler struct {
	deps            Dependencies
	templates       *template.Template
	csrf            csrfGuard
	statusMu        sync.RWMutex
	diagnostics     []users.Diagnostic
	reloadError     string
	spDiagnostics   []sps.Diagnostic
	spReloadError   string
	usersReloadedAt time.Time
	spsReloadedAt   time.Time
}

type pageData struct {
	Warning                 string
	CSRFToken               string
	Title                   string
	Error                   string
	Snapshot                *users.Snapshot
	Users                   []users.User
	User                    users.User
	OriginalUsername        string
	IsNew                   bool
	Diagnostics             []users.Diagnostic
	ReloadError             string
	Skipped                 int
	SPs                     *sps.Snapshot
	SP                      *sps.ServiceProvider
	OriginalSPSlug          string
	ImportName              string
	ImportMetadataXML       string
	AttributeMappings       []attributeMappingRow
	NameIDOptions           []nameIDOption
	NameIDFormats           []nameIDFormatOption
	CanonicalizationOptions []canonicalizationOption
	Archives                []certs.Archive
	Certificate             certs.Pair
	Metadata                string
	SPDiagnostics           []sps.Diagnostic
	SPReloadError           string
	UsersReloadedAt         time.Time
	SPsReloadedAt           time.Time
	Layout                  storage.Layout
	Stream                  string
	Dashboard               dashboardSnapshot
	GroupRows               []identityRow
	ClaimRows               []identityRow
	LoginField              string
	LoginFieldValid         bool
}

//go:embed static/*
var adminAssets embed.FS

// New constructs the admin portal handler. The portal intentionally has no authentication.
func New(dependencies Dependencies) (http.Handler, error) {
	if dependencies.Users == nil || dependencies.SPs == nil ||
		dependencies.Certificates == nil || dependencies.BaseURL == nil ||
		dependencies.Logger == nil || dependencies.Sessions == nil ||
		dependencies.Activity == nil || dependencies.Config == nil ||
		len(dependencies.CSRFKey) < 32 {
		return nil, fmt.Errorf("complete admin dependencies are required")
	}
	templates, err := parseTemplates()
	if err != nil {
		return nil, fmt.Errorf("parse admin templates: %w", err)
	}
	app := &handler{
		deps: dependencies, templates: templates,
		csrf: csrfGuard{key: append([]byte(nil), dependencies.CSRFKey...)},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin", app.dashboard)
	mux.HandleFunc("GET /admin/users", app.usersPage)
	mux.HandleFunc("POST /admin/users/login-field", app.updateLoginField)
	mux.HandleFunc("GET /admin/users/new", app.newUserPage)
	mux.HandleFunc("POST /admin/users/new", app.createUser)
	mux.HandleFunc("GET /admin/users/{username}/edit", app.editUserPage)
	mux.HandleFunc("POST /admin/users/{username}", app.updateUser)
	mux.HandleFunc("POST /admin/users/{username}/delete", app.deleteUser)
	mux.HandleFunc("POST /admin/users/nameid-history/clear", app.clearRetiredNameIDHistory)
	mux.HandleFunc("GET /admin/groups", app.groupsPage)
	mux.HandleFunc("POST /admin/groups/save", app.saveGroups)
	mux.HandleFunc("POST /admin/groups", app.createGroup)
	mux.HandleFunc("POST /admin/groups/{name}", app.updateGroup)
	mux.HandleFunc("POST /admin/groups/{name}/delete", app.deleteGroup)
	mux.HandleFunc("GET /admin/claims", app.claimsPage)
	mux.HandleFunc("POST /admin/claims/save", app.saveClaims)
	mux.HandleFunc("POST /admin/claims", app.createClaim)
	mux.HandleFunc("POST /admin/claims/{name}", app.updateClaim)
	mux.HandleFunc("POST /admin/claims/{name}/delete", app.deleteClaim)
	mux.HandleFunc("POST /admin/claims/reorder", app.reorderClaims)
	mux.HandleFunc("POST /admin/storage/reload-users", app.reloadUsers)
	mux.HandleFunc("GET /admin/service-providers", app.serviceProvidersPage)
	mux.HandleFunc("GET /admin/service-providers/new", app.newServiceProviderPage)
	mux.HandleFunc("POST /admin/service-providers/new", app.createServiceProvider)
	mux.HandleFunc("GET /admin/service-providers/{slug}/edit", app.editServiceProviderPage)
	mux.HandleFunc("POST /admin/service-providers/{slug}", app.updateServiceProvider)
	mux.HandleFunc("POST /admin/service-providers/{slug}/delete", app.deleteServiceProvider)
	mux.HandleFunc("POST /admin/service-providers/import", app.importServiceProvider)
	mux.HandleFunc("GET /admin/certificates", app.certificatesPage)
	mux.HandleFunc("GET /admin/certificates/download", app.downloadCertificate)
	mux.HandleFunc("POST /admin/certificates/rotate", app.rotateCertificate)
	mux.HandleFunc("POST /admin/certificates/restore", app.restoreCertificate)
	mux.HandleFunc("GET /admin/metadata", app.metadataPage)
	mux.HandleFunc("GET /admin/storage", app.storagePage)
	mux.HandleFunc("POST /admin/storage/reload-sps", app.reloadSPs)
	mux.HandleFunc("GET /admin/logs", app.logsPage)
	mux.HandleFunc("GET /admin/logs/ws", app.logsWebSocket)
	mux.HandleFunc("GET /admin/dashboard/ws", app.dashboardWebSocket)
	mux.Handle("GET /admin/static/", http.StripPrefix("/admin/", http.FileServer(http.FS(adminAssets))))
	return adminHeaders(mux), nil
}

func adminHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'")
		request.Body = http.MaxBytesReader(response, request.Body, 2<<20)
		next.ServeHTTP(response, request)
	})
}

func (h *handler) render(response http.ResponseWriter, request *http.Request, name string, status int, data pageData) {
	token, err := h.csrf.ensure(response, request)
	if err != nil {
		http.Error(response, "Unable to create form token", http.StatusInternalServerError)
		return
	}
	data.Warning = "Test Identity Provider — Not for Production — Admin Requires No Authentication"
	data.CSRFToken = token
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	if err := h.templates.ExecuteTemplate(response, name, data); err != nil {
		h.deps.Logger.Debug(request.Context(), "admin template rendering failed",
			logging.String("template", name), logging.String("error", err.Error()))
	}
}

func (h *handler) requireCSRF(response http.ResponseWriter, request *http.Request) bool {
	var err error
	if strings.HasPrefix(request.Header.Get("Content-Type"), "multipart/form-data") {
		err = request.ParseMultipartForm(2 << 20)
	} else {
		err = request.ParseForm()
	}
	if err != nil || !h.csrf.validate(request) {
		h.validationError(request, "csrf_token", "invalid or missing form token")
		http.Error(response, "Invalid form token", http.StatusForbidden)
		return false
	}
	return true
}

func (h *handler) validationError(request *http.Request, field, reason string) {
	h.deps.Logger.Debug(request.Context(), "admin validation failed",
		logging.String("field", field), logging.String("reason", reason))
}

type csrfGuard struct {
	key []byte
}

func (g *csrfGuard) ensure(response http.ResponseWriter, request *http.Request) (string, error) {
	if cookie, err := request.Cookie("testidp_admin_csrf"); err == nil {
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
		Name: "testidp_admin_csrf", Value: g.sign(token), Path: "/admin",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	return token, nil
}

func (g *csrfGuard) validate(request *http.Request) bool {
	cookie, err := request.Cookie("testidp_admin_csrf")
	if err != nil {
		return false
	}
	token, ok := g.verify(cookie.Value)
	return ok && hmac.Equal([]byte(token), []byte(request.PostFormValue("csrf_token")))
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
