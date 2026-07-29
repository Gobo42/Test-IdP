package admin

import (
	"net/http"
	"time"

	"testidp/internal/logging"
	"testidp/internal/sps"
	"testidp/internal/users"
)

func (h *handler) storagePage(response http.ResponseWriter, request *http.Request) {
	h.statusMu.RLock()
	data := pageData{
		Title:           "Storage status",
		Diagnostics:     append([]users.Diagnostic(nil), h.diagnostics...),
		ReloadError:     h.reloadError,
		SPDiagnostics:   append([]sps.Diagnostic(nil), h.spDiagnostics...),
		SPReloadError:   h.spReloadError,
		UsersReloadedAt: h.usersReloadedAt,
		SPsReloadedAt:   h.spsReloadedAt,
		Layout:          h.deps.Layout,
	}
	h.statusMu.RUnlock()
	h.render(response, request, "storage.html", http.StatusOK, data)
}

func (h *handler) reloadSPs(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	diagnostics, err := h.deps.SPs.Reload()
	for _, diagnostic := range diagnostics {
		h.deps.Logger.Debug(request.Context(), "service provider load diagnostic",
			logging.String("path", diagnostic.Path),
			logging.String("entity_id", diagnostic.EntityID),
			logging.String("reason", diagnostic.Err.Error()))
	}
	h.statusMu.Lock()
	h.spDiagnostics = append([]sps.Diagnostic(nil), diagnostics...)
	h.spReloadError = ""
	if err != nil {
		h.spReloadError = err.Error()
		h.deps.Logger.Debug(request.Context(), "service provider reload failed",
			logging.String("error", err.Error()))
	} else {
		h.spsReloadedAt = time.Now().UTC()
	}
	h.statusMu.Unlock()
	http.Redirect(response, request, "/admin/storage", http.StatusSeeOther)
}
