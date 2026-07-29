package admin

import (
	"encoding/pem"
	"net/http"

	"testidp/internal/logging"
)

func (h *handler) certificatesPage(response http.ResponseWriter, request *http.Request) {
	archives, err := h.deps.Certificates.Archives()
	if err != nil {
		h.deps.Logger.Debug(request.Context(), "certificate archive listing failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to list certificate archives", http.StatusInternalServerError)
		return
	}
	h.render(response, request, "certificates.html", http.StatusOK, pageData{
		Title: "Signing certificate", Certificate: h.deps.Certificates.Active(), Archives: archives,
	})
}

func (h *handler) downloadCertificate(response http.ResponseWriter, _ *http.Request) {
	pair := h.deps.Certificates.Active()
	response.Header().Set("Content-Type", "application/x-pem-file")
	response.Header().Set("Content-Disposition", `attachment; filename="test-idp-signing.crt"`)
	_ = pem.Encode(response, &pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate.Raw})
}

func (h *handler) rotateCertificate(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	if _, err := h.deps.Certificates.Rotate(request.Context()); err != nil {
		h.deps.Logger.Debug(request.Context(), "certificate rotation failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to rotate signing certificate", http.StatusInternalServerError)
		return
	}
	http.Redirect(response, request, "/admin/certificates", http.StatusSeeOther)
}

func (h *handler) restoreCertificate(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	if request.PostForm.Get("confirm") != "restore" {
		h.validationError(request, "confirmation", "certificate restore was not confirmed")
		http.Error(response, "Type restore to confirm", http.StatusUnprocessableEntity)
		return
	}
	archiveID := request.PostForm.Get("archive_id")
	archives, err := h.deps.Certificates.Archives()
	if err != nil {
		h.deps.Logger.Debug(request.Context(), "certificate archive listing failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to list certificate archives", http.StatusInternalServerError)
		return
	}
	known := false
	for _, archive := range archives {
		if archive.ID == archiveID {
			known = true
			break
		}
	}
	if !known {
		h.validationError(request, "archive_id", "archive is not available")
		http.Error(response, "Archive is not available", http.StatusUnprocessableEntity)
		return
	}
	if _, err := h.deps.Certificates.Restore(request.Context(), archiveID); err != nil {
		h.deps.Logger.Debug(request.Context(), "certificate restore failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to restore signing certificate", http.StatusInternalServerError)
		return
	}
	http.Redirect(response, request, "/admin/certificates", http.StatusSeeOther)
}
