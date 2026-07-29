package admin

import (
	"net/http"

	"testidp/internal/logging"
	"testidp/internal/samlidp"
)

func (h *handler) metadataPage(response http.ResponseWriter, request *http.Request) {
	body, err := samlidp.GenerateMetadata(h.deps.BaseURL, h.deps.Certificates.Active())
	if err != nil {
		h.deps.Logger.Debug(request.Context(), "IdP metadata generation failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to generate metadata", http.StatusInternalServerError)
		return
	}
	if request.URL.Query().Get("download") == "1" {
		response.Header().Set("Content-Type", "application/samlmetadata+xml")
		response.Header().Set("Content-Disposition", `attachment; filename="test-idp-metadata.xml"`)
		_, _ = response.Write(body)
		return
	}
	h.render(response, request, "metadata.html", http.StatusOK, pageData{
		Title: "IdP metadata", Metadata: string(body),
	})
}
