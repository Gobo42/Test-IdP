package admin_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"testidp/internal/samlidp"
)

func TestCertificateRotateAndRestoreRefreshesMetadata(t *testing.T) {
	fixture := newAdminFixture(t)
	originalMetadata, err := samlidp.GenerateMetadata(fixture.BaseURL, fixture.Certs.Active())
	if err != nil {
		t.Fatal(err)
	}
	originalFingerprint := fixture.Certs.Active().Fingerprint
	response := fixture.post(t, "/admin/certificates/rotate", nil)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("rotate status=%d body=%s", response.Code, response.Body.String())
	}
	rotatedMetadata, err := samlidp.GenerateMetadata(fixture.BaseURL, fixture.Certs.Active())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(originalMetadata, rotatedMetadata) {
		t.Fatal("metadata did not change after rotation")
	}
	archives, err := fixture.Certs.Archives()
	if err != nil {
		t.Fatal(err)
	}
	archiveID := ""
	for _, archive := range archives {
		if archive.Fingerprint == originalFingerprint {
			archiveID = archive.ID
		}
	}
	if archiveID == "" {
		t.Fatal("original certificate was not archived")
	}
	response = fixture.post(t, "/admin/certificates/restore", url.Values{
		"archive_id": {archiveID}, "confirm": {"restore"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("restore status=%d body=%s", response.Code, response.Body.String())
	}
	if fixture.Certs.Active().Fingerprint != originalFingerprint {
		t.Fatal("original certificate not restored")
	}
}

func TestMetadataDownloadMatchesPublicEndpoint(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/metadata?download=1", nil))
	expected, err := samlidp.GenerateMetadata(fixture.BaseURL, fixture.Certs.Active())
	if err != nil {
		t.Fatal(err)
	}
	if response.Header().Get("Content-Type") != "application/samlmetadata+xml" {
		t.Fatalf("content type=%q", response.Header().Get("Content-Type"))
	}
	if !bytes.Equal(response.Body.Bytes(), expected) {
		t.Fatal("admin metadata differs from generated public metadata")
	}
}

func TestRestoreRejectsPathShapedArchiveWithoutChangingActivePair(t *testing.T) {
	fixture := newAdminFixture(t)
	before := fixture.Certs.Active().Fingerprint
	response := fixture.post(t, "/admin/certificates/restore", url.Values{
		"archive_id": {"../idp"}, "confirm": {"restore"},
	})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if fixture.Certs.Active().Fingerprint != before {
		t.Fatal("invalid restore changed active certificate")
	}
}
