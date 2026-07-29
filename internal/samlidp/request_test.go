package samlidp_test

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"testidp/internal/samlidp"
)

func TestDecodeRedirect(t *testing.T) {
	testDecodeRedirectAndPOST(t)
}

func TestDecodePOST(t *testing.T) {
	testDecodeRedirectAndPOST(t)
}

func testDecodeRedirectAndPOST(t *testing.T) {
	xml := authnXML(time.Now().UTC(), "_request-1", validIssuer, validACS, validSSO)
	var compressed bytes.Buffer
	writer, _ := flate.NewWriter(&compressed, flate.DefaultCompression)
	_, _ = writer.Write([]byte(xml))
	_ = writer.Close()
	redirect := httptest.NewRequest(http.MethodGet,
		"/saml/sso?SAMLRequest="+url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))+"&RelayState=opaque",
		nil)
	got, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), redirect, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got.Binding != samlidp.RedirectBinding || got.RelayState != "opaque" || got.AuthnRequest.ID != "_request-1" {
		t.Fatalf("redirect=%#v", got)
	}

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(xml))}, "RelayState": {"opaque"}}
	post := httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got, err = samlidp.DecodeAuthnRequest(httptest.NewRecorder(), post, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got.Binding != samlidp.POSTBinding || got.AuthnRequest.ID != "_request-1" {
		t.Fatalf("post=%#v", got)
	}
}

func TestDecodeRejectsOversizedRelayStateAndUnknownMethod(t *testing.T) {
	request := httptest.NewRequest(http.MethodPut, "/saml/sso", nil)
	if _, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), request, 1024); err == nil {
		t.Fatal("PUT accepted")
	}
	form := url.Values{"SAMLRequest": {"AA=="}, "RelayState": {strings.Repeat("x", 81)}}
	request = httptest.NewRequest(http.MethodPost, "/saml/sso", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := samlidp.DecodeAuthnRequest(httptest.NewRecorder(), request, 1024); err == nil {
		t.Fatal("oversized RelayState accepted")
	}
}
