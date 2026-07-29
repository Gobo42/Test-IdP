package samlidp

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/crewjam/saml"
	xrv "github.com/mattermost/xml-roundtrip-validator"
)

const (
	RedirectBinding = "redirect"
	POSTBinding     = "post"
)

// Request is a decoded AuthnRequest plus binding data needed for signatures.
type Request struct {
	Binding        string
	XML            []byte
	RelayState     string
	AuthnRequest   saml.AuthnRequest
	RawSAMLRequest string
	RawRelayState  string
	RawSigAlg      string
	RawSignature   string
}

// DecodeAuthnRequest safely decodes Redirect- or POST-bound AuthnRequest XML.
func DecodeAuthnRequest(response http.ResponseWriter, request *http.Request, maxBytes int64) (*Request, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("request size limit must be positive")
	}
	decoded := &Request{}
	var encoded string
	switch request.Method {
	case http.MethodGet:
		decoded.Binding = RedirectBinding
		query := request.URL.Query()
		encoded = query.Get("SAMLRequest")
		decoded.RelayState = query.Get("RelayState")
		decoded.RawSAMLRequest = rawQueryValue(request.URL.RawQuery, "SAMLRequest")
		decoded.RawRelayState = rawQueryValue(request.URL.RawQuery, "RelayState")
		decoded.RawSigAlg = rawQueryValue(request.URL.RawQuery, "SigAlg")
		decoded.RawSignature = rawQueryValue(request.URL.RawQuery, "Signature")
	case http.MethodPost:
		decoded.Binding = POSTBinding
		request.Body = http.MaxBytesReader(response, request.Body, maxBytes)
		if err := request.ParseForm(); err != nil {
			return nil, fmt.Errorf("parse SAML form: %w", err)
		}
		encoded = request.PostForm.Get("SAMLRequest")
		decoded.RelayState = request.PostForm.Get("RelayState")
	default:
		return nil, fmt.Errorf("method %s is not allowed", request.Method)
	}
	if encoded == "" {
		return nil, fmt.Errorf("SAMLRequest is required")
	}
	if len(decoded.RelayState) > 80 {
		return nil, fmt.Errorf("RelayState exceeds 80 bytes")
	}

	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode SAMLRequest: %w", err)
	}
	if decoded.Binding == RedirectBinding {
		inflater := flate.NewReader(bytes.NewReader(wire))
		defer inflater.Close()
		wire, err = io.ReadAll(io.LimitReader(inflater, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("inflate SAMLRequest: %w", err)
		}
	}
	if int64(len(wire)) > maxBytes {
		return nil, fmt.Errorf("SAMLRequest exceeds size limit")
	}
	if err := xrv.Validate(bytes.NewReader(wire)); err != nil {
		return nil, fmt.Errorf("validate AuthnRequest XML: %w", err)
	}
	if err := xml.Unmarshal(wire, &decoded.AuthnRequest); err != nil {
		return nil, fmt.Errorf("parse AuthnRequest XML: %w", err)
	}
	decoded.XML = append([]byte(nil), wire...)
	return decoded, nil
}

func rawQueryValue(rawQuery, key string) string {
	prefix := key + "="
	for _, part := range strings.Split(rawQuery, "&") {
		if strings.HasPrefix(part, prefix) {
			return strings.TrimPrefix(part, prefix)
		}
	}
	return ""
}
