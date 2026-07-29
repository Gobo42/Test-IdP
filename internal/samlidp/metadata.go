package samlidp

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"

	"testidp/internal/certs"
)

// EntityID returns the canonical IdP Entity ID for a public base URL.
func EntityID(baseURL *url.URL) string {
	if baseURL == nil {
		return ""
	}
	return publicEndpoint(baseURL, "/entity")
}

func publicEndpoint(baseURL *url.URL, path string) string {
	copy := *baseURL
	copy.Path = strings.TrimRight(copy.Path, "/") + path
	copy.RawPath = ""
	copy.RawQuery = ""
	copy.Fragment = ""
	return copy.String()
}

// GenerateMetadata returns current IdP metadata for the active certificate.
func GenerateMetadata(baseURL *url.URL, pair certs.Pair) ([]byte, error) {
	if baseURL == nil || pair.Certificate == nil {
		return nil, fmt.Errorf("base URL and active certificate are required")
	}
	certificate := base64.StdEncoding.EncodeToString(pair.Certificate.Raw)
	descriptor := saml.EntityDescriptor{
		EntityID:      EntityID(baseURL),
		ValidUntil:    pair.NotAfter.UTC(),
		CacheDuration: 24 * time.Hour,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{
				RoleDescriptor: saml.RoleDescriptor{
					ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
					KeyDescriptors: []saml.KeyDescriptor{{
						Use: "signing",
						KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
							X509Certificates: []saml.X509Certificate{{Data: certificate}},
						}},
					}},
				},
				NameIDFormats: []saml.NameIDFormat{
					"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
					"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
					"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
					"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
				},
			},
			SingleSignOnServices: []saml.Endpoint{
				{Binding: saml.HTTPRedirectBinding, Location: publicEndpoint(baseURL, "/saml/sso")},
				{Binding: saml.HTTPPostBinding, Location: publicEndpoint(baseURL, "/saml/sso")},
			},
		}},
	}
	body, err := xml.MarshalIndent(descriptor, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}
