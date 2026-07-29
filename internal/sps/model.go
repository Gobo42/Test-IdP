package sps

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	HTTPPostBinding     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	HTTPRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

	AttributeNameIdentifier = "nameIdentifier"
	AttributeUsername       = "username"
	AttributeDisplayName    = "displayName"
	AttributeEmail          = "email"
	AttributeUPN            = "upn"
	AttributeGroup          = "Group"

	URIAttributeNameFormat   = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	BasicAttributeNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	PersistentNameIDFormat   = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

	CanonicalizationExclusive10 = "http://www.w3.org/2001/10/xml-exc-c14n#"
	CanonicalizationInclusive11 = "http://www.w3.org/2006/12/xml-c14n11"
	CanonicalizationInclusive10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"

	DefaultCanonicalizationMethod = CanonicalizationExclusive10
)

var slugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// SigningMode controls which SAML XML elements receive signatures.
type SigningMode string

const (
	SignAssertion SigningMode = "assertion"
	SignResponse  SigningMode = "response"
	SignBoth      SigningMode = "both"
)

// ACSEndpoint is one registered assertion consumer service.
type ACSEndpoint struct {
	Binding   string `toml:"binding"`
	Location  string `toml:"location"`
	Index     int    `toml:"index"`
	IsDefault bool   `toml:"is_default"`
}

// AttributeMapping controls one exact outgoing SAML Attribute.
type AttributeMapping struct {
	Name    string `toml:"name"`
	Claim   string `toml:"claim,omitempty"`
	Format  string `toml:"format,omitempty"`
	Enabled bool   `toml:"enabled"`
}

// ServiceProvider is one normalized SP definition.
type ServiceProvider struct {
	Name                      string              `toml:"name"`
	Slug                      string              `toml:"slug"`
	EntityID                  string              `toml:"entity_id"`
	Source                    string              `toml:"source"`
	MetadataFile              string              `toml:"metadata_file,omitempty"`
	ACS                       []ACSEndpoint       `toml:"acs"`
	NameIDSource              string              `toml:"name_id_source"`
	NameIDFormat              string              `toml:"name_id_format"`
	SigningMode               SigningMode         `toml:"signing_mode"`
	CanonicalizationMethod    string              `toml:"canonicalization_method"`
	RequireSignedAuthnRequest bool                `toml:"require_signed_authn_request"`
	AttributeMappings         []AttributeMapping  `toml:"attribute_mappings,omitempty"`
	ReleasedAttributes        []string            `toml:"released_attributes,omitempty"`
	CertificateFiles          []string            `toml:"signing_certificate_files,omitempty"`
	SigningCertificates       []*x509.Certificate `toml:"-"`
	Comment                   string              `toml:"comment,omitempty"`
}

// StandardAttributeMappings returns fresh standard mappings in assertion order.
func StandardAttributeMappings(enabled bool) []AttributeMapping {
	return []AttributeMapping{
		{
			Name: AttributeNameIdentifier, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier",
			Format: URIAttributeNameFormat,
		},
		{
			Name: AttributeUsername, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
			Format: URIAttributeNameFormat,
		},
		{
			Name: AttributeDisplayName, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
			Format: URIAttributeNameFormat,
		},
		{
			Name: AttributeEmail, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
			Format: URIAttributeNameFormat,
		},
		{
			Name: AttributeUPN, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
			Format: URIAttributeNameFormat,
		},
		{
			Name: AttributeGroup, Enabled: enabled,
			Claim:  "http://schemas.xmlsoap.org/claims/Group",
			Format: URIAttributeNameFormat,
		},
	}
}

// NormalizeCanonicalizationMethod supplies the compatible default for legacy definitions.
func NormalizeCanonicalizationMethod(sp *ServiceProvider) {
	if sp == nil {
		return
	}
	sp.CanonicalizationMethod = strings.TrimSpace(sp.CanonicalizationMethod)
	if sp.CanonicalizationMethod == "" {
		sp.CanonicalizationMethod = DefaultCanonicalizationMethod
	}
}

// NormalizeAttributeMappings converts a legacy release list and trims mapping fields.
func NormalizeAttributeMappings(sp *ServiceProvider) {
	if sp == nil {
		return
	}
	if sp.AttributeMappings == nil {
		selected := make(map[string]struct{}, len(sp.ReleasedAttributes))
		for _, name := range sp.ReleasedAttributes {
			selected[name] = struct{}{}
		}
		sp.AttributeMappings = StandardAttributeMappings(false)
		for index := range sp.AttributeMappings {
			legacyName := sp.AttributeMappings[index].Name
			if legacyName == AttributeGroup {
				legacyName = "groups"
			}
			_, sp.AttributeMappings[index].Enabled = selected[legacyName]
		}
		for _, name := range sp.ReleasedAttributes {
			if validLegacyStandardAttribute(name) {
				continue
			}
			claim := strings.TrimPrefix(name, "claim:")
			sp.AttributeMappings = append(sp.AttributeMappings, AttributeMapping{
				Name: name, Claim: claim, Format: BasicAttributeNameFormat, Enabled: true,
			})
		}
	}
	for index := range sp.AttributeMappings {
		sp.AttributeMappings[index].Name = strings.TrimSpace(sp.AttributeMappings[index].Name)
		sp.AttributeMappings[index].Claim = strings.TrimSpace(sp.AttributeMappings[index].Claim)
		sp.AttributeMappings[index].Format = strings.TrimSpace(sp.AttributeMappings[index].Format)
	}
	sp.ReleasedAttributes = nil
}

// ValidateDefinition checks safety independent of the current users file.
func ValidateDefinition(sp *ServiceProvider) error {
	if sp == nil {
		return fmt.Errorf("service provider is required")
	}
	sp = normalizedDefinition(sp)
	var problems []error
	if strings.TrimSpace(sp.Name) == "" {
		problems = append(problems, fmt.Errorf("name is required"))
	}
	if !slugPattern.MatchString(sp.Slug) {
		problems = append(problems, fmt.Errorf("invalid slug %q", sp.Slug))
	}
	if sp.MetadataFile != "" && sp.MetadataFile != sp.Slug+"-metadata.xml" {
		problems = append(problems,
			fmt.Errorf("metadata file must be %q", sp.Slug+"-metadata.xml"))
	}
	if !validHTTPURL(sp.EntityID) {
		problems = append(problems, fmt.Errorf("invalid entity ID %q", sp.EntityID))
	}
	if sp.Source != "manual" && sp.Source != "imported" {
		problems = append(problems, fmt.Errorf("source must be manual or imported"))
	}
	seenACS := make(map[string]struct{})
	hasPost := false
	for _, endpoint := range sp.ACS {
		if endpoint.Binding != HTTPPostBinding && endpoint.Binding != HTTPRedirectBinding {
			problems = append(problems, fmt.Errorf("unsupported ACS binding %q", endpoint.Binding))
		}
		if endpoint.Binding == HTTPPostBinding {
			hasPost = true
		}
		if !validHTTPURL(endpoint.Location) {
			problems = append(problems, fmt.Errorf("invalid ACS URL %q", endpoint.Location))
		}
		key := fmt.Sprintf("%s|%s|%d", endpoint.Binding, endpoint.Location, endpoint.Index)
		if _, exists := seenACS[key]; exists {
			problems = append(problems, fmt.Errorf("duplicate ACS %q", endpoint.Location))
		}
		seenACS[key] = struct{}{}
	}
	if len(sp.ACS) == 0 || !hasPost {
		problems = append(problems, fmt.Errorf("at least one HTTP-POST ACS is required"))
	}
	if !validNameIDSource(sp.NameIDSource) {
		problems = append(problems, fmt.Errorf("invalid NameID source %q", sp.NameIDSource))
	}
	if !strings.HasPrefix(sp.NameIDFormat, "urn:") {
		problems = append(problems, fmt.Errorf("NameID format must be a URN"))
	}
	if sp.NameIDFormat == PersistentNameIDFormat &&
		sp.NameIDSource != AttributeNameIdentifier {
		problems = append(problems,
			fmt.Errorf("persistent NameID format requires Name Identifier source"))
	}
	switch sp.SigningMode {
	case SignAssertion, SignResponse, SignBoth:
	default:
		problems = append(problems, fmt.Errorf("invalid signing mode %q", sp.SigningMode))
	}
	if !validCanonicalizationMethod(sp.CanonicalizationMethod) {
		problems = append(problems,
			fmt.Errorf("invalid canonicalization method %q", sp.CanonicalizationMethod))
	}
	seenNames := make(map[string]struct{}, len(sp.AttributeMappings))
	seenClaims := make(map[string]struct{}, len(sp.AttributeMappings))
	enabled := 0
	for _, mapping := range sp.AttributeMappings {
		name := strings.TrimSpace(mapping.Name)
		claim := strings.TrimSpace(mapping.Claim)
		format := strings.TrimSpace(mapping.Format)
		if !validAttributeMappingName(name) {
			problems = append(problems, fmt.Errorf("invalid attribute mapping name %q", mapping.Name))
		}
		if _, exists := seenNames[name]; exists {
			problems = append(problems, fmt.Errorf("duplicate attribute mapping name %q", name))
		}
		seenNames[name] = struct{}{}
		if !mapping.Enabled {
			continue
		}
		enabled++
		if claim == "" {
			problems = append(problems, fmt.Errorf("attribute mapping %q claim is required", name))
		}
		if format == "" {
			problems = append(problems, fmt.Errorf("attribute mapping %q format is required", name))
		} else if !validAttributeFormat(format) {
			problems = append(problems, fmt.Errorf("attribute mapping %q format must be an absolute URI", name))
		}
		if claim != "" {
			if _, exists := seenClaims[claim]; exists {
				problems = append(problems, fmt.Errorf("duplicate enabled outgoing claim %q", claim))
			}
			seenClaims[claim] = struct{}{}
		}
	}
	if enabled == 0 {
		problems = append(problems, fmt.Errorf("at least one attribute mapping must be enabled"))
	}
	if sp.RequireSignedAuthnRequest &&
		len(sp.CertificateFiles) == 0 &&
		len(sp.SigningCertificates) == 0 {
		problems = append(problems, fmt.Errorf("signed AuthnRequests require a signing certificate"))
	}
	return errors.Join(problems...)
}

// ValidateForWrite also rejects references absent from the current claims set.
func ValidateForWrite(sp *ServiceProvider, knownClaims map[string]struct{}) error {
	if sp == nil {
		return ValidateDefinition(nil)
	}
	var problems []error
	if err := ValidateDefinition(sp); err != nil {
		problems = append(problems, err)
	}
	candidate := normalizedDefinition(sp)
	references := make([]string, 0, len(candidate.AttributeMappings)+1)
	for _, mapping := range candidate.AttributeMappings {
		references = append(references, mapping.Name)
	}
	references = append(references, candidate.NameIDSource)
	for _, reference := range references {
		if !strings.HasPrefix(reference, "claim:") {
			continue
		}
		name := strings.TrimPrefix(reference, "claim:")
		if _, exists := knownClaims[name]; !exists {
			problems = append(problems, fmt.Errorf("unknown claim %q", reference))
		}
	}
	return errors.Join(problems...)
}

func validHTTPURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Host != "" &&
		(parsed.Scheme == "http" || parsed.Scheme == "https") &&
		parsed.User == nil && parsed.Fragment == ""
}

func validNameIDSource(value string) bool {
	switch value {
	case AttributeNameIdentifier, AttributeUsername, AttributeEmail, AttributeDisplayName, AttributeUPN:
		return true
	}
	return strings.HasPrefix(value, "claim:") && len(strings.TrimPrefix(value, "claim:")) > 0
}

func validAttributeMappingName(value string) bool {
	switch value {
	case AttributeNameIdentifier, AttributeUsername, AttributeDisplayName, AttributeEmail, AttributeUPN, AttributeGroup:
		return true
	}
	return strings.HasPrefix(value, "claim:") && len(strings.TrimPrefix(value, "claim:")) > 0
}

func validLegacyStandardAttribute(value string) bool {
	switch value {
	case "username", "displayName", "email", "groups":
		return true
	default:
		return false
	}
}

func validAttributeFormat(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.IsAbs() && parsed.Scheme != ""
}

func normalizedDefinition(sp *ServiceProvider) *ServiceProvider {
	if sp == nil {
		return nil
	}
	copy := *sp
	copy.AttributeMappings = append([]AttributeMapping(nil), sp.AttributeMappings...)
	copy.ReleasedAttributes = append([]string(nil), sp.ReleasedAttributes...)
	NormalizeCanonicalizationMethod(&copy)
	NormalizeAttributeMappings(&copy)
	return &copy
}

func validCanonicalizationMethod(value string) bool {
	switch value {
	case CanonicalizationExclusive10,
		CanonicalizationInclusive11,
		CanonicalizationInclusive10:
		return true
	default:
		return false
	}
}
