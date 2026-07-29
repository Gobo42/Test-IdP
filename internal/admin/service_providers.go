package admin

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"testidp/internal/sps"
	"testidp/internal/users"
)

type attributeMappingRow struct {
	Name        string
	Claim       string
	Format      string
	Description string
	Enabled     bool
}

type nameIDOption struct {
	Value string
	Label string
}

type nameIDFormatOption struct {
	Label       string
	Value       string
	Description string
}

type canonicalizationOption struct {
	Value string
	Label string
}

func (h *handler) serviceProvidersPage(response http.ResponseWriter, request *http.Request) {
	h.render(response, request, "service_providers.html", http.StatusOK, pageData{
		Title: "Service providers", SPs: h.deps.SPs.Snapshot(),
	})
}

func (h *handler) newServiceProviderPage(response http.ResponseWriter, request *http.Request) {
	sp := &sps.ServiceProvider{
		Source: "manual", NameIDSource: "username",
		NameIDFormat:           "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:            sps.SignBoth,
		CanonicalizationMethod: sps.DefaultCanonicalizationMethod,
		AttributeMappings:      sps.StandardAttributeMappings(true),
	}
	h.renderSPForm(response, request, sp, true, "", http.StatusOK)
}

func (h *handler) editServiceProviderPage(response http.ResponseWriter, request *http.Request) {
	sp, exists := h.deps.SPs.Snapshot().BySlug[request.PathValue("slug")]
	if !exists {
		http.NotFound(response, request)
		return
	}
	h.renderSPForm(response, request, sp, false, "", http.StatusOK)
}

func (h *handler) createServiceProvider(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.saveServiceProvider(response, request, "", true)
}

func (h *handler) updateServiceProvider(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.saveServiceProvider(response, request, request.PathValue("slug"), false)
}

func (h *handler) saveServiceProvider(response http.ResponseWriter, request *http.Request, originalSlug string, isNew bool) {
	claims := h.deps.Users.Snapshot().Claims
	sp, err := serviceProviderFromForm(request, claims)
	if err != nil {
		h.validationError(request, "service_provider", err.Error())
		h.renderSPForm(response, request, sp, isNew, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if !isNew {
		_, exists := h.deps.SPs.Snapshot().BySlug[originalSlug]
		if !exists {
			http.NotFound(response, request)
			return
		}
	}
	var saveErr error
	if isNew {
		saveErr = h.deps.SPs.Create(sp)
	} else {
		saveErr = h.deps.SPs.RenameReplace(originalSlug, sp)
	}
	if saveErr != nil {
		h.validationError(request, "service_provider", saveErr.Error())
		h.renderSPForm(response, request, sp, isNew, saveErr.Error(), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(response, request, "/admin/service-providers", http.StatusSeeOther)
}

func serviceProviderFromForm(request *http.Request, claims []users.Claim) (*sps.ServiceProvider, error) {
	mappings, mappingErr := attributeMappingsFromForm(request, claims)
	signingMode, signingModeErr := signingModeFromForm(request)
	name := strings.TrimSpace(request.PostForm.Get("name"))
	slug, slugErr := sps.SlugFromName(name)
	sp := &sps.ServiceProvider{
		Name:                      name,
		Slug:                      slug,
		EntityID:                  strings.TrimSpace(request.PostForm.Get("entity_id")),
		Source:                    "manual",
		NameIDSource:              request.PostForm.Get("name_id_source"),
		NameIDFormat:              request.PostForm.Get("name_id_format"),
		SigningMode:               signingMode,
		CanonicalizationMethod:    strings.TrimSpace(request.PostForm.Get("canonicalization_method")),
		RequireSignedAuthnRequest: request.PostForm.Get("require_signed_authn_request") == "true",
		AttributeMappings:         mappings,
		Comment:                   request.PostForm.Get("comment"),
	}
	locations := request.PostForm["acs_url"]
	bindings := request.PostForm["acs_binding"]
	for index, location := range locations {
		if strings.TrimSpace(location) == "" {
			continue
		}
		binding := sps.HTTPPostBinding
		if index < len(bindings) && bindings[index] != "" {
			binding = bindings[index]
		}
		sp.ACS = append(sp.ACS, sps.ACSEndpoint{
			Binding: binding, Location: strings.TrimSpace(location),
			Index: index, IsDefault: index == 0,
		})
	}
	if slugErr != nil {
		return sp, slugErr
	}
	if len(sp.ACS) == 0 {
		return sp, fmt.Errorf("at least one ACS URL is required")
	}
	if signingModeErr != nil {
		return sp, signingModeErr
	}
	if mappingErr != nil {
		return sp, mappingErr
	}
	return sp, nil
}

func signingModeFromForm(request *http.Request) (sps.SigningMode, error) {
	signAssertion := request.PostForm.Get("sign_assertion") == "true"
	signResponse := request.PostForm.Get("sign_response") == "true"
	switch {
	case signAssertion && signResponse:
		return sps.SignBoth, nil
	case signAssertion:
		return sps.SignAssertion, nil
	case signResponse:
		return sps.SignResponse, nil
	default:
		return "", fmt.Errorf("at least the Assertion or Response must be signed")
	}
}

func attributeMappingsFromForm(request *http.Request, claims []users.Claim) ([]sps.AttributeMapping, error) {
	names := request.PostForm["mapping_name"]
	outgoingClaims := request.PostForm["mapping_claim"]
	formats := request.PostForm["mapping_format"]
	count, err := strconv.Atoi(request.PostForm.Get("mapping_count"))
	if err != nil || count < 0 ||
		len(names) != count || len(outgoingClaims) != count || len(formats) != count {
		return submittedAttributeMappings(request, names, outgoingClaims, formats),
			fmt.Errorf("mapping fields are not aligned")
	}

	expected := expectedAttributeMappingNames(claims)
	mappings := make([]sps.AttributeMapping, count)
	for index := range count {
		mappings[index] = sps.AttributeMapping{
			Name:    strings.TrimSpace(names[index]),
			Claim:   outgoingClaims[index],
			Format:  formats[index],
			Enabled: request.PostForm.Get(fmt.Sprintf("mapping_enabled_%d", index)) == "true",
		}
	}
	if count != len(expected) {
		return mappings, fmt.Errorf("unexpected attribute mapping name")
	}
	for index, name := range expected {
		if mappings[index].Name != name {
			return mappings, fmt.Errorf("unexpected attribute mapping name")
		}
	}
	return mappings, nil
}

func submittedAttributeMappings(
	request *http.Request,
	names, outgoingClaims, formats []string,
) []sps.AttributeMapping {
	count := max(len(names), len(outgoingClaims), len(formats))
	if declared, err := strconv.Atoi(request.PostForm.Get("mapping_count")); err == nil &&
		declared > count && declared <= 1024 {
		count = declared
	}
	mappings := make([]sps.AttributeMapping, count)
	for index := range count {
		mappings[index] = sps.AttributeMapping{
			Name:    mappingValueAt(names, index),
			Claim:   mappingValueAt(outgoingClaims, index),
			Format:  mappingValueAt(formats, index),
			Enabled: request.PostForm.Get(fmt.Sprintf("mapping_enabled_%d", index)) == "true",
		}
	}
	return mappings
}

func mappingValueAt(values []string, index int) string {
	if index < len(values) {
		return values[index]
	}
	return ""
}

func expectedAttributeMappingNames(claims []users.Claim) []string {
	standards := sps.StandardAttributeMappings(false)
	names := make([]string, 0, len(standards)+len(claims))
	for _, mapping := range standards {
		names = append(names, mapping.Name)
	}
	for _, claim := range claims {
		names = append(names, "claim:"+claim.Name)
	}
	return names
}

func (h *handler) deleteServiceProvider(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	slug := request.PathValue("slug")
	if request.PostForm.Get("confirm") != "remove" {
		h.validationError(request, "confirmation", "service provider removal was not confirmed")
		http.Error(response, "Type remove to confirm", http.StatusUnprocessableEntity)
		return
	}
	if err := h.deps.SPs.Remove(slug); err != nil {
		h.validationError(request, "service_provider", err.Error())
		http.Error(response, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(response, request, "/admin/service-providers", http.StatusSeeOther)
}

func (h *handler) importServiceProvider(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	if request.MultipartForm != nil {
		defer request.MultipartForm.RemoveAll()
	}
	metadata := []byte(request.PostForm.Get("metadata_xml"))
	if file, _, err := request.FormFile("metadata_file"); err == nil {
		defer file.Close()
		metadata, err = io.ReadAll(io.LimitReader(file, (2<<20)+1))
		if err != nil || len(metadata) > 2<<20 {
			h.validationError(request, "metadata_file", "metadata upload is too large or unreadable")
			http.Error(response, "Metadata upload is too large", http.StatusUnprocessableEntity)
			return
		}
	}
	if err := h.deps.SPs.Import(
		metadata,
		strings.TrimSpace(request.PostForm.Get("name")),
	); err != nil {
		h.validationError(request, "metadata", err.Error())
		h.render(response, request, "service_providers.html", http.StatusUnprocessableEntity, pageData{
			Title: "Service providers", SPs: h.deps.SPs.Snapshot(), Error: err.Error(),
			ImportName:        request.PostForm.Get("name"),
			ImportMetadataXML: request.PostForm.Get("metadata_xml"),
		})
		return
	}
	http.Redirect(response, request, "/admin/service-providers", http.StatusSeeOther)
}

func (h *handler) renderSPForm(response http.ResponseWriter, request *http.Request, sp *sps.ServiceProvider, isNew bool, message string, status int) {
	snapshot := h.deps.Users.Snapshot()
	originalSlug := request.PathValue("slug")
	if originalSlug == "" {
		originalSlug = sp.Slug
	}
	rows := mergeAttributeMappingRows(sp.AttributeMappings, snapshot.Claims)
	if status == http.StatusUnprocessableEntity && len(sp.AttributeMappings) > 0 {
		rows = submittedAttributeMappingRows(sp.AttributeMappings, snapshot.Claims)
	}
	h.render(response, request, "service_provider_form.html", status, pageData{
		Title:             "Service provider",
		SP:                sp,
		OriginalSPSlug:    originalSlug,
		IsNew:             isNew,
		Error:             message,
		AttributeMappings: rows,
		NameIDOptions:     nameIDOptions(snapshot.Claims),
		NameIDFormats:     commonNameIDFormats(),
		CanonicalizationOptions: canonicalizationOptions(
			sp.CanonicalizationMethod,
		),
	})
}

func commonNameIDFormats() []nameIDFormatOption {
	return []nameIDFormatOption{
		{
			Label:       "Unspecified",
			Value:       "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
			Description: "No specific identifier semantics are declared.",
		},
		{
			Label:       "Email address",
			Value:       "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
			Description: "An identifier in email-address form.",
		},
		{
			Label:       "X.509 subject name",
			Value:       "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
			Description: "An X.509 certificate subject distinguished name.",
		},
		{
			Label:       "Windows domain-qualified name",
			Value:       "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName",
			Description: "A Windows domain-qualified account name.",
		},
		{
			Label:       "Kerberos",
			Value:       "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
			Description: "A Kerberos principal name.",
		},
		{
			Label:       "Entity",
			Value:       "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Description: "An identifier for a SAML entity.",
		},
		{
			Label:       "Persistent",
			Value:       sps.PersistentNameIDFormat,
			Description: "A stable opaque identifier that is not reassigned.",
		},
		{
			Label:       "Transient",
			Value:       "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
			Description: "A temporary identifier for a single session.",
		},
	}
}

func mergeAttributeMappingRows(
	stored []sps.AttributeMapping,
	claims []users.Claim,
) []attributeMappingRow {
	byName := make(map[string]sps.AttributeMapping, len(stored))
	for _, mapping := range stored {
		byName[mapping.Name] = mapping
	}
	descriptions := attributeMappingDescriptions(claims)
	names := expectedAttributeMappingNames(claims)
	rows := make([]attributeMappingRow, 0, len(names))
	defaults := sps.StandardAttributeMappings(false)
	for index, name := range names {
		mapping, exists := byName[name]
		if !exists && index < len(defaults) {
			mapping = defaults[index]
		}
		rows = append(rows, attributeMappingRow{
			Name: name, Claim: mapping.Claim, Format: mapping.Format,
			Description: descriptions[name], Enabled: mapping.Enabled,
		})
	}
	return rows
}

func submittedAttributeMappingRows(
	mappings []sps.AttributeMapping,
	claims []users.Claim,
) []attributeMappingRow {
	descriptions := attributeMappingDescriptions(claims)
	rows := make([]attributeMappingRow, 0, len(mappings))
	for _, mapping := range mappings {
		description := descriptions[mapping.Name]
		if description == "" {
			description = "Invalid source"
		}
		rows = append(rows, attributeMappingRow{
			Name: mapping.Name, Claim: mapping.Claim, Format: mapping.Format,
			Description: description, Enabled: mapping.Enabled,
		})
	}
	return rows
}

func attributeMappingDescriptions(claims []users.Claim) map[string]string {
	descriptions := map[string]string{
		sps.AttributeNameIdentifier: "User name identifier",
		sps.AttributeUsername:       "Login username",
		sps.AttributeDisplayName:    "Display name",
		sps.AttributeEmail:          "Email address",
		sps.AttributeUPN:            "User principal name",
		sps.AttributeGroup:          "Effective group memberships",
	}
	for _, claim := range claims {
		descriptions["claim:"+claim.Name] = claim.Comment
	}
	return descriptions
}

func nameIDOptions(claims []users.Claim) []nameIDOption {
	options := []nameIDOption{
		{Value: sps.AttributeNameIdentifier, Label: "Name Identifier"},
		{Value: sps.AttributeUsername, Label: "Username"},
		{Value: sps.AttributeEmail, Label: "Email"},
		{Value: sps.AttributeDisplayName, Label: "Display name"},
		{Value: sps.AttributeUPN, Label: "UPN"},
	}
	for _, claim := range claims {
		options = append(options, nameIDOption{Value: "claim:" + claim.Name, Label: claim.Name})
	}
	return options
}

func canonicalizationOptions(selected string) []canonicalizationOption {
	options := []canonicalizationOption{
		{
			Value: sps.CanonicalizationExclusive10,
			Label: "Exclusive C14N 1.0 — Recommended",
		},
		{
			Value: sps.CanonicalizationInclusive11,
			Label: "Inclusive C14N 1.1",
		},
		{
			Value: sps.CanonicalizationInclusive10,
			Label: "Inclusive C14N 1.0 — Legacy",
		},
	}
	for _, option := range options {
		if option.Value == selected {
			return options
		}
	}
	return append(options, canonicalizationOption{
		Value: selected,
		Label: "Unsupported submitted value",
	})
}
