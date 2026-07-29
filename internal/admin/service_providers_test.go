package admin_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"testidp/internal/sps"
)

func TestNewSPFormDefaultsToSigningAssertionAndResponse(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodGet, "/admin/service-providers/new", nil),
	)
	body := response.Body.String()
	for _, field := range []string{"sign_assertion", "sign_response"} {
		if !strings.Contains(body,
			fmt.Sprintf(`name="%s" value="true" checked`, field)) {
			t.Fatalf("%s not selected by default: %s", field, body)
		}
	}
}

func TestSPFormOffersSharedCanonicalizationChoicesWithExclusiveDefault(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodGet, "/admin/service-providers/new", nil),
	)
	body := response.Body.String()
	if !strings.Contains(body, `name="canonicalization_method"`) {
		t.Fatalf("canonicalization select missing: %s", body)
	}
	for _, method := range []string{
		sps.CanonicalizationExclusive10,
		sps.CanonicalizationInclusive11,
		sps.CanonicalizationInclusive10,
	} {
		if !strings.Contains(body, `value="`+method+`"`) {
			t.Fatalf("canonicalization option %q missing: %s", method, body)
		}
	}
	assertSelectedOption(
		t, body, "canonicalization_method",
		sps.CanonicalizationExclusive10,
	)
}

func TestSPCanonicalizationSelectionPersistsAndInvalidSubmissionIsRetained(t *testing.T) {
	for _, method := range []string{
		sps.CanonicalizationExclusive10,
		sps.CanonicalizationInclusive11,
		sps.CanonicalizationInclusive10,
	} {
		t.Run(method, func(t *testing.T) {
			fixture := newAdminFixture(t)
			values := validManualSPValues()
			values.Set("canonicalization_method", method)
			addMappingForm(values, canonicalMappingFixtures())
			response := fixture.post(
				t, "/admin/service-providers/new", values,
			)
			if response.Code != http.StatusSeeOther {
				t.Fatalf(
					"status=%d body=%s",
					response.Code,
					response.Body.String(),
				)
			}
			if got := fixture.SPs.Snapshot().
				BySlug["example-sp"].CanonicalizationMethod; got != method {
				t.Fatalf("canonicalization=%q want %q", got, method)
			}
		})
	}

	fixture := newAdminFixture(t)
	beforeFiles := directoryNames(t, fixture.Layout.SPs)
	beforeSnapshot := fixture.SPs.Snapshot()
	values := validManualSPValues()
	values.Set("canonicalization_method", "urn:test:unsupported")
	addMappingForm(values, canonicalMappingFixtures())
	response := fixture.post(t, "/admin/service-providers/new", values)
	body := response.Body.String()
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "invalid canonicalization method") {
		t.Fatalf("status=%d body=%s", response.Code, body)
	}
	assertSelectedOption(
		t, body, "canonicalization_method", "urn:test:unsupported",
	)
	assertSPStateUnchanged(t, fixture, beforeFiles, beforeSnapshot)
}

func TestExistingSPSigningModesRenderIndependentControls(t *testing.T) {
	tests := []struct {
		mode                        sps.SigningMode
		wantAssertion, wantResponse bool
	}{
		{sps.SignAssertion, true, false},
		{sps.SignResponse, false, true},
		{sps.SignBoth, true, true},
	}
	for _, test := range tests {
		t.Run(string(test.mode), func(t *testing.T) {
			fixture := newAdminFixture(t)
			sp := manualSPFixture()
			sp.SigningMode = test.mode
			sp.AttributeMappings = sps.StandardAttributeMappings(true)
			if err := fixture.SPs.Replace(sp); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, httptest.NewRequest(
				http.MethodGet,
				"/admin/service-providers/example-sp/edit",
				nil,
			))
			body := response.Body.String()
			assertSigningCheckboxState(
				t, body, "sign_assertion", test.wantAssertion,
			)
			assertSigningCheckboxState(
				t, body, "sign_response", test.wantResponse,
			)
		})
	}
}

func TestSPSigningCheckboxCombinationsPersistModes(t *testing.T) {
	tests := []struct {
		name                        string
		signAssertion, signResponse bool
		want                        sps.SigningMode
	}{
		{"assertion", true, false, sps.SignAssertion},
		{"response", false, true, sps.SignResponse},
		{"both", true, true, sps.SignBoth},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			values := validManualSPValues()
			values.Del("sign_assertion")
			values.Del("sign_response")
			if test.signAssertion {
				values.Set("sign_assertion", "true")
			}
			if test.signResponse {
				values.Set("sign_response", "true")
			}
			addMappingForm(values, canonicalMappingFixtures())
			response := fixture.post(
				t, "/admin/service-providers/new", values,
			)
			if response.Code != http.StatusSeeOther {
				t.Fatalf(
					"status=%d body=%s",
					response.Code,
					response.Body.String(),
				)
			}
			if got := fixture.SPs.Snapshot().
				BySlug["example-sp"].SigningMode; got != test.want {
				t.Fatalf("mode=%q want %q", got, test.want)
			}
		})
	}
}

func TestSPRejectsNoOutboundSignatureAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	beforeFiles := directoryNames(t, fixture.Layout.SPs)
	beforeSnapshot := fixture.SPs.Snapshot()
	values := validManualSPValues()
	values.Del("sign_assertion")
	values.Del("sign_response")
	values.Set("signing_mode", "both")
	addMappingForm(values, canonicalMappingFixtures())

	response := fixture.post(t, "/admin/service-providers/new", values)
	body := response.Body.String()
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(
			body,
			"at least the Assertion or Response must be signed",
		) {
		t.Fatalf("status=%d body=%s", response.Code, body)
	}
	assertSigningCheckboxState(t, body, "sign_assertion", false)
	assertSigningCheckboxState(t, body, "sign_response", false)
	assertSPStateUnchanged(t, fixture, beforeFiles, beforeSnapshot)
	if !strings.Contains(
		readFile(t, fixture.DebugPath),
		"admin validation failed",
	) {
		t.Fatal("validation failure missing from debug log")
	}
}

func assertSigningCheckboxState(
	t *testing.T,
	body string,
	field string,
	wantChecked bool,
) {
	t.Helper()
	control := regexp.MustCompile(
		`name="` + regexp.QuoteMeta(field) + `" value="true"( checked)?`,
	)
	match := control.FindStringSubmatch(body)
	if match == nil || (match[1] != "") != wantChecked {
		t.Fatalf(
			"%s checked=%v, want %v in %s",
			field,
			match != nil && match[1] != "",
			wantChecked,
			body,
		)
	}
}

func assertSelectedOption(
	t *testing.T,
	body string,
	field string,
	value string,
) {
	t.Helper()
	selectControl := regexp.MustCompile(
		`(?s)<select[^>]*name="` + regexp.QuoteMeta(field) + `"[^>]*>.*?</select>`,
	).FindString(body)
	if selectControl == "" || !strings.Contains(
		selectControl,
		`value="`+value+`" selected`,
	) {
		t.Fatalf("%s=%q is not selected in %s", field, value, body)
	}
}

func TestSPFormRendersOrderedAttributeMappingTable(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/service-providers/new", nil))
	body := response.Body.String()
	requireContainsInOrder(t, body,
		`<th>Send</th>`, `<th>Name</th>`, `<th>Claim</th>`, `<th>Format</th>`, `<th>Description</th>`,
		`value="nameIdentifier"`, `value="username"`, `value="displayName"`,
		`value="email"`, `value="upn"`, `value="Group"`,
		`value="claim:department"`, `value="claim:manager"`,
	)
	for index := range 6 {
		if !strings.Contains(body, fmt.Sprintf(`name="mapping_enabled_%d" value="true" checked`, index)) {
			t.Fatalf("standard mapping %d not enabled in %s", index, body)
		}
	}
	for _, want := range []string{
		`value="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"`,
		`value="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"`,
		"Effective group memberships", "Department", "Manager",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	for _, index := range []int{6, 7} {
		if strings.Contains(body, fmt.Sprintf(`name="mapping_enabled_%d" value="true" checked`, index)) {
			t.Fatalf("custom mapping %d unexpectedly enabled in %s", index, body)
		}
	}
}

func TestNameIDEditorHelpRendersCommonFormatsAndAccessibleControls(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(
		http.MethodGet, "/admin/service-providers/new", nil,
	))
	body := response.Body.String()
	for _, want := range []string{
		"NameID value source", "NameID format",
		`aria-label="Help for NameID value source"`,
		`aria-label="Help for NameID format"`,
		`data-nameid-format-value="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"`,
		`data-nameid-format-value="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"`,
		"More formats…", `data-nameid-format-dialog`,
		"Email address", "X.509 subject name",
		"Windows domain-qualified name", "Kerberos", "Entity",
		"Transient",
		`href="https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"`,
		`target="_blank"`, `rel="noopener noreferrer"`,
		`<script src="/admin/static/nameid-help.js"></script>`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "<script>") {
		t.Fatalf("NameID help introduced inline JavaScript: %s", body)
	}
}

func TestPersistentNameIDValidationRetainsRawSourceFormatAndHelp(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	values.Set("name_id_source", sps.AttributeUsername)
	values.Set("name_id_format", sps.PersistentNameIDFormat)
	addMappingForm(values, canonicalMappingFixtures())
	response := fixture.post(t, "/admin/service-providers/new", values)
	body := response.Body.String()
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "requires Name Identifier source") {
		t.Fatalf("status=%d body=%s", response.Code, body)
	}
	assertSelectedOption(t, body, "name_id_source", sps.AttributeUsername)
	if !strings.Contains(body,
		`name="name_id_format" value="`+sps.PersistentNameIDFormat+`"`) {
		t.Fatalf("raw persistent format was not retained: %s", body)
	}
	if !strings.Contains(body, "Common NameID formats") ||
		!strings.Contains(body, "Windows domain-qualified name") {
		t.Fatalf("common help was not retained: %s", body)
	}
}

func TestSPAdminScreensDoNotExposeSlugControlsOrValues(t *testing.T) {
	fixture := newAdminFixture(t)
	sp := manualSPFixture()
	sp.AttributeMappings = sps.StandardAttributeMappings(true)
	if err := fixture.SPs.Replace(sp); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/admin/service-providers",
		"/admin/service-providers/new",
		"/admin/service-providers/example-sp/edit",
	} {
		response := httptest.NewRecorder()
		fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		body := response.Body.String()
		if strings.Contains(body, `name="slug"`) ||
			strings.Contains(body, `<code>example-sp</code>`) ||
			strings.Contains(body, ">Slug<") {
			t.Fatalf("slug leaked into %s: %s", path, body)
		}
	}
}

func TestExistingSPFormMergesMissingCustomMappingsWithoutLosingUncheckedText(t *testing.T) {
	fixture := newAdminFixture(t)
	sp := manualSPFixture()
	sp.AttributeMappings = append(sps.StandardAttributeMappings(true), sps.AttributeMapping{
		Name: "claim:department", Claim: "saved-department", Format: "saved-format",
	})
	if err := fixture.SPs.Replace(sp); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(
		http.MethodGet, "/admin/service-providers/example-sp/edit", nil,
	))
	body := response.Body.String()
	requireContainsInOrder(t, body,
		`value="claim:department"`, `name="mapping_claim" value="saved-department"`,
		`name="mapping_format" value="saved-format"`,
		`value="claim:manager"`, `name="mapping_claim" value=""`,
		`name="mapping_format" value=""`,
	)
}

func TestSPMappingValidationRetainsSubmissionAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	beforeFiles := directoryNames(t, fixture.Layout.SPs)
	beforeSnapshot := fixture.SPs.Snapshot()
	values := validManualSPValues()
	values.Del("sign_response")
	mappings := canonicalMappingFixtures()
	mappings[0].Claim = "urn:test:duplicate"
	mappings[1].Claim = " urn:test:duplicate "
	addMappingForm(values, mappings)

	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "duplicate enabled outgoing claim") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{
		`name="mapping_claim" value="urn:test:duplicate"`,
		`name="mapping_claim" value=" urn:test:duplicate "`,
		`name="mapping_enabled_0" value="true" checked`,
		`name="mapping_enabled_1" value="true" checked`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("submission did not retain %q in %s", want, body)
		}
	}
	assertSigningCheckboxState(t, body, "sign_assertion", true)
	assertSigningCheckboxState(t, body, "sign_response", false)
	if fixture.SPs.Snapshot() != beforeSnapshot {
		t.Fatal("invalid save changed live SP snapshot")
	}
	if got := directoryNames(t, fixture.Layout.SPs); strings.Join(got, "\x00") != strings.Join(beforeFiles, "\x00") {
		t.Fatalf("invalid save changed files: before=%#v after=%#v", beforeFiles, got)
	}
	if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
		t.Fatal("validation issue missing from debug log")
	}
}

func TestSPMappingValidationRulesAndUncheckedPersistence(t *testing.T) {
	tests := []struct {
		name, message string
		mutate        func(url.Values, []sps.AttributeMapping)
	}{
		{
			name: "zero enabled", message: "at least one attribute mapping must be enabled",
			mutate: func(_ url.Values, mappings []sps.AttributeMapping) {
				for index := range mappings {
					mappings[index].Enabled = false
				}
			},
		},
		{
			name: "blank enabled claim", message: "claim is required",
			mutate: func(_ url.Values, mappings []sps.AttributeMapping) {
				mappings[0].Claim = ""
			},
		},
		{
			name: "invalid enabled format", message: "format must be an absolute URI",
			mutate: func(_ url.Values, mappings []sps.AttributeMapping) {
				mappings[0].Format = "relative"
			},
		},
		{
			name: "tampered name", message: "unexpected attribute mapping name",
			mutate: func(_ url.Values, mappings []sps.AttributeMapping) {
				mappings[0].Name = "tampered"
			},
		},
		{
			name: "reordered name", message: "unexpected attribute mapping name",
			mutate: func(_ url.Values, mappings []sps.AttributeMapping) {
				mappings[0], mappings[1] = mappings[1], mappings[0]
			},
		},
		{
			name: "unaligned arrays", message: "mapping fields are not aligned",
			mutate: func(values url.Values, _ []sps.AttributeMapping) {
				values["mapping_claim"] = values["mapping_claim"][:7]
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			before := fixture.SPs.Snapshot()
			values := validManualSPValues()
			mappings := canonicalMappingFixtures()
			addMappingForm(values, mappings)
			test.mutate(values, mappings)
			if test.name != "unaligned arrays" {
				addMappingForm(values, mappings)
			}
			response := fixture.post(t, "/admin/service-providers/new", values)
			if response.Code != http.StatusUnprocessableEntity ||
				!strings.Contains(response.Body.String(), test.message) {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if fixture.SPs.Snapshot() != before {
				t.Fatal("invalid mapping changed live snapshot")
			}
		})
	}

	fixture := newAdminFixture(t)
	values := validManualSPValues()
	mappings := canonicalMappingFixtures()
	mappings[6] = sps.AttributeMapping{
		Name: "claim:department", Claim: mappings[0].Claim,
		Format: "relative-is-retained", Enabled: false,
	}
	addMappingForm(values, mappings)
	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("unchecked text status=%d body=%s", response.Code, response.Body.String())
	}
	loaded := fixture.SPs.Snapshot().BySlug["example-sp"]
	if got := loaded.AttributeMappings[6]; got.Claim != mappings[0].Claim || got.Format != "relative-is-retained" || got.Enabled {
		t.Fatalf("unchecked mapping not retained: %#v", got)
	}
}

func TestSPMappingStructuralErrorRetainsCheckboxOnlyDeclaredRow(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	addMappingForm(values, canonicalMappingFixtures())
	values["mapping_name"] = values["mapping_name"][:7]
	values["mapping_claim"] = values["mapping_claim"][:7]
	values["mapping_format"] = values["mapping_format"][:7]
	values.Set("mapping_enabled_7", "true")

	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "mapping fields are not aligned") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `name="mapping_enabled_7" value="true" checked`) {
		t.Fatalf("checkbox-only declared row was dropped: %s", response.Body.String())
	}
}

func TestExistingSPFormAllowsBlankACSRemovalAndPreservesEndpointControls(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	values["acs_url"] = []string{"https://sp.example.test/acs/primary", "https://sp.example.test/acs/secondary"}
	values["acs_binding"] = []string{sps.HTTPPostBinding, sps.HTTPRedirectBinding}
	addMappingForm(values, canonicalMappingFixtures())
	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}

	response = httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(
		http.MethodGet, "/admin/service-providers/example-sp/edit", nil,
	))
	body := response.Body.String()
	requireContainsInOrder(t, body,
		`<fieldset class="panel form-section"><legend>ACS endpoints</legend>`,
		`<input name="acs_url" value="https://sp.example.test/acs/primary">`,
		`<select name="acs_binding">`,
		`value="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" selected`,
		`value="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" `,
		`<input name="acs_url" value="https://sp.example.test/acs/secondary">`,
		`<select name="acs_binding">`,
		`value="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" `,
		`value="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" selected`,
	)
	if strings.Count(body, `name="acs_url"`) != 2 ||
		strings.Count(body, `name="acs_binding"`) != 2 {
		t.Fatalf("ACS control names changed in %s", body)
	}

	newResponse := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(newResponse, httptest.NewRequest(
		http.MethodGet, "/admin/service-providers/new", nil,
	))
	if !strings.Contains(newResponse.Body.String(), `<input name="acs_url" required>`) {
		t.Fatalf("new SP must retain one required ACS row: %s", newResponse.Body.String())
	}
}

func TestInvalidMetadataImportWritesNothing(t *testing.T) {
	fixture := newAdminFixture(t)
	before := directoryNames(t, fixture.Layout.SPs)
	response := fixture.post(t, "/admin/service-providers/import", url.Values{
		"name": {"Broken"}, "metadata_xml": {"<broken>"},
	})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `name="metadata_xml">&lt;broken&gt;</textarea>`) {
		t.Fatalf("pasted metadata was not retained: %s", response.Body.String())
	}
	after := directoryNames(t, fixture.Layout.SPs)
	if strings.Join(after, "\x00") != strings.Join(before, "\x00") {
		t.Fatalf("invalid import changed SP directory: before=%#v after=%#v", before, after)
	}
}

func TestMetadataFileUploadUsesMultipartForm(t *testing.T) {
	fixture := newAdminFixture(t)
	get := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/admin", nil))
	cookie := namedCookie(t, get.Result().Cookies(), "testidp_admin_csrf")
	token := hiddenValue(t, get.Body.String(), "csrf_token")
	metadata, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sp-metadata.xml"))
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, value := range map[string]string{
		"csrf_token": token, "name": "Uploaded SP",
	} {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("metadata_file", "metadata.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(metadata); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/admin/service-providers/import", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if _, exists := fixture.SPs.Snapshot().BySlug["uploaded-sp"]; !exists {
		t.Fatal("uploaded metadata SP was not loaded")
	}
}

func TestManualSPCreateAndConfirmedRemove(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	addMappingForm(values, canonicalMappingFixtures())
	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if _, exists := fixture.SPs.Snapshot().BySlug["example-sp"]; !exists {
		t.Fatal("manual SP was not loaded")
	}
	response = fixture.post(t, "/admin/service-providers/example-sp/delete", url.Values{
		"confirm": {"remove"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if _, exists := fixture.SPs.Snapshot().BySlug["example-sp"]; exists {
		t.Fatal("removed SP remains loaded")
	}
}

func TestInvalidManualSPAndMalformedCertificateMetadataPreserveState(t *testing.T) {
	tests := []struct {
		name, path string
		values     url.Values
	}{
		{
			name: "untrusted ACS scheme", path: "/admin/service-providers/new",
			values: invalidACSManualSPValues(),
		},
		{
			name: "malformed metadata certificate", path: "/admin/service-providers/import",
			values: url.Values{
				"name":         {"Bad cert"},
				"metadata_xml": {`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://bad.example/metadata"><SPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>not-base64</X509Certificate></X509Data></KeyInfo></KeyDescriptor><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://bad.example/acs" index="0"/></SPSSODescriptor></EntityDescriptor>`},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			before := directoryNames(t, fixture.Layout.SPs)
			beforeSnapshot := fixture.SPs.Snapshot()
			response := fixture.post(t, test.path, test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if got := directoryNames(t, fixture.Layout.SPs); strings.Join(got, "\x00") != strings.Join(before, "\x00") {
				t.Fatalf("invalid SP changed files: before=%#v after=%#v", before, got)
			}
			if fixture.SPs.Snapshot() != beforeSnapshot {
				t.Fatal("invalid SP changed live snapshot")
			}
		})
	}
}

func TestDerivedSPNameValidationPreservesStateAndSubmittedName(t *testing.T) {
	t.Run("manual conflict", func(t *testing.T) {
		fixture := newAdminFixture(t)
		values := validManualSPValues()
		values.Del("sign_assertion")
		addMappingForm(values, canonicalMappingFixtures())
		if response := fixture.post(t, "/admin/service-providers/new", values); response.Code != http.StatusSeeOther {
			t.Fatalf("initial create status=%d body=%s", response.Code, response.Body.String())
		}
		beforeFiles := directoryNames(t, fixture.Layout.SPs)
		beforeSnapshot := fixture.SPs.Snapshot()
		values.Set("name", "Example-SP")
		values.Set("entity_id", "https://other.example.test/metadata")
		response := fixture.post(t, "/admin/service-providers/new", values)
		if response.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(response.Body.String(), "Name") ||
			!strings.Contains(response.Body.String(), `value="Example-SP"`) {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		assertSigningCheckboxState(
			t, response.Body.String(), "sign_assertion", false,
		)
		assertSigningCheckboxState(
			t, response.Body.String(), "sign_response", true,
		)
		assertSPStateUnchanged(t, fixture, beforeFiles, beforeSnapshot)
		if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
			t.Fatal("Name conflict missing from debug log")
		}
	})

	t.Run("manual conflict with same entity ID", func(t *testing.T) {
		fixture := newAdminFixture(t)
		values := validManualSPValues()
		addMappingForm(values, canonicalMappingFixtures())
		if response := fixture.post(t, "/admin/service-providers/new", values); response.Code != http.StatusSeeOther {
			t.Fatalf("initial create status=%d body=%s", response.Code, response.Body.String())
		}
		beforeFiles := snapshotAdminSPArtifacts(t, fixture)
		beforeSnapshot := fixture.SPs.Snapshot()
		values.Set("name", "Example-SP")
		response := fixture.post(t, "/admin/service-providers/new", values)
		if response.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(response.Body.String(), "Name") ||
			!strings.Contains(response.Body.String(), `value="Example-SP"`) {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		assertAdminSPArtifactsUnchanged(t, fixture, beforeFiles, beforeSnapshot)
	})

	t.Run("metadata conflict", func(t *testing.T) {
		fixture := newAdminFixture(t)
		metadata := readSPMetadataFixture(t)
		if response := fixture.post(t, "/admin/service-providers/import", url.Values{
			"name": {"Uploaded SP"}, "metadata_xml": {string(metadata)},
		}); response.Code != http.StatusSeeOther {
			t.Fatalf("initial import status=%d body=%s", response.Code, response.Body.String())
		}
		beforeFiles := directoryNames(t, fixture.Layout.SPs)
		beforeSnapshot := fixture.SPs.Snapshot()
		response := fixture.post(t, "/admin/service-providers/import", url.Values{
			"name": {"Uploaded-SP"}, "metadata_xml": {string(metadata)},
		})
		if response.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(response.Body.String(), "Name") ||
			!strings.Contains(response.Body.String(), `value="Uploaded-SP"`) {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		assertSPStateUnchanged(t, fixture, beforeFiles, beforeSnapshot)
	})

	for _, test := range []struct {
		name, path string
		values     func() url.Values
	}{
		{
			name: "manual unusable Name", path: "/admin/service-providers/new",
			values: func() url.Values {
				values := validManualSPValues()
				values.Set("name", "!!!")
				addMappingForm(values, canonicalMappingFixtures())
				return values
			},
		},
		{
			name: "metadata unusable Name", path: "/admin/service-providers/import",
			values: func() url.Values {
				return url.Values{"name": {"!!!"}, "metadata_xml": {string(readSPMetadataFixture(t))}}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			beforeFiles := directoryNames(t, fixture.Layout.SPs)
			beforeSnapshot := fixture.SPs.Snapshot()
			response := fixture.post(t, test.path, test.values())
			if response.Code != http.StatusUnprocessableEntity ||
				!strings.Contains(response.Body.String(), "Name") ||
				!strings.Contains(response.Body.String(), `value="!!!"`) {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			assertSPStateUnchanged(t, fixture, beforeFiles, beforeSnapshot)
		})
	}
}

func TestManualSPNameEditRenamesAndRetainsOriginalRouteOnValidation(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	values.Set("name", "Original Name")
	addMappingForm(values, canonicalMappingFixtures())
	if response := fixture.post(t, "/admin/service-providers/new", values); response.Code != http.StatusSeeOther {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}

	beforeFiles := snapshotAdminSPArtifacts(t, fixture)
	beforeSnapshot := fixture.SPs.Snapshot()
	values.Set("name", "Renamed SP")
	values.Set("acs_url", "javascript:invalid")
	response := fixture.post(t, "/admin/service-providers/original-name", values)
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), `value="Renamed SP"`) ||
		!strings.Contains(response.Body.String(), `action="/admin/service-providers/original-name"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	assertAdminSPArtifactsUnchanged(t, fixture, beforeFiles, beforeSnapshot)

	values.Set("acs_url", "https://sp.example.test/acs")
	response = fixture.post(t, "/admin/service-providers/original-name", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("rename status=%d body=%s", response.Code, response.Body.String())
	}
	if fixture.SPs.Snapshot().BySlug["renamed-sp"] == nil ||
		fixture.SPs.Snapshot().BySlug["original-name"] != nil {
		t.Fatalf("renamed snapshot=%#v", fixture.SPs.Snapshot().BySlug)
	}
	if _, err := os.Stat(filepath.Join(fixture.Layout.SPs, "original-name.toml")); !os.IsNotExist(err) {
		t.Fatalf("old definition remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.Layout.SPs, "renamed-sp.toml")); err != nil {
		t.Fatalf("new definition missing: %v", err)
	}
	edit := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(edit, httptest.NewRequest(
		http.MethodGet, "/admin/service-providers/renamed-sp/edit", nil,
	))
	if edit.Code != http.StatusOK {
		t.Fatalf("renamed edit status=%d body=%s", edit.Code, edit.Body.String())
	}
}

func TestImportedSPNameEditMovesAssetsAndRejectsCollisionAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	metadata := metadataWithSigningCertificate(t)
	if response := fixture.post(t, "/admin/service-providers/import", url.Values{
		"name": {"Original Imported SP"}, "metadata_xml": {string(metadata)},
	}); response.Code != http.StatusSeeOther {
		t.Fatalf("import status=%d body=%s", response.Code, response.Body.String())
	}
	collision := validManualSPValues()
	collision.Set("name", "Collision SP")
	collision.Set("entity_id", "https://collision.example.test/metadata")
	addMappingForm(collision, canonicalMappingFixtures())
	if response := fixture.post(t, "/admin/service-providers/new", collision); response.Code != http.StatusSeeOther {
		t.Fatalf("collision setup status=%d body=%s", response.Code, response.Body.String())
	}

	values := validManualSPValues()
	values.Set("name", "Collision-SP")
	addMappingForm(values, canonicalMappingFixtures())
	beforeFiles := snapshotAdminSPArtifacts(t, fixture)
	beforeSnapshot := fixture.SPs.Snapshot()
	response := fixture.post(t, "/admin/service-providers/original-imported-sp", values)
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "change Name") ||
		!strings.Contains(response.Body.String(), `value="Collision-SP"`) ||
		!strings.Contains(response.Body.String(), `action="/admin/service-providers/original-imported-sp"`) {
		t.Fatalf("collision status=%d body=%s", response.Code, response.Body.String())
	}
	assertAdminSPArtifactsUnchanged(t, fixture, beforeFiles, beforeSnapshot)
	if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
		t.Fatal("rename collision missing from debug log")
	}

	values.Set("name", "Renamed Imported SP")
	response = fixture.post(t, "/admin/service-providers/original-imported-sp", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("rename status=%d body=%s", response.Code, response.Body.String())
	}
	for _, oldPath := range []string{
		filepath.Join(fixture.Layout.SPs, "original-imported-sp.toml"),
		filepath.Join(fixture.Layout.SPs, "original-imported-sp-metadata.xml"),
		filepath.Join(fixture.Layout.SPCertificates, "original-imported-sp"),
	} {
		if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
			t.Fatalf("old artifact remains %s: %v", oldPath, err)
		}
	}
	for _, newPath := range []string{
		filepath.Join(fixture.Layout.SPs, "renamed-imported-sp.toml"),
		filepath.Join(fixture.Layout.SPs, "renamed-imported-sp-metadata.xml"),
		filepath.Join(fixture.Layout.SPCertificates, "renamed-imported-sp", "signing-1.crt"),
	} {
		if _, err := os.Stat(newPath); err != nil {
			t.Fatalf("new artifact missing %s: %v", newPath, err)
		}
	}
	renamed := fixture.SPs.Snapshot().BySlug["renamed-imported-sp"]
	if renamed == nil || fixture.SPs.Snapshot().BySlug["original-imported-sp"] != nil ||
		renamed.MetadataFile != "renamed-imported-sp-metadata.xml" ||
		len(renamed.CertificateFiles) != 1 ||
		!strings.Contains(renamed.CertificateFiles[0], "renamed-imported-sp") ||
		len(renamed.SigningCertificates) != 1 {
		t.Fatalf("renamed imported SP=%#v", renamed)
	}
}

func TestSPRejectsNoOutboundSignatureOnImportedEditAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	importResponse := fixture.post(
		t,
		"/admin/service-providers/import",
		url.Values{
			"name":         {"Imported SP"},
			"metadata_xml": {string(metadataWithSigningCertificate(t))},
		},
	)
	if importResponse.Code != http.StatusSeeOther {
		t.Fatalf(
			"import status=%d body=%s",
			importResponse.Code,
			importResponse.Body.String(),
		)
	}
	beforeFiles := snapshotAdminSPArtifacts(t, fixture)
	beforeSnapshot := fixture.SPs.Snapshot()
	values := validManualSPValues()
	values.Set("name", "Imported SP")
	values.Del("sign_assertion")
	values.Del("sign_response")
	addMappingForm(values, canonicalMappingFixtures())

	response := fixture.post(
		t, "/admin/service-providers/imported-sp", values,
	)
	body := response.Body.String()
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(
			body,
			"at least the Assertion or Response must be signed",
		) {
		t.Fatalf("status=%d body=%s", response.Code, body)
	}
	assertSigningCheckboxState(t, body, "sign_assertion", false)
	assertSigningCheckboxState(t, body, "sign_response", false)
	assertAdminSPArtifactsUnchanged(
		t, fixture, beforeFiles, beforeSnapshot,
	)
}

func validManualSPValues() url.Values {
	return url.Values{
		"name":      {"Example SP"},
		"entity_id": {"https://sp.example.test/metadata"},
		"acs_url":   {"https://sp.example.test/acs"}, "acs_binding": {sps.HTTPPostBinding},
		"name_id_source":          {"username"},
		"name_id_format":          {"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"},
		"sign_assertion":          {"true"},
		"sign_response":           {"true"},
		"canonicalization_method": {sps.CanonicalizationExclusive10},
	}
}

func invalidACSManualSPValues() url.Values {
	values := validManualSPValues()
	values.Set("name", "Bad SP")
	values.Set("entity_id", "https://bad.example/metadata")
	values.Set("acs_url", "javascript:alert(1)")
	addMappingForm(values, canonicalMappingFixtures())
	return values
}

func readSPMetadataFixture(t *testing.T) []byte {
	t.Helper()
	metadata, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sp-metadata.xml"))
	if err != nil {
		t.Fatal(err)
	}
	return metadata
}

func assertSPStateUnchanged(
	t *testing.T,
	fixture *adminFixture,
	beforeFiles []string,
	beforeSnapshot *sps.Snapshot,
) {
	t.Helper()
	if fixture.SPs.Snapshot() != beforeSnapshot {
		t.Fatal("invalid save changed live SP snapshot")
	}
	afterFiles := directoryNames(t, fixture.Layout.SPs)
	if strings.Join(afterFiles, "\x00") != strings.Join(beforeFiles, "\x00") {
		t.Fatalf("invalid save changed files: before=%#v after=%#v", beforeFiles, afterFiles)
	}
}

func metadataWithSigningCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "Admin rename SP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	if err != nil {
		t.Fatal(err)
	}
	certificate := base64.StdEncoding.EncodeToString(der)
	return []byte(fmt.Sprintf(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.test/metadata">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:AssertionConsumerService Binding="%s" Location="https://sp.example.test/acs" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`, certificate, sps.HTTPPostBinding))
}

func snapshotAdminSPArtifacts(t *testing.T, fixture *adminFixture) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for _, root := range []string{fixture.Layout.SPs, fixture.Layout.SPCertificates} {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] = string(data)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func assertAdminSPArtifactsUnchanged(
	t *testing.T,
	fixture *adminFixture,
	beforeFiles map[string]string,
	beforeSnapshot *sps.Snapshot,
) {
	t.Helper()
	if fixture.SPs.Snapshot() != beforeSnapshot {
		t.Fatal("failed rename changed live snapshot")
	}
	afterFiles := snapshotAdminSPArtifacts(t, fixture)
	if len(afterFiles) != len(beforeFiles) {
		t.Fatalf("failed rename changed artifact count: before=%#v after=%#v", beforeFiles, afterFiles)
	}
	for path, contents := range beforeFiles {
		if afterFiles[path] != contents {
			t.Fatalf("failed rename changed %s", path)
		}
	}
}

func manualSPFixture() *sps.ServiceProvider {
	return &sps.ServiceProvider{
		Name: "Example SP", Slug: "example-sp",
		EntityID: "https://sp.example.test/metadata", Source: "manual",
		NameIDSource: "username",
		NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:  sps.SignAssertion,
		ACS: []sps.ACSEndpoint{{
			Binding: sps.HTTPPostBinding, Location: "https://sp.example.test/acs",
			Index: 0, IsDefault: true,
		}},
	}
}

func canonicalMappingFixtures() []sps.AttributeMapping {
	mappings := sps.StandardAttributeMappings(true)
	return append(mappings,
		sps.AttributeMapping{Name: "claim:department"},
		sps.AttributeMapping{Name: "claim:manager"},
	)
}

func addMappingForm(values url.Values, mappings []sps.AttributeMapping) {
	values.Set("mapping_count", strconv.Itoa(len(mappings)))
	values.Del("mapping_name")
	values.Del("mapping_claim")
	values.Del("mapping_format")
	for index, mapping := range mappings {
		values.Add("mapping_name", mapping.Name)
		values.Add("mapping_claim", mapping.Claim)
		values.Add("mapping_format", mapping.Format)
		key := fmt.Sprintf("mapping_enabled_%d", index)
		values.Del(key)
		if mapping.Enabled {
			values.Set(key, "true")
		}
	}
}

func directoryNames(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
