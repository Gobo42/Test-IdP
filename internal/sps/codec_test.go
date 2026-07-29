package sps_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"testidp/internal/sps"
)

func TestStructuredDefinitionRoundTripsMappingsInOrder(t *testing.T) {
	want := validSP()
	want.CanonicalizationMethod = sps.CanonicalizationInclusive11
	want.AttributeMappings = []sps.AttributeMapping{
		{Name: "nameIdentifier", Claim: "urn:test:id", Format: "urn:test:format", Enabled: true},
		{Name: "email", Claim: "saved-even-disabled", Enabled: false},
	}
	var output bytes.Buffer
	if err := sps.WriteDefinition(&output, want); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "[[attribute_mappings]]") ||
		strings.Contains(output.String(), "released_attributes") {
		t.Fatalf("noncanonical output:\n%s", output.String())
	}
	got, err := sps.ParseDefinition(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != want.Name || got.EntityID != want.EntityID ||
		got.SigningMode != want.SigningMode ||
		got.CanonicalizationMethod != want.CanonicalizationMethod ||
		len(got.ACS) != 1 ||
		!reflect.DeepEqual(got.AttributeMappings, want.AttributeMappings) {
		t.Fatalf("round trip:\nwant %#v\ngot  %#v", want, got)
	}
}

func TestLegacyDefinitionDefaultsCanonicalizationAndWritesItExplicitly(t *testing.T) {
	input := []byte(`
name = 'Example SP'
slug = 'example-sp'
entity_id = 'https://sp.example.test/metadata'
source = 'manual'
name_id_source = 'username'
name_id_format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'
signing_mode = 'both'

[[acs]]
binding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'
location = 'https://sp.example.test/acs'
index = 0
is_default = true

[[attribute_mappings]]
name = 'username'
claim = 'username'
format = 'urn:test:format'
enabled = true
`)
	sp, err := sps.ParseDefinition(input)
	if err != nil {
		t.Fatal(err)
	}
	if sp.CanonicalizationMethod != sps.CanonicalizationExclusive10 {
		t.Fatalf("canonicalization=%q", sp.CanonicalizationMethod)
	}
	var output bytes.Buffer
	if err := sps.WriteDefinition(&output, sp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(
		output.String(),
		`canonicalization_method = '`+sps.CanonicalizationExclusive10+`'`,
	) {
		t.Fatalf("canonicalization not explicit:\n%s", output.String())
	}
}

func TestDefinitionRejectsEmptyAndUnsupportedCanonicalization(t *testing.T) {
	explicitEmpty := []byte(`
canonicalization_method = ''
`)
	if _, err := sps.ParseDefinition(explicitEmpty); err == nil ||
		!strings.Contains(err.Error(), "canonicalization") {
		t.Fatalf("explicit empty error=%v", err)
	}

	sp := validSP()
	sp.CanonicalizationMethod = "urn:test:unsupported"
	if err := sps.ValidateDefinition(sp); err == nil ||
		!strings.Contains(err.Error(), "invalid canonicalization method") {
		t.Fatalf("unsupported method error=%v", err)
	}
}

func TestStandardAttributeMappingsHaveExactDefaults(t *testing.T) {
	const uriFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	want := []sps.AttributeMapping{
		{Name: "nameIdentifier", Claim: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", Format: uriFormat, Enabled: true},
		{Name: "username", Claim: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", Format: uriFormat, Enabled: true},
		{Name: "displayName", Claim: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", Format: uriFormat, Enabled: true},
		{Name: "email", Claim: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", Format: uriFormat, Enabled: true},
		{Name: "upn", Claim: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", Format: uriFormat, Enabled: true},
		{Name: "Group", Claim: "http://schemas.xmlsoap.org/claims/Group", Format: uriFormat, Enabled: true},
	}
	if got := sps.StandardAttributeMappings(true); !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults:\nwant %#v\ngot  %#v", want, got)
	}
	for _, mapping := range sps.StandardAttributeMappings(false) {
		if mapping.Enabled {
			t.Fatalf("disabled defaults contain enabled mapping: %#v", mapping)
		}
	}
}

func TestLegacyReleaseListNormalizesDeterministically(t *testing.T) {
	sp := validSP()
	sp.AttributeMappings = nil
	sp.ReleasedAttributes = []string{"username", "displayName", "email", "groups", "claim:department"}
	sps.NormalizeAttributeMappings(sp)

	defaults := sps.StandardAttributeMappings(false)
	if len(sp.AttributeMappings) != len(defaults)+1 {
		t.Fatalf("mappings=%#v", sp.AttributeMappings)
	}
	for index, name := range []string{"nameIdentifier", "username", "displayName", "email", "upn", "Group"} {
		if got := sp.AttributeMappings[index].Name; got != name {
			t.Fatalf("mapping %d name=%q want=%q", index, got, name)
		}
	}
	if sp.AttributeMappings[0].Enabled || sp.AttributeMappings[4].Enabled {
		t.Fatalf("new fields enabled during legacy migration: %#v", sp.AttributeMappings)
	}
	for _, index := range []int{1, 2, 3, 5} {
		if !sp.AttributeMappings[index].Enabled {
			t.Fatalf("legacy selection not preserved at %d: %#v", index, sp.AttributeMappings[index])
		}
	}
	custom := sp.AttributeMappings[6]
	if custom.Name != "claim:department" ||
		custom.Claim != "department" ||
		custom.Format != "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" ||
		!custom.Enabled {
		t.Fatalf("custom migration=%#v", custom)
	}
	if sp.ReleasedAttributes != nil {
		t.Fatalf("legacy field retained=%#v", sp.ReleasedAttributes)
	}
}

func TestDefinitionValidationRejectsInvalidMappings(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*sps.ServiceProvider)
		message string
	}{
		{
			name: "unknown standard name",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[0].Name = "missing"
			},
			message: "invalid attribute mapping name",
		},
		{
			name: "duplicate internal name",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[1].Name = sp.AttributeMappings[0].Name
			},
			message: "duplicate attribute mapping name",
		},
		{
			name: "zero enabled",
			mutate: func(sp *sps.ServiceProvider) {
				for index := range sp.AttributeMappings {
					sp.AttributeMappings[index].Enabled = false
				}
			},
			message: "at least one attribute mapping must be enabled",
		},
		{
			name: "enabled blank claim",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[0].Claim = " "
			},
			message: "claim is required",
		},
		{
			name: "enabled blank format",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[0].Format = ""
			},
			message: "format is required",
		},
		{
			name: "enabled relative format",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[0].Format = "relative"
			},
			message: "format must be an absolute URI",
		},
		{
			name: "duplicate trimmed outgoing claim",
			mutate: func(sp *sps.ServiceProvider) {
				sp.AttributeMappings[1].Claim = " " + sp.AttributeMappings[0].Claim + " "
			},
			message: "duplicate enabled outgoing claim",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sp := validSP()
			test.mutate(sp)
			err := sps.ValidateForWrite(sp, map[string]struct{}{"department": {}})
			if err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("error=%v want substring %q", err, test.message)
			}
		})
	}
}

func TestDefinitionAllowsUncheckedMappingText(t *testing.T) {
	sp := validSP()
	sp.AttributeMappings = append(sp.AttributeMappings, sps.AttributeMapping{
		Name: "claim:department", Claim: sp.AttributeMappings[0].Claim,
		Format: "relative-or-blank-is-retained", Enabled: false,
	})
	if err := sps.ValidateForWrite(sp, map[string]struct{}{"department": {}}); err != nil {
		t.Fatalf("unchecked text rejected: %v", err)
	}
}

func TestDefinitionRejectsUnregisteredMappingAndDuplicateACS(t *testing.T) {
	sp := validSP()
	sp.AttributeMappings = append(sp.AttributeMappings, sps.AttributeMapping{
		Name: "claim:missing", Claim: "missing", Format: sps.BasicAttributeNameFormat, Enabled: true,
	})
	sp.ACS = append(sp.ACS, sp.ACS[0])
	err := sps.ValidateForWrite(sp, map[string]struct{}{"department": {}})
	if err == nil ||
		!strings.Contains(err.Error(), "claim:missing") ||
		!strings.Contains(err.Error(), "duplicate ACS") {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestDefinitionAllowsStaleClaimStructurally(t *testing.T) {
	sp := validSP()
	sp.AttributeMappings = append(sp.AttributeMappings, sps.AttributeMapping{
		Name: "claim:deleted", Claim: "deleted", Format: sps.BasicAttributeNameFormat, Enabled: true,
	})
	if err := sps.ValidateDefinition(sp); err != nil {
		t.Fatalf("structural validation rejected stale claim: %v", err)
	}
	if err := sps.ValidateForWrite(sp, map[string]struct{}{"department": {}}); err == nil {
		t.Fatal("admin-write validation accepted stale claim")
	}
}

func TestValidateDefinitionRejectsUnownedMetadataFilename(t *testing.T) {
	sp := validSP()
	sp.Source = "imported"
	sp.MetadataFile = "other-sp.toml"
	if err := sps.ValidateDefinition(sp); err == nil ||
		!strings.Contains(err.Error(), "metadata") {
		t.Fatalf("unsafe metadata filename error=%v", err)
	}
	sp.MetadataFile = sp.Slug + "-metadata.xml"
	if err := sps.ValidateDefinition(sp); err != nil {
		t.Fatalf("canonical metadata filename rejected: %v", err)
	}
}

func TestValidateForWriteRejectsNilDefinition(t *testing.T) {
	if err := sps.ValidateForWrite(nil, nil); err == nil {
		t.Fatal("nil definition accepted")
	}
}

func TestPersistentNameIDFormatRequiresNameIdentifierSource(t *testing.T) {
	sp := validSP()
	sp.NameIDFormat = sps.PersistentNameIDFormat
	if err := sps.ValidateDefinition(sp); err == nil ||
		!strings.Contains(err.Error(), "Name Identifier source") {
		t.Fatalf("persistent Username source error=%v", err)
	}
	sp.NameIDSource = sps.AttributeNameIdentifier
	if err := sps.ValidateDefinition(sp); err != nil {
		t.Fatalf("persistent Name Identifier source rejected: %v", err)
	}
}

func validSP() *sps.ServiceProvider {
	return &sps.ServiceProvider{
		Name:         "Example SP",
		Slug:         "example-sp",
		EntityID:     "https://sp.example.test/metadata",
		Source:       "manual",
		NameIDSource: "username",
		NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:  sps.SignAssertion,
		AttributeMappings: []sps.AttributeMapping{
			{Name: "username", Claim: "username", Format: "urn:test:format", Enabled: true},
			{Name: "displayName", Claim: "displayName", Format: "urn:test:format", Enabled: true},
			{Name: "email", Claim: "email", Format: "urn:test:format", Enabled: true},
			{Name: "Group", Claim: "groups", Format: "urn:test:format", Enabled: true},
		},
		ACS: []sps.ACSEndpoint{{
			Binding:   sps.HTTPPostBinding,
			Location:  "https://sp.example.test/acs",
			Index:     0,
			IsDefault: true,
		}},
	}
}
