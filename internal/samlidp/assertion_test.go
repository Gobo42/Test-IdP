package samlidp_test

import (
	"reflect"
	"testing"

	"testidp/internal/samlidp"
	"testidp/internal/sps"
	"testidp/internal/users"
)

func TestBuildIdentityEmitsEnabledMappingsInConfiguredOrder(t *testing.T) {
	snapshot, alice := identityFixture(t)
	sp := validSPForResponse()
	sp.NameIDSource = "claim:manager"
	sp.AttributeMappings = []sps.AttributeMapping{
		{Name: "upn", Claim: "urn:test:upn", Format: "urn:test:format", Enabled: true},
		{Name: "Group", Claim: "urn:test:group", Format: "urn:test:format", Enabled: true},
		{Name: "claim:department", Claim: "department-out", Format: sps.BasicAttributeNameFormat, Enabled: true},
		{Name: "email", Claim: "urn:test:email", Format: "urn:test:format", Enabled: false},
		{Name: "claim:missing", Claim: "missing-out", Format: sps.BasicAttributeNameFormat, Enabled: true},
	}
	got, err := samlidp.BuildIdentity(snapshot, alice, sp)
	if err != nil {
		t.Fatal(err)
	}
	if got.NameID != "bob" {
		t.Fatalf("NameID=%q", got.NameID)
	}
	want := []samlidp.Attribute{
		{FriendlyName: "upn", Name: "urn:test:upn", NameFormat: "urn:test:format", Values: []string{"alice@upn.test"}},
		{FriendlyName: "Group", Name: "urn:test:group", NameFormat: "urn:test:format", Values: []string{"admins", "developers"}},
		{FriendlyName: "claim:department", Name: "department-out", NameFormat: sps.BasicAttributeNameFormat, Values: []string{"Engineering"}},
	}
	if !reflect.DeepEqual(got.Attributes, want) {
		t.Fatalf("attributes:\nwant %#v\ngot  %#v", want, got.Attributes)
	}
}

func TestEmptySelectedAttributesAreOmitted(t *testing.T) {
	snapshot, alice := identityFixture(t)
	alice.Email = ""
	sp := validSPForResponse()
	sp.AttributeMappings = []sps.AttributeMapping{{
		Name: "email", Claim: "urn:test:email", Format: "urn:test:format", Enabled: true,
	}}
	got, err := samlidp.BuildIdentity(snapshot, alice, sp)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Attributes) != 0 {
		t.Fatalf("attributes=%#v", got.Attributes)
	}
}

func TestBuildIdentitySupportsMandatoryNameIDSourcesIndependentOfRelease(t *testing.T) {
	snapshot, alice := identityFixture(t)
	for _, test := range []struct {
		source, want string
	}{
		{source: sps.AttributeNameIdentifier, want: "alice-id"},
		{source: sps.AttributeUPN, want: "alice@upn.test"},
	} {
		t.Run(test.source, func(t *testing.T) {
			sp := validSPForResponse()
			sp.NameIDSource = test.source
			sp.AttributeMappings = []sps.AttributeMapping{{
				Name: sps.AttributeUsername, Claim: "urn:test:name",
				Format: "urn:test:format", Enabled: true,
			}}
			got, err := samlidp.BuildIdentity(snapshot, alice, sp)
			if err != nil {
				t.Fatal(err)
			}
			if got.NameID != test.want {
				t.Fatalf("NameID=%q want %q", got.NameID, test.want)
			}
		})
	}
}

func identityFixture(t *testing.T) (*users.Snapshot, users.User) {
	t.Helper()
	alice := users.User{
		NameIdentifier: "alice-id", Username: "alice", Password: "secret", DisplayName: "Alice Example",
		Email: "alice@example.test", UPN: "alice@upn.test", Groups: []string{"admins", "developers", "ghost"},
		Claims: map[string]string{"department": "Engineering", "manager": "bob"},
	}
	snapshot, err := users.NewSnapshot(
		[]users.Claim{{Name: "department"}, {Name: "manager"}},
		[]users.Group{{Name: "admins"}, {Name: "developers"}},
		[]users.User{alice},
	)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, snapshot.Users["alice"]
}

func validSPForResponse() *sps.ServiceProvider {
	return &sps.ServiceProvider{
		Name: "Example SP", Slug: "example-sp", EntityID: validIssuer, Source: "manual",
		NameIDSource: "username", NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		SigningMode:       sps.SignAssertion,
		AttributeMappings: sps.StandardAttributeMappings(true),
		ACS:               []sps.ACSEndpoint{{Binding: sps.HTTPPostBinding, Location: validACS, Index: 0, IsDefault: true}},
	}
}
