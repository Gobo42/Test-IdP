package users_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"testidp/internal/users"
)

func TestParsePreservesOrderUnknownGroupsAndEntryComments(t *testing.T) {
	input := `# ignored
[claims]
department | Department claim
manager | Manager claim
[groups]
admins | Allowed administrators
[users]
alice | secret | Alice Example | alice@example.test | admins,ghost | Engineering | bob | Demo account
`

	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 0 {
		t.Fatalf("diagnostics: %#v", diagnostics)
	}
	if !reflect.DeepEqual(got.ClaimOrder, []string{"department", "manager"}) {
		t.Fatalf("claim order = %#v", got.ClaimOrder)
	}
	if !reflect.DeepEqual(got.UserOrder, []string{"alice"}) {
		t.Fatalf("user order = %#v", got.UserOrder)
	}
	alice := got.Users["alice"]
	if alice.NameIdentifier != "alice" || alice.UPN != "alice@example.test" {
		t.Fatalf("old layout was not migrated: %#v", alice)
	}
	if !reflect.DeepEqual(alice.Groups, []string{"admins", "ghost"}) {
		t.Fatalf("groups = %#v", alice.Groups)
	}
	if alice.Claims["department"] != "Engineering" ||
		alice.Claims["manager"] != "bob" ||
		alice.Comment != "Demo account" {
		t.Fatalf("unexpected user: %#v", alice)
	}
	if gotGroups := got.AllowedGroups(alice); !reflect.DeepEqual(gotGroups, []string{"admins"}) {
		t.Fatalf("allowed groups = %#v", gotGroups)
	}
}

func TestParseMigratesOldAndAcceptsNewUserLayouts(t *testing.T) {
	input := `[claims]
department | Department
[groups]
admins | Administrators
[users]
old-email | secret | Old Email | old@example.test | admins | Engineering | old
old-no-email | secret | Old No Email | | admins | Operations | old
urn:test:new | new-user | secret | New User | new@example.test | new@upn.test | admins | Sales | new
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil || len(diagnostics) != 0 {
		t.Fatalf("Parse: %v diagnostics=%#v", err, diagnostics)
	}
	if old := got.Users["old-email"]; old.NameIdentifier != "old-email" || old.UPN != "old@example.test" {
		t.Fatalf("old email migration=%#v", old)
	}
	if old := got.Users["old-no-email"]; old.NameIdentifier != "old-no-email" || old.UPN != "old-no-email" {
		t.Fatalf("old fallback migration=%#v", old)
	}
	if current := got.Users["new-user"]; current.NameIdentifier != "urn:test:new" || current.UPN != "new@upn.test" {
		t.Fatalf("new layout=%#v", current)
	}
	if !reflect.DeepEqual(got.UserOrder, []string{"old-email", "old-no-email", "new-user"}) {
		t.Fatalf("order=%#v", got.UserOrder)
	}
}

func TestParseRejectsBlankMandatoryNewLayoutFields(t *testing.T) {
	input := `[claims]
[groups]
[users]
 | alice | secret | Alice | alice@example.test | alice@upn.test | | first
bob-id | bob | secret | Bob | bob@example.test | | | second
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 2 {
		t.Fatalf("diagnostics=%#v", diagnostics)
	}
	if len(got.Users) != 0 || len(got.UserOrder) != 0 {
		t.Fatalf("invalid users loaded: %#v order=%#v", got.Users, got.UserOrder)
	}
	if !strings.Contains(diagnostics[0].Err.Error(), "name identifier is required") {
		t.Fatalf("first diagnostic=%v", diagnostics[0])
	}
	if !strings.Contains(diagnostics[1].Err.Error(), "UPN is required") {
		t.Fatalf("second diagnostic=%v", diagnostics[1])
	}
}

func TestParseSkipsMalformedRecords(t *testing.T) {
	input := `[claims]
department | note
department | duplicate
[groups]
admins | note
[users]
broken | too-few
alice | first | Alice | alice@example.test | admins | Engineering | first record
alice | second | Other Alice | other@example.test | admins | Sales | duplicate record
`

	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 3 {
		t.Fatalf("diagnostics = %#v", diagnostics)
	}
	if got.Users["alice"].Password != "first" {
		t.Fatalf("duplicate replaced first valid user: %#v", got.Users["alice"])
	}
	if len(got.Claims) != 1 || got.Claims[0].Name != "department" {
		t.Fatalf("claims = %#v", got.Claims)
	}
}

func TestParseSkipsLaterDuplicateNameIdentifier(t *testing.T) {
	input := `[claims]
[groups]
[users]
shared-id | alice | first | Alice | alice@example.test | alice@upn.test | | first
shared-id | bob | second | Bob | bob@example.test | bob@upn.test | | second
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 1 ||
		!strings.Contains(diagnostics[0].Err.Error(), "duplicate name identifier") {
		t.Fatalf("diagnostics=%#v", diagnostics)
	}
	if len(got.Users) != 1 || got.Users["alice"].NameIdentifier != "shared-id" {
		t.Fatalf("first valid owner was not retained: %#v", got.Users)
	}
}

func TestParseSupportsQuotedPipes(t *testing.T) {
	input := `[claims]
department | note
[groups]
admins | note
[users]
alice | secret | "Alice | Example" | alice@example.test | admins | Engineering | "demo | primary"
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil || len(diagnostics) != 0 {
		t.Fatalf("Parse: %v, diagnostics=%#v", err, diagnostics)
	}
	alice := got.Users["alice"]
	if alice.DisplayName != "Alice | Example" || alice.Comment != "demo | primary" {
		t.Fatalf("quoted values = %#v", alice)
	}
}

func TestParsePreservesQuotedPasswordWhitespace(t *testing.T) {
	input := `[claims]
[groups]
[users]
alice-id | alice | " secret " | Alice | alice@example.test | alice@upn.test | | demo
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil || len(diagnostics) != 0 {
		t.Fatalf("Parse: %v diagnostics=%#v", err, diagnostics)
	}
	if password := got.Users["alice"].Password; password != " secret " {
		t.Fatalf("password=%q want exact quoted whitespace", password)
	}
}

func TestParseRejectsWhitespaceOnlyPassword(t *testing.T) {
	input := `[claims]
[groups]
[users]
alice-id | alice | "   " | Alice | alice@example.test | alice@upn.test | | demo
bob-id | bob | valid | Bob | bob@example.test | bob@upn.test | | neighbor
`
	got, diagnostics, err := users.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 1 ||
		!strings.Contains(diagnostics[0].Err.Error(), "password is required") {
		t.Fatalf("diagnostics=%#v", diagnostics)
	}
	if len(got.Users) != 1 || got.Users["bob"].Password != "valid" {
		t.Fatalf("valid neighbor not loaded independently: %#v", got.Users)
	}
	if _, exists := got.Users["alice"]; exists {
		t.Fatalf("whitespace-only password loaded: %#v", got.Users)
	}
}

func TestWriteRegeneratesCurrentLayoutComments(t *testing.T) {
	snapshot, err := users.NewSnapshot(
		[]users.Claim{{Name: "department"}, {Name: "manager"}},
		[]users.Group{{Name: "admins"}},
		[]users.User{{
			NameIdentifier: "alice-id",
			Username:       "alice",
			Password:       "secret",
			DisplayName:    "Alice",
			Email:          "alice@example.test",
			UPN:            "alice@upn.test",
			Groups:         []string{"admins"},
			Claims: map[string]string{
				"department": "Engineering",
				"manager":    "bob",
			},
			Comment: "demo",
		}},
	)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := users.Write(&out, snapshot); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# Format: claim-name | entry-comment",
		"# Format: group-name | entry-comment",
		"name-identifier | username | plaintext-password | display-name | email | upn | comma-separated-groups | department | manager | entry-comment",
		"# Passwords are stored in plaintext. This file is for test use only.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}

	reparsed, diagnostics, err := users.Parse(strings.NewReader(text))
	if err != nil || len(diagnostics) != 0 {
		t.Fatalf("round trip: %v %#v", err, diagnostics)
	}
	if !reflect.DeepEqual(snapshot.Claims, reparsed.Claims) ||
		!reflect.DeepEqual(snapshot.Groups, reparsed.Groups) ||
		!reflect.DeepEqual(snapshot.Users, reparsed.Users) ||
		!reflect.DeepEqual(snapshot.UserOrder, reparsed.UserOrder) {
		t.Fatalf("round trip mismatch:\nwant %#v\ngot  %#v", snapshot, reparsed)
	}
}

func TestWritePreservesExplicitUserOrder(t *testing.T) {
	snapshot, err := users.NewSnapshot(nil, nil, []users.User{
		{NameIdentifier: "z-id", Username: "zeta", Password: "secret", UPN: "zeta@upn.test"},
		{NameIdentifier: "a-id", Username: "alpha", Password: "secret", UPN: "alpha@upn.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := users.Write(&out, snapshot); err != nil {
		t.Fatal(err)
	}
	if zeta, alpha := strings.Index(out.String(), "z-id | zeta"), strings.Index(out.String(), "a-id | alpha"); zeta < 0 || alpha < 0 || zeta > alpha {
		t.Fatalf("user order changed:\n%s", out.String())
	}
}

func FuzzParseNeverPanics(f *testing.F) {
	f.Add("[claims]\ndepartment | note\n[groups]\nadmins | note\n[users]\n")
	f.Fuzz(func(t *testing.T, input string) {
		_, _, _ = users.Parse(strings.NewReader(input))
	})
}
