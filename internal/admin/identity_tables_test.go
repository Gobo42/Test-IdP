package admin_test

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"testidp/internal/users"
)

func TestBulkGroupSaveEditsAddsRemovesAndRetainsMemberships(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/groups", url.Values{
		"name": {"retired"}, "comment": {"Removed by bulk save"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("seed group status=%d body=%s", response.Code, response.Body.String())
	}

	response = fixture.post(t, "/admin/groups/save", url.Values{
		"original_name": {"admins", ""},
		"name":          {"operators", "developers"},
		"comment":       {"Operators", "Developers"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	snapshot := fixture.Users.Snapshot()
	if !slices.Equal(snapshot.Groups, []users.Group{
		{Name: "operators", Comment: "Operators"},
		{Name: "developers", Comment: "Developers"},
	}) {
		t.Fatalf("groups=%#v", snapshot.Groups)
	}
	alice := snapshot.Users["alice"]
	if !slices.Equal(alice.Groups, []string{"admins", "unknown"}) {
		t.Fatalf("memberships changed=%#v", alice.Groups)
	}
	if effective := snapshot.AllowedGroups(alice); len(effective) != 0 {
		t.Fatalf("removed definition remains effective=%#v", effective)
	}
	body := readFile(t, fixture.UsersPath)
	for _, expected := range []string{
		"operators | Operators", "developers | Developers",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("missing %q in %s", expected, body)
		}
	}
	if strings.Contains(body, "retired |") || strings.Contains(body, "admins |") {
		t.Fatalf("removed groups remain in %s", body)
	}
}

func TestBulkGroupSaveRejectsInvalidOrTamperedRowsAtomically(t *testing.T) {
	tests := []struct {
		name   string
		values url.Values
	}{
		{
			name: "unaligned fields",
			values: url.Values{
				"original_name": {"admins"}, "name": {"admins", "extra"}, "comment": {"one"},
			},
		},
		{
			name: "duplicate edited name",
			values: url.Values{
				"original_name": {"admins", ""}, "name": {"same", "same"}, "comment": {"one", "two"},
			},
		},
		{
			name: "unknown original",
			values: url.Values{
				"original_name": {"tampered"}, "name": {"admins"}, "comment": {"one"},
			},
		},
		{
			name: "new row reuses existing identity",
			values: url.Values{
				"original_name": {""}, "name": {"admins"}, "comment": {"one"},
			},
		},
		{
			name: "malformed edited name",
			values: url.Values{
				"original_name": {"admins"}, "name": {"not valid!"}, "comment": {"one"},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			beforeSnapshot := fixture.Users.Snapshot()
			beforeFile := readFile(t, fixture.UsersPath)
			response := fixture.post(t, "/admin/groups/save", test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if fixture.Users.Snapshot() != beforeSnapshot {
				t.Fatal("invalid bulk save replaced live snapshot")
			}
			if got := readFile(t, fixture.UsersPath); got != beforeFile {
				t.Fatalf("invalid bulk save changed file:\n%s", got)
			}
			if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
				t.Fatal("bulk validation failure missing from debug log")
			}
		})
	}
}

func TestBulkClaimSaveReordersRenamesAddsRemovesAndPreservesValues(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/claims", url.Values{
		"name": {"location"}, "comment": {"Office location"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("seed claim status=%d body=%s", response.Code, response.Body.String())
	}
	response = fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"}, "username": {"alice"}, "display_name": {"Alice Example"},
		"password": {"secret"},
		"email":    {"alice@example.test"}, "upn": {"alice@upn.test"}, "groups": {"admins"},
		"claim_department": {"Engineering"}, "claim_manager": {"bob"},
		"claim_location": {"Seattle"}, "comment": {"demo"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("seed user status=%d body=%s", response.Code, response.Body.String())
	}

	response = fixture.post(t, "/admin/claims/save", url.Values{
		"original_name": {"manager", "department", ""},
		"name":          {"supervisor", "department", "costcenter"},
		"comment":       {"Supervisor", "Department", "Cost center"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	snapshot := fixture.Users.Snapshot()
	if !slices.Equal(snapshot.ClaimOrder, []string{"supervisor", "department", "costcenter"}) {
		t.Fatalf("claim order=%#v", snapshot.ClaimOrder)
	}
	if !slices.Equal(snapshot.Claims, []users.Claim{
		{Name: "supervisor", Comment: "Supervisor"},
		{Name: "department", Comment: "Department"},
		{Name: "costcenter", Comment: "Cost center"},
	}) {
		t.Fatalf("claims=%#v", snapshot.Claims)
	}
	alice := snapshot.Users["alice"]
	if alice.Claims["supervisor"] != "bob" ||
		alice.Claims["department"] != "Engineering" ||
		alice.Claims["costcenter"] != "" {
		t.Fatalf("migrated values=%#v", alice.Claims)
	}
	if _, exists := alice.Claims["manager"]; exists {
		t.Fatalf("renamed value remains=%#v", alice.Claims)
	}
	if _, exists := alice.Claims["location"]; exists {
		t.Fatalf("removed value remains=%#v", alice.Claims)
	}

	body := readFile(t, fixture.UsersPath)
	if !strings.Contains(body,
		"comma-separated-groups | supervisor | department | costcenter | entry-comment") {
		t.Fatalf("format order not regenerated in %s", body)
	}
	if _, err := fixture.Users.Reload(); err != nil {
		t.Fatal(err)
	}
	reloaded := fixture.Users.Snapshot().Users["alice"]
	if reloaded.Claims["supervisor"] != "bob" ||
		reloaded.Claims["department"] != "Engineering" ||
		reloaded.Claims["costcenter"] != "" {
		t.Fatalf("reloaded values=%#v", reloaded.Claims)
	}
}

func TestBulkClaimSaveRejectsInvalidOrTamperedRowsAtomically(t *testing.T) {
	tests := []struct {
		name   string
		values url.Values
	}{
		{
			name: "unaligned fields",
			values: url.Values{
				"original_name": {"department"}, "name": {"department", "extra"}, "comment": {"one"},
			},
		},
		{
			name: "duplicate edited name",
			values: url.Values{
				"original_name": {"department", "manager"}, "name": {"same", "same"}, "comment": {"one", "two"},
			},
		},
		{
			name: "duplicate original",
			values: url.Values{
				"original_name": {"department", "department"}, "name": {"one", "two"}, "comment": {"one", "two"},
			},
		},
		{
			name: "unknown original",
			values: url.Values{
				"original_name": {"tampered"}, "name": {"department"}, "comment": {"one"},
			},
		},
		{
			name: "new row reuses existing identity",
			values: url.Values{
				"original_name": {""}, "name": {"department"}, "comment": {"one"},
			},
		},
		{
			name: "malformed edited name",
			values: url.Values{
				"original_name": {"department"}, "name": {"not valid!"}, "comment": {"one"},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			beforeSnapshot := fixture.Users.Snapshot()
			beforeFile := readFile(t, fixture.UsersPath)
			beforeClaims := maps.Clone(beforeSnapshot.Users["alice"].Claims)
			response := fixture.post(t, "/admin/claims/save", test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if fixture.Users.Snapshot() != beforeSnapshot {
				t.Fatal("invalid claim save replaced live snapshot")
			}
			if got := readFile(t, fixture.UsersPath); got != beforeFile {
				t.Fatalf("invalid claim save changed file:\n%s", got)
			}
			if !maps.Equal(fixture.Users.Snapshot().Users["alice"].Claims, beforeClaims) {
				t.Fatalf("invalid save changed claim values=%#v",
					fixture.Users.Snapshot().Users["alice"].Claims)
			}
			if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
				t.Fatal("claim validation failure missing from debug log")
			}
		})
	}
}

func TestBulkTableValidationRetainsSubmittedRowsForCorrection(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/groups/save", url.Values{
		"original_name": {"admins", ""},
		"name":          {"duplicate", "duplicate"},
		"comment":       {"first submitted comment", "second submitted comment"},
	})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`name="original_name" value="admins"`,
		`name="name" value="duplicate"`,
		`name="comment" value="first submitted comment"`,
		`name="comment" value="second submitted comment"`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("submitted field %q missing in %s", expected, body)
		}
	}
}

func TestBulkSaveRoutesPreserveLegacyEntriesNamedSave(t *testing.T) {
	t.Run("group", func(t *testing.T) {
		fixture := newAdminFixture(t)
		response := fixture.post(t, "/admin/groups", url.Values{
			"name": {"save"}, "comment": {"Original"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("seed status=%d body=%s", response.Code, response.Body.String())
		}

		response = fixture.post(t, "/admin/groups/save", url.Values{
			"name": {"saved-group"}, "comment": {"Updated"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		snapshot := fixture.Users.Snapshot()
		if !slices.Contains(snapshot.Groups, users.Group{Name: "saved-group", Comment: "Updated"}) {
			t.Fatalf("legacy group update did not run: %#v", snapshot.Groups)
		}
	})

	t.Run("claim", func(t *testing.T) {
		fixture := newAdminFixture(t)
		response := fixture.post(t, "/admin/claims", url.Values{
			"name": {"save"}, "comment": {"Original"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("seed status=%d body=%s", response.Code, response.Body.String())
		}

		response = fixture.post(t, "/admin/claims/save", url.Values{
			"name": {"saved_claim"}, "comment": {"Updated"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		snapshot := fixture.Users.Snapshot()
		if !slices.Contains(snapshot.Claims, users.Claim{Name: "saved_claim", Comment: "Updated"}) {
			t.Fatalf("legacy claim update did not run: %#v", snapshot.Claims)
		}
		if _, exists := snapshot.Users["alice"].Claims["save"]; exists {
			t.Fatalf("old claim value remains: %#v", snapshot.Users["alice"].Claims)
		}
		if snapshot.Users["alice"].Claims["saved_claim"] != "" {
			t.Fatalf("claim value not migrated: %#v", snapshot.Users["alice"].Claims)
		}
	})

	t.Run("bulk remove all remains distinguishable", func(t *testing.T) {
		fixture := newAdminFixture(t)
		if response := fixture.post(t, "/admin/groups", url.Values{"name": {"save"}}); response.Code != http.StatusSeeOther {
			t.Fatalf("seed group status=%d body=%s", response.Code, response.Body.String())
		}
		if response := fixture.post(t, "/admin/claims", url.Values{"name": {"save"}}); response.Code != http.StatusSeeOther {
			t.Fatalf("seed claim status=%d body=%s", response.Code, response.Body.String())
		}

		response := fixture.post(t, "/admin/groups/save", url.Values{})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("group status=%d body=%s", response.Code, response.Body.String())
		}
		response = fixture.post(t, "/admin/claims/save", url.Values{})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("claim status=%d body=%s", response.Code, response.Body.String())
		}
		snapshot := fixture.Users.Snapshot()
		if len(snapshot.Groups) != 0 || len(snapshot.Claims) != 0 {
			t.Fatalf("bulk remove all failed: groups=%#v claims=%#v", snapshot.Groups, snapshot.Claims)
		}
	})
}

func TestLegacyValidationErrorsRenderBulkEditorRows(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		values      url.Values
		action      string
		original    string
		occurrences int
	}{
		{
			name: "groups", path: "/admin/groups",
			values: url.Values{"name": {"admins"}, "comment": {"Duplicate"}},
			action: "/admin/groups/save", original: "admins", occurrences: 1,
		},
		{
			name: "claims", path: "/admin/claims",
			values: url.Values{"name": {"department"}, "comment": {"Duplicate"}},
			action: "/admin/claims/save", original: "department", occurrences: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			response := fixture.post(t, test.path, test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			if !strings.Contains(body, `action="`+test.action+`"`) {
				t.Fatalf("bulk editor missing from %s", body)
			}
			if got := strings.Count(body, `name="original_name" value="`+test.original+`"`); got != test.occurrences {
				t.Fatalf("original row count=%d want=%d body=%s", got, test.occurrences, body)
			}
		})
	}
}

func TestLegacyValidationErrorsCanBeCorrectedInBulkWithoutLosingClaimValues(t *testing.T) {
	t.Run("duplicate group create", func(t *testing.T) {
		fixture := newAdminFixture(t)
		response := fixture.post(t, "/admin/groups", url.Values{
			"name": {"admins"}, "comment": {"Duplicate"},
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(),
			`name="original_name" value=""><input name="name" value="admins"`) {
			t.Fatalf("new duplicate row is not correctable: %s", response.Body.String())
		}

		response = fixture.post(t, "/admin/groups/save", url.Values{
			"original_name": {"admins", ""},
			"name":          {"admins", "operators"},
			"comment":       {"Administrators", "Operators"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", response.Code, response.Body.String())
		}
	})

	t.Run("duplicate claim create", func(t *testing.T) {
		fixture := newAdminFixture(t)
		response := fixture.post(t, "/admin/claims", url.Values{
			"name": {"department"}, "comment": {"Duplicate"},
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(),
			`name="original_name" value=""><input name="name" value="department"`) {
			t.Fatalf("new duplicate row is not correctable: %s", response.Body.String())
		}

		response = fixture.post(t, "/admin/claims/save", url.Values{
			"original_name": {"department", "manager", ""},
			"name":          {"department", "manager", "location"},
			"comment":       {"Department", "Manager", "Location"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", response.Code, response.Body.String())
		}
		alice := fixture.Users.Snapshot().Users["alice"]
		if alice.Claims["department"] != "Engineering" ||
			alice.Claims["manager"] != "bob" ||
			alice.Claims["location"] != "" {
			t.Fatalf("corrected values=%#v", alice.Claims)
		}
	})

	t.Run("duplicate claim rename", func(t *testing.T) {
		fixture := newAdminFixture(t)
		response := fixture.post(t, "/admin/claims/department", url.Values{
			"name": {"manager"}, "comment": {"Proposed supervisor"},
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(),
			`name="original_name" value="department"><input name="name" value="manager"`) {
			t.Fatalf("renamed row lost original identity: %s", response.Body.String())
		}

		response = fixture.post(t, "/admin/claims/save", url.Values{
			"original_name": {"department", "manager"},
			"name":          {"supervisor", "manager"},
			"comment":       {"Supervisor", "Manager"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", response.Code, response.Body.String())
		}
		alice := fixture.Users.Snapshot().Users["alice"]
		if alice.Claims["supervisor"] != "Engineering" || alice.Claims["manager"] != "bob" {
			t.Fatalf("rename correction moved values=%#v", alice.Claims)
		}
	})
}

func TestLegacyUpdateNamedDeleteUsesUpdateCorrectionIdentity(t *testing.T) {
	t.Run("group", func(t *testing.T) {
		fixture := newAdminFixture(t)
		if response := fixture.post(t, "/admin/groups", url.Values{
			"name": {"delete"}, "comment": {"Deletable"},
		}); response.Code != http.StatusSeeOther {
			t.Fatalf("seed status=%d body=%s", response.Code, response.Body.String())
		}

		response := fixture.post(t, "/admin/groups/delete", url.Values{
			"name": {"admins"}, "comment": {"Duplicate"},
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(),
			`name="original_name" value="delete"><input name="name" value="admins"`) {
			t.Fatalf("update was mistaken for delete: %s", response.Body.String())
		}
	})

	t.Run("claim value", func(t *testing.T) {
		fixture := newAdminFixture(t)
		if response := fixture.post(t, "/admin/claims", url.Values{
			"name": {"delete"}, "comment": {"Deletable"},
		}); response.Code != http.StatusSeeOther {
			t.Fatalf("seed status=%d body=%s", response.Code, response.Body.String())
		}
		if response := fixture.post(t, "/admin/users/alice", url.Values{
			"name_identifier": {"alice-id"}, "username": {"alice"}, "display_name": {"Alice Example"},
			"password": {"secret"},
			"email":    {"alice@example.test"}, "upn": {"alice@upn.test"}, "groups": {"admins"},
			"claim_department": {"Engineering"}, "claim_manager": {"bob"},
			"claim_delete": {"original-delete"}, "comment": {"demo"},
		}); response.Code != http.StatusSeeOther {
			t.Fatalf("seed user status=%d body=%s", response.Code, response.Body.String())
		}

		response := fixture.post(t, "/admin/claims/delete", url.Values{
			"name": {"manager"}, "comment": {"Duplicate"},
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(),
			`name="original_name" value="delete"><input name="name" value="manager"`) {
			t.Fatalf("update was mistaken for delete: %s", response.Body.String())
		}

		response = fixture.post(t, "/admin/claims/save", url.Values{
			"original_name": {"department", "manager", "delete"},
			"name":          {"department", "manager", "supervisor"},
			"comment":       {"Department", "Manager", "Supervisor"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", response.Code, response.Body.String())
		}
		alice := fixture.Users.Snapshot().Users["alice"]
		if alice.Claims["supervisor"] != "original-delete" {
			t.Fatalf("original value lost: %#v", alice.Claims)
		}
	})
}

func TestUnalignedBulkFieldsRetainReconstructableRows(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		values url.Values
		want   []string
	}{
		{
			name: "groups", path: "/admin/groups/save",
			values: url.Values{
				"original_name": {"admins"},
				"name":          {"admins", "extra"},
				"comment":       {"first"},
			},
			want: []string{
				`name="original_name" value="admins"`,
				`name="name" value="admins"`,
				`name="name" value="extra"`,
				`name="comment" value="first"`,
			},
		},
		{
			name: "claims", path: "/admin/claims/save",
			values: url.Values{
				"original_name": {"department", "manager"},
				"name":          {"department"},
				"comment":       {"Department", "Manager"},
			},
			want: []string{
				`name="original_name" value="department"`,
				`name="original_name" value="manager"`,
				`name="name" value="department"`,
				`name="comment" value="Manager"`,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			response := fixture.post(t, test.path, test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Fatalf("missing %q in %s", want, body)
				}
			}
		})
	}
}
