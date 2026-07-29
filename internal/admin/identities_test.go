package admin_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"testidp/internal/activity"
	"testidp/internal/admin"
	"testidp/internal/certs"
	"testidp/internal/config"
	"testidp/internal/logging"
	"testidp/internal/sessions"
	"testidp/internal/sps"
	"testidp/internal/storage"
	"testidp/internal/users"
)

type adminFixture struct {
	Handler    http.Handler
	Users      *users.Store
	UsersPath  string
	DebugPath  string
	Layout     storage.Layout
	Certs      *certs.Store
	SPs        *sps.Store
	BaseURL    *url.URL
	Logger     *logging.Logger
	Activity   *activity.Hub
	Sessions   *sessions.Store
	Config     *config.Store
	ConfigPath string
}

func TestUsersPageSelectsAndUpdatesGlobalLoginField(t *testing.T) {
	fixture := newAdminFixture(t)
	page := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	body := page.Body.String()
	for _, want := range []string{
		`action="/admin/users/login-field"`, `name="login_field"`,
		`value="nameIdentifier"`, `value="username" selected`,
		`value="email"`, `value="upn"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}

	response := fixture.post(t, "/admin/users/login-field", url.Values{
		"login_field": {config.LoginUPN},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if got := fixture.Config.Snapshot().LoginField; got != config.LoginUPN {
		t.Fatalf("runtime login field=%q", got)
	}
	disk, err := config.Load(fixture.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if disk.LoginField != config.LoginUPN {
		t.Fatalf("disk login field=%q", disk.LoginField)
	}
}

func TestClearRetiredNameIDHistoryRequiresConfirmationAndPreservesActive(t *testing.T) {
	fixture := newAdminFixture(t)
	changed := users.CloneSnapshot(fixture.Users.Snapshot())
	alice := changed.Users["alice"]
	alice.NameIdentifier = "alice-new"
	changed.Users["alice"] = alice
	if err := fixture.Users.Replace(changed); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		page, httptest.NewRequest(http.MethodGet, "/admin/users", nil),
	)
	for _, want := range []string{
		"Actions", `action="/admin/users/nameid-history/clear"`,
		`name="confirm" value="clear-retired-nameids"`,
		"Clear retired NameID history",
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Fatalf("missing %q in %s", want, page.Body.String())
		}
	}

	unconfirmed := fixture.post(t, "/admin/users/nameid-history/clear", nil)
	if unconfirmed.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed status=%d body=%s",
			unconfirmed.Code, unconfirmed.Body.String())
	}
	confirmed := fixture.post(t, "/admin/users/nameid-history/clear", url.Values{
		"confirm": {"clear-retired-nameids"},
	})
	if confirmed.Code != http.StatusSeeOther {
		t.Fatalf("confirmed status=%d body=%s",
			confirmed.Code, confirmed.Body.String())
	}
	if !strings.Contains(readFile(t, fixture.DebugPath),
		`message="retired NameID history cleared" cleared_count="1"`) {
		t.Fatalf("clear event missing from debug log: %s",
			readFile(t, fixture.DebugPath))
	}
}

func TestLoginFieldUpdateFailuresRetainSelectionAndState(t *testing.T) {
	t.Run("invalid field", func(t *testing.T) {
		fixture := newAdminFixture(t)
		beforeFile := readFile(t, fixture.ConfigPath)
		response := fixture.post(t, "/admin/users/login-field", url.Values{
			"login_field": {"not-a-field"},
		})
		if response.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(response.Body.String(), `value="not-a-field" selected`) {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if fixture.Config.Snapshot().LoginField != config.LoginUsername {
			t.Fatal("invalid update changed runtime field")
		}
		if readFile(t, fixture.ConfigPath) != beforeFile {
			t.Fatal("invalid update changed config file")
		}
	})

	t.Run("malformed current config", func(t *testing.T) {
		fixture := newAdminFixture(t)
		malformed := "not valid = [toml\n"
		if err := os.WriteFile(fixture.ConfigPath, []byte(malformed), 0o600); err != nil {
			t.Fatal(err)
		}
		response := fixture.post(t, "/admin/users/login-field", url.Values{
			"login_field": {config.LoginEmail},
		})
		if response.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(response.Body.String(), `value="email" selected`) {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if fixture.Config.Snapshot().LoginField != config.LoginUsername {
			t.Fatal("failed update changed runtime field")
		}
		if readFile(t, fixture.ConfigPath) != malformed {
			t.Fatal("failed update replaced malformed config")
		}
		if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
			t.Fatal("failure missing from debug log")
		}
	})
}

func TestInvalidUserSubmissionShowsInlineErrorAndDoesNotWrite(t *testing.T) {
	fixture := newAdminFixture(t)
	before := readFile(t, fixture.UsersPath)
	response := fixture.post(t, "/admin/users/new", url.Values{
		"name_identifier": {"invalid-id"}, "username": {""}, "password": {"secret"},
		"email": {"not-an-email"}, "upn": {"invalid@upn.test"},
	})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "Username is required") {
		t.Fatalf("body=%s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(),
		`name="password" type="text" value="secret" required`) {
		t.Fatalf("submitted plaintext password not retained: %s", response.Body.String())
	}
	if got := readFile(t, fixture.UsersPath); got != before {
		t.Fatal("invalid form changed users file")
	}
	if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
		t.Fatal("validation failure missing from debug log")
	}
}

func TestClaimReorderMovesValuesAndRegeneratesFormatComment(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/claims/reorder", url.Values{
		"order": {"manager", "department"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	snapshot := fixture.Users.Snapshot()
	if got := strings.Join(snapshot.ClaimOrder, ","); got != "manager,department" {
		t.Fatalf("claim order=%q", got)
	}
	alice := snapshot.Users["alice"]
	if alice.Claims["manager"] != "bob" || alice.Claims["department"] != "Engineering" {
		t.Fatalf("values moved incorrectly: %#v", alice.Claims)
	}
	if alice.NameIdentifier != "alice-id" || alice.UPN != "alice@upn.test" {
		t.Fatalf("fixed identity fields changed: %#v", alice)
	}
	if !strings.Contains(readFile(t, fixture.UsersPath),
		"name-identifier | username | plaintext-password | display-name | email | upn | comma-separated-groups | manager | department | entry-comment") {
		t.Fatal("generated users format comment did not follow claim order")
	}
}

func TestRemovingGroupRetainsUserMembership(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/groups/admins/delete", nil)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	snapshot := fixture.Users.Snapshot()
	if len(snapshot.Groups) != 0 {
		t.Fatalf("groups=%#v", snapshot.Groups)
	}
	if got := strings.Join(snapshot.Users["alice"].Groups, ","); got != "admins,unknown" {
		t.Fatalf("membership was changed: %q", got)
	}
	if got := snapshot.AllowedGroups(snapshot.Users["alice"]); len(got) != 0 {
		t.Fatalf("removed group remains effective: %#v", got)
	}
}

func TestEditUserRendersExistingPlaintextPassword(t *testing.T) {
	fixture := newAdminFixture(t)
	edit := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		edit,
		httptest.NewRequest(http.MethodGet, "/admin/users/alice/edit", nil),
	)
	body := edit.Body.String()
	if !strings.Contains(body,
		`name="password" type="text" value="secret" required`) {
		t.Fatalf("stored plaintext password not rendered: %s", body)
	}
	if strings.Contains(body, `type="password"`) {
		t.Fatalf("password remains obscured: %s", body)
	}
}

func TestEditUserRejectsBlankPasswordAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	beforeFile := readFile(t, fixture.UsersPath)
	beforeSnapshot := fixture.Users.Snapshot()
	response := fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"},
		"username":        {"alice"},
		"password":        {""},
		"display_name":    {"Alice Updated"},
		"email":           {"alice@example.test"},
		"upn":             {"alice@upn.test"},
	})
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "Password is required") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if readFile(t, fixture.UsersPath) != beforeFile {
		t.Fatal("blank password changed users file")
	}
	if fixture.Users.Snapshot() != beforeSnapshot {
		t.Fatal("blank password changed live snapshot")
	}
}

func TestEditUserRejectsWhitespaceOnlyPasswordAtomically(t *testing.T) {
	fixture := newAdminFixture(t)
	beforeFile := readFile(t, fixture.UsersPath)
	beforeSnapshot := fixture.Users.Snapshot()
	response := fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"},
		"username":        {"alice"},
		"password":        {"   "},
		"display_name":    {"Alice Updated"},
		"email":           {"alice@example.test"},
		"upn":             {"alice@upn.test"},
	})
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "Password is required") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if readFile(t, fixture.UsersPath) != beforeFile {
		t.Fatal("whitespace-only password changed users file")
	}
	if fixture.Users.Snapshot() != beforeSnapshot {
		t.Fatal("whitespace-only password changed live snapshot")
	}
}

func TestUserWriteFailureRetainsSubmittedPlaintextPassword(t *testing.T) {
	fixture := newAdminFixture(t)
	beforeFile := readFile(t, fixture.UsersPath)
	beforeSnapshot := fixture.Users.Snapshot()
	dataDir := filepath.Dir(fixture.UsersPath)
	if err := os.Chmod(dataDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dataDir, 0o700); err != nil {
			t.Errorf("restore data directory mode: %v", err)
		}
	})

	response := fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"},
		"username":        {"alice"},
		"password":        {"submitted-visible-secret"},
		"display_name":    {"Alice"},
		"email":           {"alice@example.test"},
		"upn":             {"alice@upn.test"},
	})
	if response.Code == http.StatusSeeOther {
		t.Skip("fixture filesystem does not enforce directory mode 0500")
	}
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(),
		`value="submitted-visible-secret"`) {
		t.Fatalf("write failure dropped password: %s", response.Body.String())
	}
	if strings.Contains(readFile(t, fixture.DebugPath),
		"submitted-visible-secret") {
		t.Fatal("debug log contains submitted password")
	}
	if readFile(t, fixture.UsersPath) != beforeFile {
		t.Fatal("failed write changed users file")
	}
	if fixture.Users.Snapshot() != beforeSnapshot {
		t.Fatal("failed write changed live snapshot")
	}
}

func TestUserFormRequiresNameIdentifierAndUPNInCanonicalOrder(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response, httptest.NewRequest(http.MethodGet, "/admin/users/alice/edit", nil),
	)
	requireContainsInOrder(t, response.Body.String(),
		`name="name_identifier"`, `name="username"`, `name="password"`,
		`name="display_name"`, `name="email"`, `name="upn"`,
	)
}

func TestUserFormRejectsBlankMandatoryIdentityFieldsAtomically(t *testing.T) {
	tests := []struct {
		name, field, message string
	}{
		{name: "name identifier", field: "name_identifier", message: "Name Identifier is required"},
		{name: "upn", field: "upn", message: "UPN is required"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			beforeFile := readFile(t, fixture.UsersPath)
			beforeSnapshot := fixture.Users.Snapshot()
			values := url.Values{
				"name_identifier": {"new-id"}, "username": {"new-user"}, "password": {"secret"},
				"display_name": {"New User"}, "email": {"new@example.test"}, "upn": {"new@upn.test"},
				"claim_department": {"Sales"}, "claim_manager": {"alice"},
			}
			values.Set(test.field, "")
			response := fixture.post(t, "/admin/users/new", values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			if !strings.Contains(body, test.message) ||
				!strings.Contains(body, `value="New User"`) ||
				!strings.Contains(body, `value="new@example.test"`) {
				t.Fatalf("submission not retained: %s", body)
			}
			if got := readFile(t, fixture.UsersPath); got != beforeFile {
				t.Fatal("invalid form changed users file")
			}
			if fixture.Users.Snapshot() != beforeSnapshot {
				t.Fatal("invalid form changed live snapshot")
			}
			if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
				t.Fatal("validation failure missing from debug log")
			}
		})
	}
}

func TestUserEditValidationKeepsOriginalUpdateTarget(t *testing.T) {
	t.Run("duplicate rename", func(t *testing.T) {
		fixture := newAdminFixture(t)
		add := fixture.post(t, "/admin/users/new", url.Values{
			"name_identifier": {"bob-id"}, "username": {"bob"}, "password": {"bob-secret"},
			"display_name": {"Bob"}, "email": {"bob@example.test"}, "upn": {"bob@upn.test"},
		})
		if add.Code != http.StatusSeeOther {
			t.Fatalf("add status=%d body=%s", add.Code, add.Body.String())
		}
		invalid := fixture.post(t, "/admin/users/alice", url.Values{
			"name_identifier": {"alice-id"}, "username": {"bob"},
			"password":     {"secret"},
			"display_name": {"Alice"}, "email": {"alice@example.test"}, "upn": {"alice@upn.test"},
		})
		if invalid.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(invalid.Body.String(), `action="/admin/users/alice"`) {
			t.Fatalf("invalid rename lost original target: status=%d body=%s", invalid.Code, invalid.Body.String())
		}
		corrected := fixture.post(t, "/admin/users/alice", url.Values{
			"name_identifier": {"alice-id"}, "username": {"alice-fixed"},
			"password":     {"secret"},
			"display_name": {"Alice"}, "email": {"alice@example.test"}, "upn": {"alice@upn.test"},
		})
		if corrected.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", corrected.Code, corrected.Body.String())
		}
		snapshot := fixture.Users.Snapshot()
		if _, exists := snapshot.Users["alice"]; exists {
			t.Fatal("original user remained after correction")
		}
		if _, exists := snapshot.Users["alice-fixed"]; !exists {
			t.Fatal("corrected user was not saved")
		}
		if bob := snapshot.Users["bob"]; bob.Password != "bob-secret" {
			t.Fatalf("colliding user changed: %#v", bob)
		}
	})

	t.Run("mandatory field failure after proposed rename", func(t *testing.T) {
		fixture := newAdminFixture(t)
		invalid := fixture.post(t, "/admin/users/alice", url.Values{
			"name_identifier": {"alice-id"}, "username": {"alice-fixed"},
			"password":     {"secret"},
			"display_name": {"Alice"}, "email": {"alice@example.test"}, "upn": {""},
		})
		if invalid.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(invalid.Body.String(), `action="/admin/users/alice"`) {
			t.Fatalf("mandatory error lost original target: status=%d body=%s", invalid.Code, invalid.Body.String())
		}
		corrected := fixture.post(t, "/admin/users/alice", url.Values{
			"name_identifier": {"alice-id"}, "username": {"alice-fixed"},
			"password":     {"secret"},
			"display_name": {"Alice"}, "email": {"alice@example.test"}, "upn": {"alice@upn.test"},
		})
		if corrected.Code != http.StatusSeeOther {
			t.Fatalf("correction status=%d body=%s", corrected.Code, corrected.Body.String())
		}
	})
}

func TestUserMutationsPreserveExplicitOrderAndTableOrder(t *testing.T) {
	fixture := newAdminFixture(t)
	add := func(name string) {
		t.Helper()
		response := fixture.post(t, "/admin/users/new", url.Values{
			"name_identifier": {name + "-id"}, "username": {name}, "password": {"secret"},
			"display_name": {strings.ToUpper(name)}, "email": {name + "@example.test"},
			"upn": {name + "@upn.test"}, "claim_department": {"Sales"}, "claim_manager": {"alice"},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("add %s status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	add("zeta")
	add("alpha")
	if got := fixture.Users.Snapshot().UserOrder; !slices.Equal(got, []string{"alice", "zeta", "alpha"}) {
		t.Fatalf("add order=%#v", got)
	}

	page := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	requireContainsInOrder(t, page.Body.String(), `<code>alice</code>`, `<code>zeta</code>`, `<code>alpha</code>`)

	rename := fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"}, "username": {"alice-renamed"},
		"password":     {"secret"},
		"display_name": {"Alice Example"}, "email": {"alice@example.test"}, "upn": {"alice@upn.test"},
		"groups": {"admins"}, "claim_department": {"Engineering"}, "claim_manager": {"bob"}, "comment": {"demo"},
	})
	if rename.Code != http.StatusSeeOther {
		t.Fatalf("rename status=%d body=%s", rename.Code, rename.Body.String())
	}
	if got := fixture.Users.Snapshot().UserOrder; !slices.Equal(got, []string{"alice-renamed", "zeta", "alpha"}) {
		t.Fatalf("rename order=%#v", got)
	}

	remove := fixture.post(t, "/admin/users/zeta/delete", nil)
	if remove.Code != http.StatusSeeOther {
		t.Fatalf("remove status=%d body=%s", remove.Code, remove.Body.String())
	}
	if got := fixture.Users.Snapshot().UserOrder; !slices.Equal(got, []string{"alice-renamed", "alpha"}) {
		t.Fatalf("remove order=%#v", got)
	}
}

func TestUserEditorIsSectionedAndUsesDefinedGroupCheckboxes(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response, httptest.NewRequest(http.MethodGet, "/admin/users/alice/edit", nil),
	)
	body := response.Body.String()
	for _, expected := range []string{
		"<legend>Account</legend>", "<legend>Groups</legend>",
		"<legend>Custom claims</legend>", "<legend>Entry comment</legend>",
		"<legend>Actions</legend>",
		`type="checkbox" name="groups" value="admins" checked`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("missing %q in %s", expected, body)
		}
	}
	if strings.Contains(body, "Groups, comma-separated") ||
		strings.Contains(body, `value="unknown"`) {
		t.Fatalf("invalid group editor in %s", body)
	}
}

func TestUserUpdateAcceptsOnlyDefinedCheckedGroupsInDefinitionOrder(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/groups", url.Values{
		"name": {"developers"}, "comment": {"Developers"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("add group status=%d", response.Code)
	}
	response = fixture.post(t, "/admin/users/alice", url.Values{
		"name_identifier": {"alice-id"}, "username": {"alice"}, "display_name": {"Alice Example"},
		"password": {"secret"},
		"email":    {"alice@example.test"}, "upn": {"alice@upn.test"},
		"groups":           {"developers", "unknown", "admins"},
		"claim_department": {"Engineering"}, "claim_manager": {"bob"},
		"comment": {"demo"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("update status=%d body=%s", response.Code, response.Body.String())
	}
	user := fixture.Users.Snapshot().Users["alice"]
	if !slices.Equal(user.Groups, []string{"admins", "developers"}) {
		t.Fatalf("groups=%#v", user.Groups)
	}
}

func TestDashboardAndReloadShowDiagnosticsWithoutLosingSnapshot(t *testing.T) {
	fixture := newAdminFixture(t)
	before := fixture.Users.Snapshot()
	if err := os.WriteFile(fixture.UsersPath, []byte("[users]\nmalformed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	response := fixture.post(t, "/admin/storage/reload-users", nil)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if fixture.Users.Snapshot() != before {
		t.Fatal("unusable reload replaced live users")
	}
	dashboard := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(dashboard, httptest.NewRequest(http.MethodGet, "/admin", nil))
	if !strings.Contains(dashboard.Body.String(), "1 skipped user record") {
		t.Fatalf("dashboard=%s", dashboard.Body.String())
	}
	if !strings.Contains(readFile(t, fixture.DebugPath), "skipping invalid user record") {
		t.Fatal("reload diagnostic missing from debug log")
	}
}

func TestDuplicateGroupAndClaimSubmissionsPreserveState(t *testing.T) {
	tests := []struct {
		name, path string
		values     url.Values
	}{
		{name: "group", path: "/admin/groups", values: url.Values{
			"name": {"admins"}, "comment": {"duplicate"},
		}},
		{name: "claim", path: "/admin/claims", values: url.Values{
			"name": {"department"}, "comment": {"duplicate"},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminFixture(t)
			beforeFile := readFile(t, fixture.UsersPath)
			beforeSnapshot := fixture.Users.Snapshot()
			response := fixture.post(t, test.path, test.values)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if readFile(t, fixture.UsersPath) != beforeFile {
				t.Fatal("invalid duplicate changed users file")
			}
			if fixture.Users.Snapshot() != beforeSnapshot {
				t.Fatal("invalid duplicate changed live snapshot")
			}
			if !strings.Contains(readFile(t, fixture.DebugPath), "admin validation failed") {
				t.Fatal("failure missing from debug log")
			}
		})
	}
}

func newAdminFixture(t *testing.T) *adminFixture {
	t.Helper()
	layout := storage.NewLayout(filepath.Join(t.TempDir(), "config.toml"))
	configBody := "port = 8080\npublic_base_url = \"http://idp.example.test\"\n"
	if err := os.WriteFile(layout.Config, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	configStore, err := config.Open(layout.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	body := `[claims]
department | Department
manager | Manager
[groups]
admins | Administrators
[users]
alice-id | alice | secret | Alice Example | alice@example.test | alice@upn.test | admins,unknown | Engineering | bob | demo
`
	if err := os.WriteFile(layout.Users, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	userStore, err := users.Open(
		layout.Users, layout.PersistentNameIDs, layout.NameIDTransaction,
		func(users.Diagnostic) {},
	)
	if err != nil {
		t.Fatal(err)
	}
	spStore, err := sps.Open(layout.SPs, func() map[string]struct{} {
		claims := make(map[string]struct{})
		for _, name := range userStore.Snapshot().ClaimOrder {
			claims[name] = struct{}{}
		}
		return claims
	}, func(sps.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	certificateStore, err := certs.Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := logging.Open(layout.DebugLog, layout.AuthLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	sessionStore, err := sessions.New(
		"testidp_session", time.Hour, bytes.Repeat([]byte{4}, 32),
	)
	if err != nil {
		t.Fatal(err)
	}
	activityHub := activity.New(nil)
	baseURL, err := url.Parse("http://idp.example.test")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := admin.New(admin.Dependencies{
		Users: userStore, SPs: spStore, Certificates: certificateStore,
		BaseURL: baseURL, Layout: layout, Config: configStore,
		Logger: logger, CSRFKey: bytes.Repeat([]byte{3}, 32),
		Sessions: sessionStore, Activity: activityHub,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &adminFixture{
		Handler: handler, Users: userStore, UsersPath: layout.Users, DebugPath: layout.DebugLog,
		Layout: layout, Certs: certificateStore, SPs: spStore, BaseURL: baseURL,
		Logger: logger, Activity: activityHub, Sessions: sessionStore,
		Config: configStore, ConfigPath: layout.Config,
	}
}

func (fixture *adminFixture) post(t *testing.T, path string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	get := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/admin", nil))
	cookie := namedCookie(t, get.Result().Cookies(), "testidp_admin_csrf")
	token := hiddenValue(t, get.Body.String(), "csrf_token")
	if values == nil {
		values = make(url.Values)
	}
	values.Set("csrf_token", token)
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, request)
	return response
}

func hiddenValue(t *testing.T, body, name string) string {
	t.Helper()
	expression := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`)
	match := expression.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("hidden %s missing from %s", name, body)
	}
	return match[1]
}

func namedCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %s missing", name)
	return nil
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
