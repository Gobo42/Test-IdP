package users_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"testidp/internal/users"
)

func TestPersistentNameIDLifecycleAndReset(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "users.txt")
	registryPath := filepath.Join(root, "persistent-nameids.toml")
	transactionPath := filepath.Join(root, ".persistent-nameid-transaction.toml")
	if err := os.WriteFile(path, []byte(`[claims]
[groups]
[users]
alice-id | alice | secret | Alice | alice@example.test | alice@upn.test | | demo
`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := users.Open(path, registryPath, transactionPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(registryPath); err != nil {
		t.Fatalf("registry was not seeded: %v", err)
	}

	changed, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-new",
		Username:       "alice",
		Password:       "secret",
		UPN:            "alice@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(changed); err != nil {
		t.Fatal(err)
	}
	reuse, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-id",
		Username:       "bob",
		Password:       "secret",
		UPN:            "bob@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(reuse); err == nil ||
		!strings.Contains(err.Error(), "retired") {
		t.Fatalf("retired identifier reuse error=%v", err)
	}
	if cleared, err := store.ClearRetiredNameIDs(); err != nil || cleared != 1 {
		t.Fatalf("cleared=%d error=%v", cleared, err)
	}
	if err := store.Replace(reuse); err != nil {
		t.Fatalf("identifier was not reusable after reset: %v", err)
	}
}

func TestPersistentNameIDUsernameRenameTransfersOwnership(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "users.txt")
	registryPath := filepath.Join(root, "persistent-nameids.toml")
	transactionPath := filepath.Join(root, ".persistent-nameid-transaction.toml")
	if err := os.WriteFile(path, []byte(`[claims]
[groups]
[users]
person-id | old-name | secret | Person | p@example.test | p@upn.test | | demo
`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := users.Open(path, registryPath, transactionPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "person-id",
		Username:       "new-name",
		Password:       "secret",
		UPN:            "p@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(renamed); err != nil {
		t.Fatal(err)
	}
	reopened, err := users.Open(path, registryPath, transactionPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := reopened.Snapshot().Users["new-name"]; !exists {
		t.Fatalf("renamed owner not persisted: %#v", reopened.Snapshot().Users)
	}
}

func TestExternalRetiredNameIDReuseIsSkippedOnReload(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "users.txt")
	registryPath := filepath.Join(root, "persistent-nameids.toml")
	transactionPath := filepath.Join(root, ".persistent-nameid-transaction.toml")
	if err := os.WriteFile(path, []byte(`[claims]
[groups]
[users]
alice-id | alice | secret | Alice | alice@example.test | alice@upn.test | | demo
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var diagnostics []users.Diagnostic
	store, err := users.Open(path, registryPath, transactionPath, func(d users.Diagnostic) {
		diagnostics = append(diagnostics, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-new", Username: "alice", Password: "secret", UPN: "alice@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(changed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`[claims]
[groups]
[users]
alice-id | intruder | secret | Intruder | i@example.test | i@upn.test | | demo
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reload(); err == nil {
		t.Fatal("reload with no usable identities succeeded")
	}
	if len(diagnostics) == 0 ||
		diagnostics[len(diagnostics)-1].Section != "persistent-nameids" {
		t.Fatalf("registry conflict was not diagnosed: %#v", diagnostics)
	}
	if _, exists := store.Snapshot().Users["alice"]; !exists {
		t.Fatalf("failed reload replaced prior snapshot: %#v", store.Snapshot().Users)
	}
}

const validUsers = `[claims]
department | note
[groups]
admins | note
[users]
alice | secret | Alice Example | alice@example.test | admins | Engineering | demo
`

func TestOpenCreatesCanonicalEmptyFileWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.txt")
	store, err := openUsers(path, func(users.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Snapshot().Users) != 0 {
		t.Fatalf("users = %#v", store.Snapshot().Users)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{[]byte("[claims]"), []byte("[groups]"), []byte("[users]")} {
		if !bytes.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func TestReloadSwapsOnlyAfterUsableParse(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	store, err := openUsers(path, func(users.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	if err := os.WriteFile(path, []byte("[users]\nbroken\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Reload(); err == nil {
		t.Fatal("expected unusable reload error")
	}
	if store.Snapshot() != before {
		t.Fatal("failed reload replaced snapshot")
	}
}

func TestReloadReportsBadRecordsAndKeepsValidOnes(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	var reported []users.Diagnostic
	store, err := openUsers(path, func(d users.Diagnostic) {
		reported = append(reported, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	body := `[claims]
department | note
[groups]
admins | note
[users]
broken
bob | pass | Bob Example | bob@example.test | admins | Sales | valid
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	diagnostics, err := store.Reload()
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 1 || len(reported) != 1 {
		t.Fatalf("diagnostics=%#v reported=%#v", diagnostics, reported)
	}
	if _, exists := store.Snapshot().Users["bob"]; !exists {
		t.Fatalf("valid user not loaded: %#v", store.Snapshot().Users)
	}
}

func TestReplaceValidatesBeforeWriting(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	store, err := openUsers(path, func(users.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	invalid := &users.Snapshot{
		Users: map[string]users.User{
			"": {Username: "", Password: "secret"},
		},
		UserOrder: []string{""},
	}

	if err := store.Replace(invalid); err == nil {
		t.Fatal("expected validation error")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid replacement modified file")
	}
}

func TestAuthenticateUsesCurrentSnapshot(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	store, err := openUsers(path, func(users.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	if user, ok := store.Authenticate("alice", "secret", "username"); !ok || user.DisplayName != "Alice Example" {
		t.Fatalf("user=%#v ok=%v", user, ok)
	}
	if _, ok := store.Authenticate("alice", "wrong", "username"); ok {
		t.Fatal("wrong password authenticated")
	}
	if _, ok := store.Authenticate("missing", "secret", "username"); ok {
		t.Fatal("missing user authenticated")
	}
}

func TestReplaceReopenAndAuthenticatePreservesExactPassword(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	store, err := openUsers(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-id",
		Username:       "alice",
		Password:       " secret ",
		UPN:            "alice@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(next); err != nil {
		t.Fatal(err)
	}

	reopened, err := openUsers(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Authenticate(
		"alice", " secret ", "username",
	); !ok {
		t.Fatal("exact password did not authenticate after reopen")
	}
	if _, ok := reopened.Authenticate("alice", "secret", "username"); ok {
		t.Fatal("trimmed password authenticated after reopen")
	}
}

func TestAuthenticateUsesSelectedFieldAndFirstUserOrder(t *testing.T) {
	path := writeUsersFile(t, `[claims]
[groups]
[users]
id-b | bravo | first | Bravo | bravo@example.test | same@upn.test | | first
id-a | alpha | second | Alpha | alpha@example.test | same@upn.test | | second
`)
	store, err := openUsers(path, nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, identifier, password, field, username string
		ok                                          bool
	}{
		{name: "name identifier", identifier: "id-b", password: "first", field: "nameIdentifier", username: "bravo", ok: true},
		{name: "username", identifier: "bravo", password: "first", field: "username", username: "bravo", ok: true},
		{name: "email", identifier: "bravo@example.test", password: "first", field: "email", username: "bravo", ok: true},
		{name: "upn first match", identifier: "same@upn.test", password: "first", field: "upn", username: "bravo", ok: true},
		{name: "later duplicate cannot bypass first", identifier: "same@upn.test", password: "second", field: "upn"},
		{name: "exact case", identifier: "ID-B", password: "first", field: "nameIdentifier"},
		{name: "leading whitespace is not trimmed", identifier: " id-b", password: "first", field: "nameIdentifier"},
		{name: "trailing whitespace is not trimmed", identifier: "bravo ", password: "first", field: "username"},
		{name: "blank identifier", identifier: "", password: "first", field: "email"},
		{name: "unknown field", identifier: "bravo", password: "first", field: "displayName"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			user, ok := store.Authenticate(test.identifier, test.password, test.field)
			if ok != test.ok {
				t.Fatalf("user=%#v ok=%v want=%v", user, ok, test.ok)
			}
			if test.ok && user.Username != test.username {
				t.Fatalf("username=%q want=%q", user.Username, test.username)
			}
		})
	}
}

func TestValidateSnapshotRejectsInvalidUserOrder(t *testing.T) {
	base, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-id", Username: "alice", Password: "secret", UPN: "alice@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		order []string
	}{
		{name: "missing", order: nil},
		{name: "duplicate", order: []string{"alice", "alice"}},
		{name: "unknown", order: []string{"bob"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := users.CloneSnapshot(base)
			candidate.UserOrder = test.order
			if err := users.ValidateSnapshot(candidate); err == nil {
				t.Fatal("invalid order passed validation")
			}
		})
	}
}

func TestNewSnapshotRejectsWhitespaceOnlyPassword(t *testing.T) {
	_, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "alice-id",
		Username:       "alice",
		Password:       "   ",
		UPN:            "alice@upn.test",
	}})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("error=%v", err)
	}
}

func TestSnapshotSupportsConcurrentReadersDuringReplace(t *testing.T) {
	path := writeUsersFile(t, validUsers)
	store, err := openUsers(path, func(users.Diagnostic) {})
	if err != nil {
		t.Fatal(err)
	}
	next, err := users.NewSnapshot(nil, nil, []users.User{{
		NameIdentifier: "bob-id", Username: "bob", Password: "pass", DisplayName: "Bob", UPN: "bob@upn.test",
	}})
	if err != nil {
		t.Fatal(err)
	}

	var wait sync.WaitGroup
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for range 100 {
				_ = store.Snapshot()
			}
		}()
	}
	if err := store.Replace(next); err != nil {
		t.Fatal(err)
	}
	wait.Wait()
}

func writeUsersFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.txt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openUsers(path string, report func(users.Diagnostic)) (*users.Store, error) {
	root := filepath.Dir(path)
	return users.Open(
		path,
		filepath.Join(root, "persistent-nameids.toml"),
		filepath.Join(root, ".persistent-nameid-transaction.toml"),
		report,
	)
}
