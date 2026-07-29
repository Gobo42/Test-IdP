package users_test

import (
	"strings"
	"testing"

	"testidp/internal/users"
)

func TestNewSnapshotRejectsDuplicateNameIdentifiers(t *testing.T) {
	_, err := users.NewSnapshot(nil, nil, []users.User{
		{NameIdentifier: "shared-id", Username: "alice", Password: "a", UPN: "alice@example.test"},
		{NameIdentifier: "shared-id", Username: "bob", Password: "b", UPN: "bob@example.test"},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate name identifier") {
		t.Fatalf("error=%v", err)
	}
}
