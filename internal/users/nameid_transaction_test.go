package users

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestRecoverNameIDTransactionRollsForwardExactPrivatePayloads(t *testing.T) {
	root := t.TempDir()
	usersPath := filepath.Join(root, "users.txt")
	registryPath := filepath.Join(root, "persistent-nameids.toml")
	transactionPath := filepath.Join(root, ".persistent-nameid-transaction.toml")
	usersBody := []byte("complete users payload\n")
	registryBody := []byte("complete registry payload\n")
	transactionBody, err := toml.Marshal(nameIDTransaction{
		Version:  nameIDTransactionVersion,
		Users:    base64.StdEncoding.EncodeToString(usersBody),
		Registry: base64.StdEncoding.EncodeToString(registryBody),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(transactionPath, transactionBody); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(registryPath, []byte("partial registry")); err != nil {
		t.Fatal(err)
	}

	if err := recoverNameIDTransaction(
		usersPath, registryPath, transactionPath,
	); err != nil {
		t.Fatal(err)
	}
	assertFileBytes(t, usersPath, usersBody)
	assertFileBytes(t, registryPath, registryBody)
	if _, err := os.Stat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("transaction still exists: %v", err)
	}
	for _, path := range []string{usersPath, registryPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o want 600", path, info.Mode().Perm())
		}
	}
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s=%q want %q", path, got, want)
	}
}
