package config_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"testidp/internal/config"
)

func TestStoreUpdateLoginFieldWritesBeforePublishing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := "port = 8080\nlisten_address = \"0.0.0.0\"\npublic_base_url = \"http://idp.example.test/base\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLoginField(config.LoginUPN); err != nil {
		t.Fatal(err)
	}

	runtime := store.Snapshot()
	disk, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]config.Config{"runtime": runtime, "disk": disk} {
		if got.LoginField != config.LoginUPN ||
			got.Port != 8080 ||
			got.ListenAddress != "0.0.0.0" ||
			got.PublicBaseURL.String() != "http://idp.example.test/base" {
			t.Fatalf("%s config=%#v", name, got)
		}
	}
}

func TestStoreFailedUpdateLeavesRuntimeSnapshotUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("port = 8080\nlogin_field = \"email\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	malformed := []byte("this is not valid = [toml\n")
	if err := os.WriteFile(path, malformed, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateLoginField(config.LoginUPN); err == nil {
		t.Fatal("update succeeded with malformed current config")
	}
	after := store.Snapshot()
	if after.LoginField != before.LoginField ||
		after.Port != before.Port ||
		after.ListenAddress != before.ListenAddress ||
		after.PublicBaseURL.String() != before.PublicBaseURL.String() {
		t.Fatalf("runtime changed after failure: before=%#v after=%#v", before, after)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(malformed) {
		t.Fatalf("failed update replaced disk config: %q", got)
	}
}

func TestStoreSnapshotsAreDeepCopiesAndSafeDuringUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("port = 8080\npublic_base_url = \"http://idp.example.test\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	copy := store.Snapshot()
	copy.PublicBaseURL.Host = "mutated.invalid"
	if got := store.Snapshot().PublicBaseURL.Host; got != "idp.example.test" {
		t.Fatalf("snapshot URL was mutable: %q", got)
	}

	var wait sync.WaitGroup
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for range 100 {
				if store.Snapshot().Port != 8080 {
					t.Error("reader observed invalid config")
					return
				}
			}
		}()
	}
	if err := store.UpdateLoginField(config.LoginNameIdentifier); err != nil {
		t.Fatal(err)
	}
	wait.Wait()
}
