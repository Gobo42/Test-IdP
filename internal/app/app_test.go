package app_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"testidp/internal/app"
	"testidp/internal/storage"
)

func TestNewWritesStartupDiagnostics(t *testing.T) {
	configPath := writeConfig(t, "port = 8080\n")
	application, err := app.New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Close() })
	debug := readFile(t, application.Layout().DebugLog)
	for _, want := range []string{
		"startup configuration loaded",
		"storage initialized",
		"IdP certificate",
		"users loaded",
		"service providers loaded",
	} {
		if !strings.Contains(debug, want) {
			t.Fatalf("missing %q in %s", want, debug)
		}
	}
}

func TestNewReportsMismatchedActiveKeyToDebugAndStderr(t *testing.T) {
	configPath := writeConfig(t, "port = 8080\n")
	layout := storage.NewLayout(configPath)
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.ActiveCertificate(), []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := captureStderr(t, func() {
		if _, err := app.New(configPath); err == nil {
			t.Fatal("expected startup error")
		}
	})
	if !strings.Contains(stderr, "active IdP certificate") {
		t.Fatalf("stderr=%s", stderr)
	}
	if debug := readFile(t, layout.DebugLog); !strings.Contains(debug, "active IdP certificate") {
		t.Fatalf("debug=%s", debug)
	}
}

func TestNewRejectsReservedAdminPublicBasePathBeforeRouteConstruction(t *testing.T) {
	configPath := writeConfig(t,
		"port = 8080\npublic_base_url = \"http://idp.example.test/admin\"\n",
	)
	application, err := app.New(configPath)
	if err == nil {
		_ = application.Close()
		t.Fatal("reserved /admin public base path was accepted")
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func captureStderr(t *testing.T, action func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = writer
	action()
	_ = writer.Close()
	os.Stderr = previous
	body, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
