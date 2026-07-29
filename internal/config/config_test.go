package config_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"testidp/internal/config"
)

func TestLoadDefaultsPublicBaseURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("port = 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Port != 8080 || got.ListenAddress != "127.0.0.1" ||
		got.PublicBaseURL.String() != "http://localhost:8080" ||
		got.LoginField != config.LoginUsername {
		t.Fatalf("unexpected config: %#v", got)
	}
}

func TestLoginFieldDefaultsAndValidation(t *testing.T) {
	tests := []struct {
		value string
		want  string
		ok    bool
	}{
		{value: "", want: "username", ok: true},
		{value: "nameIdentifier", want: "nameIdentifier", ok: true},
		{value: "username", want: "username", ok: true},
		{value: "email", want: "email", ok: true},
		{value: "upn", want: "upn", ok: true},
		{value: "displayName"},
	}
	for _, test := range tests {
		name := test.value
		if name == "" {
			name = "omitted"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			body := "port = 8080\n"
			if test.value != "" {
				body += "login_field = " + strconv.Quote(test.value) + "\n"
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := config.Load(path)
			if (err == nil) != test.ok {
				t.Fatalf("Load error=%v want success=%v", err, test.ok)
			}
			if test.ok && got.LoginField != test.want {
				t.Fatalf("LoginField=%q want=%q", got.LoginField, test.want)
			}
		})
	}
}

func TestLoadRejectsExplicitBlankLoginField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("port = 8080\nlogin_field = \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil {
		t.Fatal("explicit blank login_field was treated as omission")
	}
}

func TestLoadAcceptsExplicitPublicBaseURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := "port = 8080\nlisten_address = \"0.0.0.0\"\npublic_base_url = \"http://idp.example.test/base/\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ListenAddress != "0.0.0.0" ||
		got.PublicBaseURL.String() != "http://idp.example.test/base" {
		t.Fatalf("public base URL = %q", got.PublicBaseURL)
	}
}

func TestLoadRejectsInvalidPortAndURL(t *testing.T) {
	tests := []string{
		"port = 0\n",
		"port = 70000\n",
		"port = 8080\npublic_base_url = \"javascript:alert(1)\"\n",
		"port = 8080\npublic_base_url = \"http://user@example.test\"\n",
		"port = 8080\npublic_base_url = \"http://example.test?query=yes\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/a/../base\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/{tenant}\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/space%20path\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/base%2Fsub\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/admin\"\n",
		"port = 8080\npublic_base_url = \"http://example.test/admin/users\"\n",
		"port = 8080\nlisten_address = \":8081\"\n",
	}
	for _, body := range tests {
		t.Run(body, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(path); err == nil {
				t.Fatalf("Load(%q) succeeded", body)
			}
		})
	}
}
