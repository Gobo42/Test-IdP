package examples

import (
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"testidp/internal/sps"
)

func TestAdministrationScreenshotAssetsAreReadablePNGs(t *testing.T) {
	paths := []string{
		"docs/images/admin/dashboard.png",
		"docs/images/admin/users.png",
		"docs/images/admin/user-add.png",
		"docs/images/admin/groups.png",
		"docs/images/admin/service-providers.png",
		"docs/images/admin/service-provider-edit.png",
		"docs/images/admin/signing-certificates.png",
		"docs/images/admin/metadata.png",
		"docs/images/admin/storage.png",
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			file, err := os.Open(filepath.Join("..", filepath.FromSlash(path)))
			if err != nil {
				t.Fatal(err)
			}
			config, decodeErr := png.DecodeConfig(file)
			closeErr := file.Close()
			if decodeErr != nil || closeErr != nil {
				t.Fatalf("decode=%v close=%v", decodeErr, closeErr)
			}
			if config.Width < 1000 || config.Height < 1000 {
				t.Fatalf(
					"dimensions=%dx%d, want full-resolution screenshot",
					config.Width, config.Height,
				)
			}
		})
	}
}

func readOperatorDoc(t *testing.T, relative string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(relative)))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func requireDocContains(t *testing.T, body string, values ...string) {
	t.Helper()
	for _, value := range values {
		if !strings.Contains(body, value) {
			t.Errorf("documentation is missing %q", value)
		}
	}
}

func operatorDocumentationPaths() []string {
	return []string{
		"README.md",
		"docs/README.md",
		"docs/installation.md",
		"docs/configuration.md",
		"docs/administration.md",
		"docs/saml.md",
		"docs/operations.md",
		"docs/troubleshooting.md",
		"docs/compatibility.md",
		"examples/README.md",
	}
}

func TestPerUserSystemdAndInstallationContract(t *testing.T) {
	unit := readOperatorDoc(t, "examples/systemd/testidp.service")
	requireDocContains(t, unit,
		"Type=simple",
		"WorkingDirectory=%h/testidp",
		"ExecStartPre=/usr/bin/mkdir -p %h/testidp/data/logs",
		"ExecStart=%h/testidp/testidp -config %h/testidp/config.toml",
		"Restart=on-failure",
		"RestartSec=2s",
		"TimeoutStopSec=15s",
		"UMask=0077",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"ReadWritePaths=%h/testidp",
		"WantedBy=default.target",
	)
	for _, forbidden := range []string{"User=", "Group=", "WantedBy=multi-user.target"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("per-user unit contains forbidden directive %q", forbidden)
		}
	}

	readme := readOperatorDoc(t, "README.md")
	requireDocContains(t, readme,
		"## Quick start: binary release",
		"https://github.com/Gobo42/Test-IdP/releases",
		`testidp-${version}.tar.gz`,
		`test -e config.toml || cp config.toml.example config.toml`,
		"./testidp -version",
		"## Build from source",
		"go build -o testidp ./cmd/testidp",
	)

	installation := readOperatorDoc(t, "docs/installation.md")
	requireDocContains(t, installation,
		"Linux AMD64",
		"Go is not required",
		"Go 1.26",
		"https://github.com/Gobo42/Test-IdP/releases",
		`install -m 700 ./testidp "$HOME/testidp/testidp"`,
		`if ! test -e "$HOME/testidp/config.toml"; then`,
		"./testidp -version",
		"~/testidp",
		"Foreground",
		"Per-user systemd",
		"loginctl enable-linger",
		"Upgrade",
		"Uninstall",
		"preserve",
	)
}

func TestSystemdExampleSyntaxWhenAvailable(t *testing.T) {
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	home := t.TempDir()
	root := filepath.Join(home, "testidp")
	if err := os.MkdirAll(filepath.Join(root, "data", "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "testidp"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte("port = 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unit, err := filepath.Abs(filepath.Join("systemd", "testidp.service"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(analyzer, "--user", "--man=no", "verify", unit)
	command.Env = append(os.Environ(), "HOME="+home)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("systemd unit verification: %v\n%s", err, output)
	}
}

func TestConfigurationGuideReflectsRuntimeConfiguration(t *testing.T) {
	body := readOperatorDoc(t, "docs/configuration.md")
	requireDocContains(t, body,
		"port",
		"1 through 65535",
		"listen_address",
		"127.0.0.1",
		"0.0.0.0",
		"public_base_url",
		"http://localhost:<port>",
		"login_field",
		"nameIdentifier",
		"username",
		"email",
		"upn",
		"exact",
		"case-sensitive",
		"file order",
		"HTTP",
		"data/",
		"beside",
		"restart",
		"Admin",
	)
}

func TestAdministrationGuideReflectsCurrentScreens(t *testing.T) {
	body := readOperatorDoc(t, "docs/administration.md")
	requireDocContains(t, body,
		"no authentication",
		"Dashboard",
		"since restart",
		"success",
		"failure",
		"ten",
		"in memory",
		"Name Identifier",
		"Username",
		"Display Name",
		"Email",
		"UPN",
		"Group",
		"login field",
		"first",
		"Add group row",
		"Save groups",
		"Add claim row",
		"Save claims",
		"reorder",
		"preserve",
		"Send",
		"Name",
		"Claim",
		"Format",
		"Description",
		"derived",
		"Canonicalization",
		"Exclusive C14N 1.0",
		"Inclusive C14N 1.1",
		"Inclusive C14N 1.0",
		"Archive and regenerate",
		"Restore",
		"Reload",
		"debug.log",
		"auth.log",
		"WebSocket",
	)
}

func TestSAMLGuideReflectsProductionDefaults(t *testing.T) {
	body := readOperatorDoc(t, "docs/saml.md")
	requireDocContains(t, body,
		"/saml/metadata",
		"/saml/sso",
		sps.HTTPRedirectBinding,
		sps.HTTPPostBinding,
		"SP-initiated",
		"HTTP-POST",
		"Entity ID",
		"ACS",
		"Destination",
		"RelayState",
		"ForceAuthn",
		"NameID",
		"assertion",
		"response",
		"both",
		"Canonicalization",
		"Exclusive C14N 1.0",
		"Inclusive C14N 1.1",
		"Inclusive C14N 1.0",
		"attached",
		"Response last",
		"pretty-print",
		"Send",
		"FriendlyName",
		"ten seconds",
	)
	for _, mapping := range sps.StandardAttributeMappings(true) {
		requireDocContains(t, body, mapping.Name, mapping.Claim, mapping.Format)
	}
}

func TestOperationsAndTroubleshootingGuidesCoverRuntimeBehavior(t *testing.T) {
	operations := readOperatorDoc(t, "docs/operations.md")
	requireDocContains(t, operations,
		"SIGTERM",
		"ten seconds",
		"Reload",
		"restart",
		"0700",
		"0600",
		"while stopped",
		"Archive and regenerate",
		"data/logs/debug.log",
		"data/logs/auth.log",
		"append-only",
		"disk",
		"reset",
		"nginx",
		"WebSocket",
	)

	troubleshooting := readOperatorDoc(t, "docs/troubleshooting.md")
	requireDocContains(t, troubleshooting,
		"journalctl --user-unit testidp.service",
		"debug.log",
		"auth.log",
		"cannot start",
		"cannot connect",
		"public_base_url",
		"invalid user",
		"disabled SP",
		"unknown Entity ID",
		"ACS",
		"Destination",
		"signed AuthnRequest",
		"canonicalization",
		"pretty-print",
		"WebSocket",
		"session",
		"certificate",
		"disk",
	)
}

func TestOperatorDocumentationIsIndependentOfDevelopmentSpecs(t *testing.T) {
	for _, path := range operatorDocumentationPaths() {
		body := readOperatorDoc(t, path)
		for _, forbidden := range []string{
			"docs/superpowers/specs",
			"docs/superpowers/plans",
			"superpowers/specs",
			"superpowers/plans",
		} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s depends on development-only path %q", path, forbidden)
			}
		}
	}
	root := readOperatorDoc(t, "README.md")
	requireDocContains(t, root,
		"docs/README.md",
		"Canonicalization",
		"Exclusive C14N 1.0",
		"Assertion",
		"attached",
		"Response last",
	)
}

var markdownLinkPattern = regexp.MustCompile(`\[[^\]]+\]\(([^)]+)\)`)

func TestOperatorDocumentationLocalLinksResolve(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, relative := range operatorDocumentationPaths() {
		body := readOperatorDoc(t, relative)
		for _, match := range markdownLinkPattern.FindAllStringSubmatch(body, -1) {
			target := strings.TrimSpace(match[1])
			if target == "" || strings.HasPrefix(target, "#") ||
				strings.HasPrefix(target, "http://") ||
				strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "mailto:") {
				continue
			}
			target = strings.SplitN(target, "#", 2)[0]
			resolved := filepath.Clean(filepath.Join(root, filepath.Dir(relative), filepath.FromSlash(target)))
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s link %q resolves to %s: %v", relative, match[1], resolved, err)
			}
		}
	}
}
