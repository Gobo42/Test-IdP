package examples

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"testidp/internal/config"
	"testidp/internal/sps"
	"testidp/internal/storage"
	"testidp/internal/users"
)

func TestConfigurationExamplesMatchProductionFormats(t *testing.T) {
	root := filepath.Clean("..")
	template, err := config.Load(filepath.Join(root, "config.toml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if template.Port != 8080 || template.ListenAddress != "127.0.0.1" ||
		template.LoginField != "username" {
		t.Fatalf("template config=%#v", template)
	}

	variants := []struct {
		name, listenAddress, publicBaseURL string
	}{
		{"local", "127.0.0.1", "http://localhost:8080"},
		{"isolated-network", "0.0.0.0", "http://test-idp.example:8080"},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			directory := filepath.Join(root, "examples", variant.name)
			loaded, err := config.Load(filepath.Join(directory, "config.toml"))
			if err != nil {
				t.Fatal(err)
			}
			if loaded.ListenAddress != variant.listenAddress ||
				loaded.PublicBaseURL.String() != variant.publicBaseURL ||
				loaded.LoginField != "username" {
				t.Fatalf("config=%#v", loaded)
			}

			userFile, err := os.Open(filepath.Join(directory, "data", "users.txt"))
			if err != nil {
				t.Fatal(err)
			}
			snapshot, diagnostics, parseErr := users.Parse(userFile)
			closeErr := userFile.Close()
			if parseErr != nil || closeErr != nil || len(diagnostics) != 0 {
				t.Fatalf("users parse=%v close=%v diagnostics=%#v", parseErr, closeErr, diagnostics)
			}
			if !reflect.DeepEqual(snapshot.UserOrder, []string{"alice", "bob"}) {
				t.Fatalf("user order=%#v", snapshot.UserOrder)
			}
			for _, username := range snapshot.UserOrder {
				user := snapshot.Users[username]
				if strings.TrimSpace(user.NameIdentifier) == "" || strings.TrimSpace(user.UPN) == "" {
					t.Fatalf("user %q lacks mandatory identity fields: %#v", username, user)
				}
			}
			knownClaims := make(map[string]struct{}, len(snapshot.ClaimOrder))
			for _, claim := range snapshot.ClaimOrder {
				knownClaims[claim] = struct{}{}
			}

			definition, err := os.ReadFile(filepath.Join(
				directory, "data", "service-providers", "example-sp.toml",
			))
			if err != nil {
				t.Fatal(err)
			}
			sp, err := sps.ParseDefinition(definition)
			if err != nil {
				t.Fatal(err)
			}
			if err := sps.ValidateForWrite(sp, knownClaims); err != nil {
				t.Fatal(err)
			}
			derived, err := sps.SlugFromName(sp.Name)
			if err != nil || sp.Slug != derived {
				t.Fatalf(
					"example Name/Slug mismatch: Name=%q Slug=%q derived=%q error=%v",
					sp.Name, sp.Slug, derived, err,
				)
			}
			if strings.Contains(string(definition), "released_attributes") {
				t.Fatal("canonical example contains legacy released_attributes")
			}
			standards := sps.StandardAttributeMappings(true)
			if len(sp.AttributeMappings) != len(standards)+len(snapshot.ClaimOrder) ||
				!reflect.DeepEqual(sp.AttributeMappings[:len(standards)], standards) {
				t.Fatalf("standard mappings=%#v", sp.AttributeMappings)
			}
			wantCustom := []sps.AttributeMapping{
				{
					Name: "claim:department", Claim: "department",
					Format: sps.BasicAttributeNameFormat, Enabled: true,
				},
				{Name: "claim:manager", Enabled: false},
			}
			if !reflect.DeepEqual(sp.AttributeMappings[len(standards):], wantCustom) {
				t.Fatalf("custom mappings=%#v", sp.AttributeMappings[len(standards):])
			}

			layout := storage.NewLayout(filepath.Join(directory, "config.toml"))
			for _, path := range []string{layout.ActiveCertificate(), layout.ActiveKey()} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s must be absent before first start: %v", path, err)
				}
			}
		})
	}
}

func TestNginxExampleSupportsHTTPAndWebSockets(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("nginx", "testidp.conf"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(body)
	required := []string{
		"map $http_upgrade $connection_upgrade",
		"listen 80;",
		"server_name test-idp.example;",
		"proxy_pass http://127.0.0.1:8080;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $http_host;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $connection_upgrade;",
		"proxy_read_timeout 1h;",
	}
	for _, directive := range required {
		if !strings.Contains(config, directive) {
			t.Errorf("nginx example is missing %q", directive)
		}
	}
}

func TestNginxHTTPSExampleTerminatesTLSAndSupportsWebSockets(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("nginx", "testidp-https.conf"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(body)
	required := []string{
		"map $http_upgrade $connection_upgrade",
		"listen 80;",
		"return 301 https://test-idp.example$request_uri;",
		"listen 443 ssl;",
		"ssl_certificate /path/to/fullchain.pem;",
		"ssl_certificate_key /path/to/privkey.pem;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"proxy_pass http://127.0.0.1:8080;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $host;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		"proxy_set_header X-Forwarded-Proto https;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $connection_upgrade;",
		"proxy_read_timeout 1h;",
	}
	for _, directive := range required {
		if !strings.Contains(config, directive) {
			t.Errorf("nginx HTTPS example is missing %q", directive)
		}
	}
}

func TestNginxExampleSyntaxWhenAvailable(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	example, err := filepath.Abs(filepath.Join("nginx", "testidp.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(example); err != nil {
		t.Fatal(err)
	}
	wrapper := "pid nginx.pid;\nerror_log stderr;\nevents {}\nhttp {\n" +
		"    include " + example + ";\n}\n"
	directory := t.TempDir()
	path := filepath.Join(directory, "nginx.conf")
	if err := os.WriteFile(path, []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(nginx, "-t", "-p", directory+string(os.PathSeparator), "-c", path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("nginx syntax check: %v\n%s", err, output)
	}
}

func writeNginxTestCertificate(t *testing.T, directory string) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-idp.example"},
		DNSNames:     []string{"test-idp.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(
		rand.Reader, template, template, &privateKey.PublicKey, privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificateDER,
	})
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	if certificatePEM == nil || keyPEM == nil {
		t.Fatal("PEM encoding returned nil")
	}
	certificatePath := filepath.Join(directory, "certificate.pem")
	keyPath := filepath.Join(directory, "private-key.pem")
	if err := os.WriteFile(certificatePath, certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}

func TestNginxHTTPSExampleSyntaxWhenAvailable(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	body, err := os.ReadFile(filepath.Join("nginx", "testidp-https.conf"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath, keyPath := writeNginxTestCertificate(t, directory)
	config := strings.ReplaceAll(
		string(body), "/path/to/fullchain.pem", certificatePath,
	)
	config = strings.ReplaceAll(config, "/path/to/privkey.pem", keyPath)
	wrapper := "pid nginx.pid;\nerror_log stderr;\nevents {}\nhttp {\n" +
		config + "\n}\n"
	configPath := filepath.Join(directory, "nginx.conf")
	if err := os.WriteFile(configPath, []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(
		nginx, "-t", "-p", directory+string(os.PathSeparator), "-c", configPath,
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("nginx HTTPS syntax check: %v\n%s", err, output)
	}
}
