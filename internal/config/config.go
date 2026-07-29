package config

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	pathpkg "path"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	LoginNameIdentifier = "nameIdentifier"
	LoginUsername       = "username"
	LoginEmail          = "email"
	LoginUPN            = "upn"
)

// Config contains the process configuration after defaults and validation.
type Config struct {
	Port          int
	ListenAddress string
	PublicBaseURL *url.URL
	LoginField    string
}

type fileConfig struct {
	Port          int     `toml:"port"`
	ListenAddress string  `toml:"listen_address"`
	PublicBaseURL string  `toml:"public_base_url"`
	LoginField    *string `toml:"login_field"`
}

// Load reads and validates a TOML configuration file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}

	var raw fileConfig
	if err := toml.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if raw.Port < 1 || raw.Port > 65535 {
		return Config{}, fmt.Errorf("port must be between 1 and 65535")
	}
	listenAddress := strings.TrimSpace(raw.ListenAddress)
	if listenAddress == "" {
		listenAddress = "127.0.0.1"
	}
	if listenAddress != "localhost" && net.ParseIP(listenAddress) == nil {
		return Config{}, fmt.Errorf("listen_address must be an IP address or localhost")
	}

	base := raw.PublicBaseURL
	if base == "" {
		base = fmt.Sprintf("http://localhost:%d", raw.Port)
	}
	parsed, err := url.Parse(base)
	if err != nil ||
		parsed.Scheme != "http" ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return Config{}, fmt.Errorf("public_base_url must be an absolute HTTP URL")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	if parsed.RawPath != "" || !validPublicBasePath(parsed.Path) {
		return Config{}, fmt.Errorf(
			"public_base_url path must be clean, use URL-unreserved characters, and not start with /admin",
		)
	}
	parsed.RawPath = ""

	loginField := LoginUsername
	if raw.LoginField != nil {
		loginField = *raw.LoginField
	}
	if !ValidLoginField(loginField) {
		return Config{}, fmt.Errorf("invalid login_field %q", loginField)
	}

	return Config{
		Port: raw.Port, ListenAddress: listenAddress, PublicBaseURL: parsed,
		LoginField: loginField,
	}, nil
}

func validPublicBasePath(value string) bool {
	if value == "" {
		return true
	}
	if pathpkg.Clean(value) != value ||
		value == "/admin" ||
		strings.HasPrefix(value, "/admin/") {
		return false
	}
	for _, character := range value {
		if character == '/' ||
			character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			strings.ContainsRune("-._~", character) {
			continue
		}
		return false
	}
	return true
}

// ValidLoginField reports whether value names one supported login field.
func ValidLoginField(value string) bool {
	switch value {
	case LoginNameIdentifier, LoginUsername, LoginEmail, LoginUPN:
		return true
	default:
		return false
	}
}

func encode(writer io.Writer, value Config) error {
	loginField := value.LoginField
	raw := fileConfig{
		Port:          value.Port,
		ListenAddress: value.ListenAddress,
		PublicBaseURL: value.PublicBaseURL.String(),
		LoginField:    &loginField,
	}
	data, err := toml.Marshal(raw)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
