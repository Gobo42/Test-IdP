package sps

import (
	"fmt"
	"io"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// ParseDefinition decodes one SP TOML definition.
func ParseDefinition(data []byte) (*ServiceProvider, error) {
	var presence struct {
		CanonicalizationMethod *string `toml:"canonicalization_method"`
	}
	if err := toml.Unmarshal(data, &presence); err != nil {
		return nil, fmt.Errorf("parse service provider: %w", err)
	}
	if presence.CanonicalizationMethod != nil &&
		strings.TrimSpace(*presence.CanonicalizationMethod) == "" {
		return nil, fmt.Errorf("parse service provider: canonicalization method cannot be empty")
	}
	var sp ServiceProvider
	if err := toml.Unmarshal(data, &sp); err != nil {
		return nil, fmt.Errorf("parse service provider: %w", err)
	}
	NormalizeCanonicalizationMethod(&sp)
	return &sp, nil
}

// WriteDefinition writes one canonical SP TOML definition.
func WriteDefinition(writer io.Writer, sp *ServiceProvider) error {
	canonical := *sp
	canonical.ACS = append([]ACSEndpoint(nil), sp.ACS...)
	canonical.AttributeMappings = append([]AttributeMapping(nil), sp.AttributeMappings...)
	canonical.ReleasedAttributes = append([]string(nil), sp.ReleasedAttributes...)
	canonical.CertificateFiles = append([]string(nil), sp.CertificateFiles...)
	NormalizeCanonicalizationMethod(&canonical)
	NormalizeAttributeMappings(&canonical)
	data, err := toml.Marshal(&canonical)
	if err != nil {
		return fmt.Errorf("encode service provider: %w", err)
	}
	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("write service provider: %w", err)
	}
	return nil
}
