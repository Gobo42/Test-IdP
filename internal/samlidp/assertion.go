package samlidp

import (
	"fmt"

	"testidp/internal/sps"
	"testidp/internal/users"
)

// Attribute is one exact outgoing assertion attribute.
type Attribute struct {
	FriendlyName string
	Name         string
	NameFormat   string
	Values       []string
}

// Identity is the immutable source for both preview and assertion generation.
type Identity struct {
	Username     string
	Display      string
	NameID       string
	NameIDFormat string
	Attributes   []Attribute
}

// BuildIdentity applies one SP's NameID and release policy.
func BuildIdentity(snapshot *users.Snapshot, user users.User, sp *sps.ServiceProvider) (Identity, error) {
	if snapshot == nil || sp == nil {
		return Identity{}, fmt.Errorf("user snapshot and service provider are required")
	}
	identity := Identity{
		Username: user.Username, Display: user.DisplayName,
		NameIDFormat: sp.NameIDFormat,
	}
	switch sp.NameIDSource {
	case sps.AttributeNameIdentifier:
		identity.NameID = user.NameIdentifier
	case sps.AttributeUsername:
		identity.NameID = user.Username
	case sps.AttributeEmail:
		identity.NameID = user.Email
	case sps.AttributeDisplayName:
		identity.NameID = user.DisplayName
	case sps.AttributeUPN:
		identity.NameID = user.UPN
	default:
		const prefix = "claim:"
		if len(sp.NameIDSource) > len(prefix) && sp.NameIDSource[:len(prefix)] == prefix {
			identity.NameID = user.Claims[sp.NameIDSource[len(prefix):]]
		}
	}
	if identity.NameID == "" {
		return Identity{}, fmt.Errorf("configured NameID source %q is empty", sp.NameIDSource)
	}

	for _, mapping := range sp.AttributeMappings {
		if !mapping.Enabled {
			continue
		}
		var values []string
		switch mapping.Name {
		case sps.AttributeNameIdentifier:
			values = singleValue(user.NameIdentifier)
		case sps.AttributeUsername:
			values = singleValue(user.Username)
		case sps.AttributeDisplayName:
			values = singleValue(user.DisplayName)
		case sps.AttributeEmail:
			values = singleValue(user.Email)
		case sps.AttributeUPN:
			values = singleValue(user.UPN)
		case sps.AttributeGroup:
			values = snapshot.AllowedGroups(user)
		default:
			const prefix = "claim:"
			if len(mapping.Name) > len(prefix) && mapping.Name[:len(prefix)] == prefix {
				values = singleValue(user.Claims[mapping.Name[len(prefix):]])
			}
		}
		if len(values) == 0 {
			continue
		}
		identity.Attributes = append(identity.Attributes, Attribute{
			FriendlyName: mapping.Name,
			Name:         mapping.Claim,
			NameFormat:   mapping.Format,
			Values:       append([]string(nil), values...),
		})
	}
	return identity, nil
}

func singleValue(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}
