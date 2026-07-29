package sps

import (
	"fmt"
	"strings"
)

// SlugFromName returns the canonical filesystem-safe identifier for Name.
func SlugFromName(name string) (string, error) {
	var slug strings.Builder
	separator := false
	for _, value := range strings.TrimSpace(name) {
		switch {
		case value >= 'A' && value <= 'Z':
			if separator && slug.Len() > 0 {
				slug.WriteByte('-')
			}
			separator = false
			slug.WriteByte(byte(value + ('a' - 'A')))
		case value >= 'a' && value <= 'z', value >= '0' && value <= '9':
			if separator && slug.Len() > 0 {
				slug.WriteByte('-')
			}
			separator = false
			slug.WriteRune(value)
		default:
			separator = slug.Len() > 0
		}
	}
	if slug.Len() == 0 {
		return "", fmt.Errorf("Name must contain an ASCII letter or number")
	}
	return slug.String(), nil
}
