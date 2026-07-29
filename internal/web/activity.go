package web

import "strings"

func samlFailureCategory(err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "unknown service provider"), strings.Contains(message, "issuer is required"):
		return "unknown issuer"
	case strings.Contains(message, "destination"):
		return "invalid destination"
	case strings.Contains(message, "acs"):
		return "unregistered ACS"
	case strings.Contains(message, "signature"), strings.Contains(message, "signing certificate"):
		return "signature failure"
	case strings.Contains(message, "already been used"), strings.Contains(message, "issue instant"):
		return "replayed or stale request"
	case strings.Contains(message, "build"), strings.Contains(message, "sign response"),
		strings.Contains(message, "sign assertion"), strings.Contains(message, "configured nameid source"):
		return "response construction failure"
	default:
		return "malformed request"
	}
}
