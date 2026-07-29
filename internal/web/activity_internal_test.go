package web

import (
	"errors"
	"testing"
)

func TestSAMLFailureCategory(t *testing.T) {
	tests := []struct {
		input, expected string
	}{
		{`unknown service provider "x"`, "unknown issuer"},
		{`destination "x" does not match "y"`, "invalid destination"},
		{`ACS is not registered`, "unregistered ACS"},
		{`signature does not match`, "signature failure"},
		{`request ID has already been used`, "replayed or stale request"},
		{`sign response: failed`, "response construction failure"},
		{`configured NameID source "email" is empty`, "response construction failure"},
		{`parse AuthnRequest XML`, "malformed request"},
	}
	for _, test := range tests {
		if got := samlFailureCategory(errors.New(test.input)); got != test.expected {
			t.Errorf("%q: got %q want %q", test.input, got, test.expected)
		}
	}
}
