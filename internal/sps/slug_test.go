package sps_test

import (
	"strings"
	"testing"

	"testidp/internal/sps"
)

func TestSlugFromName(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "words", input: "Microsoft Entra Test", want: "microsoft-entra-test"},
		{name: "punctuation", input: "My SP!", want: "my-sp"},
		{name: "collapsed separators", input: "  Auth0 / QA  ", want: "auth0-qa"},
		{name: "ASCII case and digits", input: "SAML2_Test", want: "saml2-test"},
		{name: "Unicode is separator", input: "Café QA", want: "caf-qa"},
		{name: "outer separators", input: "---Example---", want: "example"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := sps.SlugFromName(test.input)
			if err != nil || got != test.want {
				t.Fatalf("SlugFromName(%q)=(%q,%v), want (%q,nil)", test.input, got, err, test.want)
			}
		})
	}
}

func TestSlugFromNameRejectsUnusableNames(t *testing.T) {
	for _, input := range []string{"", "   ", "!!!", "日本語"} {
		if _, err := sps.SlugFromName(input); err == nil ||
			!strings.Contains(err.Error(), "Name") {
			t.Fatalf("SlugFromName(%q) error=%v, want Name validation error", input, err)
		}
	}
}
