package admin

import (
	"embed"
	"html/template"
	"slices"
	"strings"
)

//go:embed templates/*.html
var templateFiles embed.FS

func parseTemplates() (*template.Template, error) {
	return template.New("admin").Funcs(template.FuncMap{
		"hasPrefix": strings.HasPrefix,
		"contains": func(values []string, value string) bool {
			return slices.Contains(values, value)
		},
	}).ParseFS(templateFiles, "templates/*.html")
}
