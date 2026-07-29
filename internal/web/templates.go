package web

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
)

//go:embed templates/*.html static/*
var assets embed.FS

func parseTemplates() (*template.Template, error) {
	return template.ParseFS(assets, "templates/*.html")
}

func render(response http.ResponseWriter, templates *template.Template, name string, status int, data any) {
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	if err := templates.ExecuteTemplate(response, name, data); err != nil {
		http.Error(response, fmt.Sprintf("render page: %v", err), http.StatusInternalServerError)
	}
}
