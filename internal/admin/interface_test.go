package admin_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCoreAdminScreensUseSharedInterface(t *testing.T) {
	fixture := newAdminFixture(t)
	expectedByPath := map[string][]string{
		"/admin/service-providers": {"Import metadata", "data-table"},
		"/admin/service-providers/new": {
			"Identity", "ACS endpoints", "Assertion and NameID",
			"Outbound signatures", "AuthnRequest policy", "Attribute mappings",
		},
		"/admin/certificates": {"Active certificate", "Archived key pairs"},
		"/admin/metadata":     {"Metadata XML"},
		"/admin/storage":      {"Users storage", "Service provider storage"},
		"/admin/logs":         {`id="log-status"`, `id="log-output"`},
	}
	for _, path := range []string{
		"/admin", "/admin/users", "/admin/users/alice/edit",
		"/admin/groups", "/admin/claims",
		"/admin/service-providers", "/admin/service-providers/new",
		"/admin/certificates", "/admin/metadata", "/admin/storage", "/admin/logs",
	} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			body := response.Body.String()
			for _, expected := range []string{
				`href="/admin/static/admin.css"`, `class="admin-nav"`, `class="page`,
			} {
				if !strings.Contains(body, expected) {
					t.Fatalf("%s missing %q in %s", path, expected, body)
				}
			}
			for _, expected := range expectedByPath[path] {
				if !strings.Contains(body, expected) {
					t.Fatalf("%s missing %q in %s", path, expected, body)
				}
			}
		})
	}
}

func TestAdminStylesheetIsServed(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response, httptest.NewRequest(http.MethodGet, "/admin/static/admin.css", nil),
	)
	if response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), ".dashboard-top") ||
		!strings.Contains(response.Body.String(), "@media") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestConnectionStatusesUseLiveStatusSemanticsAndExternalScripts(t *testing.T) {
	fixture := newAdminFixture(t)
	tests := []struct {
		path, status, script string
	}{
		{
			path:   "/admin",
			status: `<span id="dashboard-status" class="status status-waiting" role="status">`,
			script: `<script src="/admin/static/dashboard.js"></script>`,
		},
		{
			path:   "/admin/logs",
			status: `<span id="log-status" class="status status-waiting" role="status">`,
			script: `<script src="/admin/static/logs.js"></script>`,
		},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			body := response.Body.String()
			if !strings.Contains(body, test.status) || !strings.Contains(body, test.script) {
				t.Fatalf("%s status/script semantics missing in %s", test.path, body)
			}
			if strings.Contains(body, `<script>`) {
				t.Fatalf("%s introduced an inline script in %s", test.path, body)
			}
		})
	}
}

func TestGroupsScreenUsesBulkEditableTable(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/groups", nil))
	body := response.Body.String()
	requireContainsInOrder(t, body,
		`<form class="stack" method="post" action="/admin/groups/save" data-identity-table-form data-identity-kind="group">`,
		`name="csrf_token"`,
		`<table class="data-table identity-table">`,
		`<th scope="col">Name</th>`,
		`<th scope="col">Entry comment</th>`,
		`<th scope="col">Remove</th>`,
		`name="original_name" value="admins"`,
		`name="name" value="admins" required`,
		`name="comment" value="Administrators"`,
		`data-remove-row`,
		`<button class="button secondary" type="button" data-add-row>Add group row</button>`,
		`<button type="submit">Save groups</button>`,
	)
	for _, forbidden := range []string{
		`action="/admin/groups/admins"`,
		`action="/admin/groups/admins/delete"`,
		`<legend>Edit group</legend>`,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("legacy group control %q remains in %s", forbidden, body)
		}
	}
}

func TestClaimsScreenUsesBulkEditableReorderableTable(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/claims", nil))
	body := response.Body.String()
	requireContainsInOrder(t, body,
		`<form class="stack" method="post" action="/admin/claims/save" data-identity-table-form data-identity-kind="claim">`,
		`<table class="data-table identity-table">`,
		`<th scope="col">Order</th>`,
		`<th scope="col">Name</th>`,
		`<th scope="col">Entry comment</th>`,
		`<th scope="col">Remove</th>`,
		`data-drag-handle`,
		`name="original_name" value="department"`,
		`name="original_name" value="manager"`,
		`<button class="button secondary" type="button" data-add-row>Add claim row</button>`,
		`<button type="submit">Save claims</button>`,
	)
	for _, forbidden := range []string{
		`name="order"`,
		`action="/admin/claims/reorder"`,
		`<legend>Edit claim</legend>`,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("legacy claim control %q remains in %s", forbidden, body)
		}
	}
}

func TestIdentityTablesServeExternalScriptAndNoscriptGuidance(t *testing.T) {
	fixture := newAdminFixture(t)
	for _, path := range []string{"/admin/groups", "/admin/claims"} {
		response := httptest.NewRecorder()
		fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		body := response.Body.String()
		if !strings.Contains(body, `<script src="/admin/static/identity-tables.js"></script>`) ||
			!strings.Contains(body, "<noscript>") ||
			strings.Contains(body, "<script>") {
			t.Fatalf("%s script/noscript contract missing in %s", path, body)
		}
	}
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(
		response, httptest.NewRequest(http.MethodGet, "/admin/static/identity-tables.js", nil),
	)
	if response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "data-identity-table-form") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestServiceProvidersScreenUsesLabeledFieldsetForMetadataImport(t *testing.T) {
	fixture := newAdminFixture(t)
	response := httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/service-providers", nil))

	requireContainsInOrder(t, response.Body.String(),
		`<fieldset class="panel form-section">`,
		`<legend>Import metadata</legend>`,
		`<form class="stack" method="post" action="/admin/service-providers/import" enctype="multipart/form-data">`,
	)
}

func TestServiceProvidersScreenUsesLabeledFieldsetForLoadedSPRemoval(t *testing.T) {
	fixture := newAdminFixture(t)
	values := validManualSPValues()
	addMappingForm(values, canonicalMappingFixtures())
	response := fixture.post(t, "/admin/service-providers/new", values)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}

	response = httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/service-providers", nil))

	requireContainsInOrder(t, response.Body.String(),
		`<fieldset class="form-section">`,
		`<legend>Remove service provider</legend>`,
		`<form method="post" action="/admin/service-providers/example-sp/delete">`,
		`name="csrf_token"`,
		`Type remove<input name="confirm">`,
		`<button class="danger" type="submit">Remove</button>`,
	)
	if strings.Contains(response.Body.String(), `name="slug"`) {
		t.Fatalf("remove form exposed slug: %s", response.Body.String())
	}
}

func TestCertificatesScreenUsesLabeledFieldsetForArchivedKeyPairRestore(t *testing.T) {
	fixture := newAdminFixture(t)
	response := fixture.post(t, "/admin/certificates/rotate", nil)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("rotate status=%d body=%s", response.Code, response.Body.String())
	}
	archives, err := fixture.Certs.Archives()
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != 1 {
		t.Fatalf("archives=%#v", archives)
	}

	response = httptest.NewRecorder()
	fixture.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/certificates", nil))

	requireContainsInOrder(t, response.Body.String(),
		`<fieldset class="form-section">`,
		`<legend>Restore archived key pair</legend>`,
		`<form class="stack" method="post" action="/admin/certificates/restore">`,
		`name="csrf_token"`,
		`name="archive_id" value="`+archives[0].ID+`"`,
		`Type restore<input name="confirm" required>`,
		`<button class="danger" type="submit">Restore this key pair</button>`,
	)
}

func requireContainsInOrder(t *testing.T, body string, expected ...string) {
	t.Helper()
	for _, value := range expected {
		index := strings.Index(body, value)
		if index < 0 {
			t.Fatalf("missing %q in %s", value, body)
		}
		body = body[index+len(value):]
	}
}
