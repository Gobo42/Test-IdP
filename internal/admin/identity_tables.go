package admin

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"testidp/internal/users"
)

type identityRow struct {
	OriginalName string
	Name         string
	Comment      string
}

func identityRowsFromGroups(groups []users.Group) []identityRow {
	rows := make([]identityRow, 0, len(groups))
	for _, group := range groups {
		rows = append(rows, identityRow{
			OriginalName: group.Name,
			Name:         group.Name,
			Comment:      group.Comment,
		})
	}
	return rows
}

func correctableGroupRows(candidate, current []users.Group, pattern string) []identityRow {
	rows := identityRowsFromGroups(candidate)
	clearOriginalNames(rows)
	switch pattern {
	case "POST /admin/groups":
		assignOriginalNamesByGroupIndex(rows, current)
	case "POST /admin/groups/{name}/delete":
		for index := range rows {
			if hasGroup(current, rows[index].Name) {
				rows[index].OriginalName = rows[index].Name
			}
		}
	default:
		assignOriginalNamesByGroupIndex(rows, current)
	}
	return rows
}

func assignOriginalNamesByGroupIndex(rows []identityRow, current []users.Group) {
	for index := range min(len(rows), len(current)) {
		rows[index].OriginalName = current[index].Name
	}
}

func identityNames(rows []identityRow) map[string]struct{} {
	names := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		names[row.OriginalName] = struct{}{}
	}
	return names
}

func parseIdentityRows(request *http.Request, kind string, existing map[string]struct{}) ([]identityRow, error) {
	originals := request.PostForm["original_name"]
	names := request.PostForm["name"]
	comments := request.PostForm["comment"]
	rows := submittedIdentityRows(originals, names, comments)
	if len(originals) != len(names) || len(names) != len(comments) {
		return rows, fmt.Errorf("%s row fields are not aligned", kind)
	}

	seenOriginals := make(map[string]struct{}, len(names))
	seenNames := make(map[string]struct{}, len(names))
	for index, row := range rows {
		if row.Name == "" {
			return rows, fmt.Errorf("%s row %d name is required", kind, index+1)
		}
		if _, duplicate := seenNames[row.Name]; duplicate {
			return rows, fmt.Errorf("duplicate %s %q", kind, row.Name)
		}
		seenNames[row.Name] = struct{}{}

		if row.OriginalName == "" {
			if _, reused := existing[row.Name]; reused {
				return rows, fmt.Errorf("new %s row cannot reuse existing name %q", kind, row.Name)
			}
		} else {
			if _, known := existing[row.OriginalName]; !known {
				return rows, fmt.Errorf("unknown original %s %q", kind, row.OriginalName)
			}
			if _, duplicate := seenOriginals[row.OriginalName]; duplicate {
				return rows, fmt.Errorf("duplicate original %s %q", kind, row.OriginalName)
			}
			seenOriginals[row.OriginalName] = struct{}{}
		}
	}
	return rows, nil
}

func submittedIdentityRows(originals, names, comments []string) []identityRow {
	count := max(len(originals), len(names), len(comments))
	rows := make([]identityRow, 0, count)
	for index := range count {
		rows = append(rows, identityRow{
			OriginalName: strings.TrimSpace(valueAt(originals, index)),
			Name:         strings.TrimSpace(valueAt(names, index)),
			Comment:      valueAt(comments, index),
		})
	}
	return rows
}

func valueAt(values []string, index int) string {
	if index >= len(values) {
		return ""
	}
	return values[index]
}

func groupsFromRows(rows []identityRow) []users.Group {
	groups := make([]users.Group, 0, len(rows))
	for _, row := range rows {
		groups = append(groups, users.Group{Name: row.Name, Comment: row.Comment})
	}
	return groups
}

func (h *handler) saveGroups(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	current := h.deps.Users.Snapshot()
	if _, bulk := request.PostForm["original_name"]; !bulk &&
		len(request.PostForm["name"]) == 1 && hasGroup(current.Groups, "save") {
		h.updateGroupNamed(response, request, "save")
		return
	}
	currentRows := identityRowsFromGroups(current.Groups)
	rows, err := parseIdentityRows(request, "group", identityNames(currentRows))
	if err != nil {
		h.groupTableError(response, request, rows, err)
		return
	}
	next := users.CloneSnapshot(current)
	next.Groups = groupsFromRows(rows)
	if err := users.ValidateSnapshot(next); err != nil {
		h.groupTableError(response, request, rows, err)
		return
	}
	if err := h.deps.Users.Replace(next); err != nil {
		h.groupTableError(response, request, rows, err)
		return
	}
	http.Redirect(response, request, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) groupTableError(response http.ResponseWriter, request *http.Request, rows []identityRow, err error) {
	h.validationError(request, "groups", err.Error())
	h.render(response, request, "groups.html", http.StatusUnprocessableEntity, pageData{
		Title:     "Group validation error",
		Error:     err.Error(),
		Snapshot:  h.deps.Users.Snapshot(),
		GroupRows: rows,
	})
}

func identityRowsFromClaims(claims []users.Claim) []identityRow {
	rows := make([]identityRow, 0, len(claims))
	for _, claim := range claims {
		rows = append(rows, identityRow{
			OriginalName: claim.Name,
			Name:         claim.Name,
			Comment:      claim.Comment,
		})
	}
	return rows
}

func correctableClaimRows(candidate, current []users.Claim, pattern string) []identityRow {
	rows := identityRowsFromClaims(candidate)
	clearOriginalNames(rows)
	switch pattern {
	case "POST /admin/claims":
		assignOriginalNamesByClaimIndex(rows, current)
	case "POST /admin/claims/{name}/delete", "POST /admin/claims/reorder":
		for index := range rows {
			if hasClaim(current, rows[index].Name) {
				rows[index].OriginalName = rows[index].Name
			}
		}
	default:
		assignOriginalNamesByClaimIndex(rows, current)
	}
	return rows
}

func assignOriginalNamesByClaimIndex(rows []identityRow, current []users.Claim) {
	for index := range min(len(rows), len(current)) {
		rows[index].OriginalName = current[index].Name
	}
}

func clearOriginalNames(rows []identityRow) {
	for index := range rows {
		rows[index].OriginalName = ""
	}
}

func claimsFromRows(rows []identityRow) ([]users.Claim, []string) {
	claims := make([]users.Claim, 0, len(rows))
	order := make([]string, 0, len(rows))
	for _, row := range rows {
		claims = append(claims, users.Claim{Name: row.Name, Comment: row.Comment})
		order = append(order, row.Name)
	}
	return claims, order
}

func migrateClaimValues(snapshot *users.Snapshot, rows []identityRow) {
	for username, user := range snapshot.Users {
		values := make(map[string]string, len(rows))
		for _, row := range rows {
			if row.OriginalName == "" {
				values[row.Name] = ""
			} else {
				values[row.Name] = user.Claims[row.OriginalName]
			}
		}
		user.Claims = values
		snapshot.Users[username] = user
	}
}

func (h *handler) saveClaims(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	current := h.deps.Users.Snapshot()
	if _, bulk := request.PostForm["original_name"]; !bulk &&
		len(request.PostForm["name"]) == 1 && hasClaim(current.Claims, "save") {
		h.updateClaimNamed(response, request, "save")
		return
	}
	currentRows := identityRowsFromClaims(current.Claims)
	rows, err := parseIdentityRows(request, "claim", identityNames(currentRows))
	if err != nil {
		h.claimTableError(response, request, rows, err)
		return
	}

	next := users.CloneSnapshot(current)
	next.Claims, next.ClaimOrder = claimsFromRows(rows)
	migrateClaimValues(next, rows)
	if err := users.ValidateSnapshot(next); err != nil {
		h.claimTableError(response, request, rows, err)
		return
	}
	if err := h.deps.Users.Replace(next); err != nil {
		h.claimTableError(response, request, rows, err)
		return
	}
	http.Redirect(response, request, "/admin/claims", http.StatusSeeOther)
}

func (h *handler) claimTableError(response http.ResponseWriter, request *http.Request, rows []identityRow, err error) {
	h.validationError(request, "claims", err.Error())
	h.render(response, request, "claims.html", http.StatusUnprocessableEntity, pageData{
		Title:     "Claim validation error",
		Error:     err.Error(),
		Snapshot:  h.deps.Users.Snapshot(),
		ClaimRows: rows,
	})
}

func hasGroup(groups []users.Group, name string) bool {
	return slices.ContainsFunc(groups, func(group users.Group) bool {
		return group.Name == name
	})
}

func hasClaim(claims []users.Claim, name string) bool {
	return slices.ContainsFunc(claims, func(claim users.Claim) bool {
		return claim.Name == name
	})
}
