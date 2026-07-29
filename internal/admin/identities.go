package admin

import (
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"

	"testidp/internal/config"
	"testidp/internal/logging"
	"testidp/internal/users"
)

func (h *handler) usersPage(response http.ResponseWriter, request *http.Request) {
	snapshot := h.deps.Users.Snapshot()
	loginField := h.deps.Config.Snapshot().LoginField
	h.render(response, request, "users.html", http.StatusOK, pageData{
		Title: "Users", Snapshot: snapshot, Users: usersInSnapshotOrder(snapshot),
		LoginField: loginField, LoginFieldValid: true,
	})
}

func (h *handler) updateLoginField(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	submitted := request.PostForm.Get("login_field")
	if err := h.deps.Config.UpdateLoginField(submitted); err != nil {
		h.validationError(request, "login_field", err.Error())
		snapshot := h.deps.Users.Snapshot()
		h.render(response, request, "users.html", http.StatusUnprocessableEntity, pageData{
			Title: "Users", Error: err.Error(), Snapshot: snapshot,
			Users: usersInSnapshotOrder(snapshot), LoginField: submitted,
			LoginFieldValid: config.ValidLoginField(submitted),
		})
		return
	}
	http.Redirect(response, request, "/admin/users", http.StatusSeeOther)
}

func (h *handler) newUserPage(response http.ResponseWriter, request *http.Request) {
	h.render(response, request, "user_form.html", http.StatusOK, pageData{
		Title: "Add user", Snapshot: h.deps.Users.Snapshot(), IsNew: true,
	})
}

func (h *handler) editUserPage(response http.ResponseWriter, request *http.Request) {
	user, exists := h.deps.Users.Snapshot().Users[request.PathValue("username")]
	if !exists {
		http.NotFound(response, request)
		return
	}
	h.render(response, request, "user_form.html", http.StatusOK, pageData{
		Title: "Edit user", Snapshot: h.deps.Users.Snapshot(), User: user,
		OriginalUsername: user.Username,
	})
}

func (h *handler) createUser(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.saveUser(response, request, "", true)
}

func (h *handler) updateUser(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.saveUser(response, request, request.PathValue("username"), false)
}

func (h *handler) saveUser(response http.ResponseWriter, request *http.Request, original string, isNew bool) {
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	user := users.User{
		NameIdentifier: strings.TrimSpace(request.PostForm.Get("name_identifier")),
		Username:       strings.TrimSpace(request.PostForm.Get("username")),
		Password:       request.PostForm.Get("password"),
		DisplayName:    strings.TrimSpace(request.PostForm.Get("display_name")),
		Email:          strings.TrimSpace(request.PostForm.Get("email")),
		UPN:            strings.TrimSpace(request.PostForm.Get("upn")),
		Groups:         selectedGroups(snapshot, request.PostForm["groups"]),
		Claims:         make(map[string]string, len(snapshot.ClaimOrder)),
		Comment:        request.PostForm.Get("comment"),
	}
	for _, claim := range snapshot.ClaimOrder {
		user.Claims[claim] = request.PostForm.Get("claim_" + claim)
	}
	if !isNew {
		if _, exists := snapshot.Users[original]; !exists {
			http.NotFound(response, request)
			return
		}
	}
	if reason := validateUserForm(user); reason != "" {
		h.validationError(request, "user", reason)
		h.render(response, request, "user_form.html", http.StatusUnprocessableEntity, pageData{
			Title: "User validation error", Error: reason, Snapshot: snapshot, User: user, IsNew: isNew,
			OriginalUsername: original,
		})
		return
	}
	if _, exists := snapshot.Users[user.Username]; exists && (isNew || user.Username != original) {
		h.userMutationError(response, request, snapshot, user, original, isNew, "Username already exists")
		return
	}
	if isNew {
		snapshot.UserOrder = append(snapshot.UserOrder, user.Username)
	} else {
		delete(snapshot.Users, original)
		if !renameOrderedUser(snapshot.UserOrder, original, user.Username) {
			h.userMutationError(response, request, snapshot, user, original, false, "Original user is missing from user order")
			return
		}
	}
	snapshot.Users[user.Username] = user
	if err := h.deps.Users.Replace(snapshot); err != nil {
		h.userMutationError(response, request, snapshot, user, original, isNew, err.Error())
		return
	}
	http.Redirect(response, request, "/admin/users", http.StatusSeeOther)
}

func usersInSnapshotOrder(snapshot *users.Snapshot) []users.User {
	result := make([]users.User, 0, len(snapshot.UserOrder))
	for _, username := range snapshot.UserOrder {
		result = append(result, snapshot.Users[username])
	}
	return result
}

func renameOrderedUser(order []string, oldName, newName string) bool {
	for index, username := range order {
		if username == oldName {
			order[index] = newName
			return true
		}
	}
	return false
}

func selectedGroups(snapshot *users.Snapshot, submitted []string) []string {
	selected := make(map[string]struct{}, len(submitted))
	for _, name := range submitted {
		selected[name] = struct{}{}
	}
	result := make([]string, 0, len(snapshot.Groups))
	for _, group := range snapshot.Groups {
		if _, ok := selected[group.Name]; ok {
			result = append(result, group.Name)
		}
	}
	return result
}

func (h *handler) userMutationError(
	response http.ResponseWriter,
	request *http.Request,
	snapshot *users.Snapshot,
	user users.User,
	original string,
	isNew bool,
	reason string,
) {
	h.validationError(request, "user", reason)
	h.render(response, request, "user_form.html", http.StatusUnprocessableEntity, pageData{
		Title: "User validation error", Error: reason, Snapshot: snapshot, User: user, IsNew: isNew,
		OriginalUsername: original,
	})
}

func (h *handler) deleteUser(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	username := request.PathValue("username")
	delete(snapshot.Users, username)
	snapshot.UserOrder = slices.DeleteFunc(snapshot.UserOrder, func(candidate string) bool {
		return candidate == username
	})
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/users", http.StatusSeeOther)
}

func (h *handler) clearRetiredNameIDHistory(
	response http.ResponseWriter,
	request *http.Request,
) {
	if !h.requireCSRF(response, request) {
		return
	}
	if request.PostForm.Get("confirm") != "clear-retired-nameids" {
		h.validationError(request, "confirm",
			"retired NameID history clear was not confirmed")
		http.Error(response, "Confirmation is required",
			http.StatusUnprocessableEntity)
		return
	}
	cleared, err := h.deps.Users.ClearRetiredNameIDs()
	if err != nil {
		h.deps.Logger.Debug(request.Context(),
			"retired NameID history clear failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to clear retired NameID history",
			http.StatusInternalServerError)
		return
	}
	h.deps.Logger.Debug(request.Context(), "retired NameID history cleared",
		logging.String("cleared_count", strconv.Itoa(cleared)))
	http.Redirect(response, request, "/admin/users", http.StatusSeeOther)
}

func (h *handler) groupsPage(response http.ResponseWriter, request *http.Request) {
	snapshot := h.deps.Users.Snapshot()
	h.render(response, request, "groups.html", http.StatusOK, pageData{
		Title: "Groups", Snapshot: snapshot,
		GroupRows: identityRowsFromGroups(snapshot.Groups),
	})
}

func (h *handler) createGroup(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	snapshot.Groups = append(snapshot.Groups, users.Group{
		Name: strings.TrimSpace(request.PostForm.Get("name")), Comment: request.PostForm.Get("comment"),
	})
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) updateGroup(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.updateGroupNamed(response, request, request.PathValue("name"))
}

func (h *handler) updateGroupNamed(response http.ResponseWriter, request *http.Request, originalName string) {
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	found := false
	for index := range snapshot.Groups {
		if snapshot.Groups[index].Name == originalName {
			snapshot.Groups[index] = users.Group{
				Name: strings.TrimSpace(request.PostForm.Get("name")), Comment: request.PostForm.Get("comment"),
			}
			found = true
			break
		}
	}
	if !found {
		http.NotFound(response, request)
		return
	}
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) deleteGroup(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	name := request.PathValue("name")
	snapshot.Groups = slices.DeleteFunc(snapshot.Groups, func(group users.Group) bool {
		return group.Name == name
	})
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) claimsPage(response http.ResponseWriter, request *http.Request) {
	snapshot := h.deps.Users.Snapshot()
	h.render(response, request, "claims.html", http.StatusOK, pageData{
		Title: "Claims", Snapshot: snapshot,
		ClaimRows: identityRowsFromClaims(snapshot.Claims),
	})
}

func (h *handler) createClaim(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	name := strings.TrimSpace(request.PostForm.Get("name"))
	snapshot.Claims = append(snapshot.Claims, users.Claim{Name: name, Comment: request.PostForm.Get("comment")})
	snapshot.ClaimOrder = append(snapshot.ClaimOrder, name)
	for username, user := range snapshot.Users {
		user.Claims[name] = ""
		snapshot.Users[username] = user
	}
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/claims", http.StatusSeeOther)
}

func (h *handler) updateClaim(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	h.updateClaimNamed(response, request, request.PathValue("name"))
}

func (h *handler) updateClaimNamed(response http.ResponseWriter, request *http.Request, originalName string) {
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	oldName := originalName
	newName := strings.TrimSpace(request.PostForm.Get("name"))
	found := false
	for index := range snapshot.Claims {
		if snapshot.Claims[index].Name == oldName {
			snapshot.Claims[index] = users.Claim{Name: newName, Comment: request.PostForm.Get("comment")}
			snapshot.ClaimOrder[index] = newName
			found = true
			break
		}
	}
	if !found {
		http.NotFound(response, request)
		return
	}
	for username, user := range snapshot.Users {
		value := user.Claims[oldName]
		delete(user.Claims, oldName)
		user.Claims[newName] = value
		snapshot.Users[username] = user
	}
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/claims", http.StatusSeeOther)
}

func (h *handler) deleteClaim(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	name := request.PathValue("name")
	snapshot.Claims = slices.DeleteFunc(snapshot.Claims, func(claim users.Claim) bool {
		return claim.Name == name
	})
	snapshot.ClaimOrder = slices.DeleteFunc(snapshot.ClaimOrder, func(claim string) bool {
		return claim == name
	})
	for username, user := range snapshot.Users {
		delete(user.Claims, name)
		snapshot.Users[username] = user
	}
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/claims", http.StatusSeeOther)
}

func (h *handler) reorderClaims(response http.ResponseWriter, request *http.Request) {
	if !h.requireCSRF(response, request) {
		return
	}
	order := request.PostForm["order"]
	if len(order) == 1 {
		order = splitList(order[0])
	}
	snapshot := users.CloneSnapshot(h.deps.Users.Snapshot())
	byName := make(map[string]users.Claim, len(snapshot.Claims))
	for _, claim := range snapshot.Claims {
		byName[claim.Name] = claim
	}
	reordered := make([]users.Claim, 0, len(order))
	seen := make(map[string]struct{}, len(order))
	for _, name := range order {
		claim, exists := byName[name]
		if !exists {
			h.identityPageError(response, request, snapshot, "claims.html", "Unknown claim in order: "+name)
			return
		}
		if _, duplicate := seen[name]; duplicate {
			h.identityPageError(response, request, snapshot, "claims.html", "Duplicate claim in order: "+name)
			return
		}
		seen[name] = struct{}{}
		reordered = append(reordered, claim)
	}
	if len(reordered) != len(snapshot.Claims) {
		h.identityPageError(response, request, snapshot, "claims.html", "Claim order must include every claim")
		return
	}
	snapshot.Claims = reordered
	snapshot.ClaimOrder = append([]string(nil), order...)
	if !h.replaceIdentity(response, request, snapshot) {
		return
	}
	http.Redirect(response, request, "/admin/claims", http.StatusSeeOther)
}

func (h *handler) replaceIdentity(response http.ResponseWriter, request *http.Request, snapshot *users.Snapshot) bool {
	if err := users.ValidateSnapshot(snapshot); err != nil {
		h.identityPageError(response, request, snapshot, pageForPath(request.URL.Path), err.Error())
		return false
	}
	if err := h.deps.Users.Replace(snapshot); err != nil {
		h.identityPageError(response, request, snapshot, pageForPath(request.URL.Path), err.Error())
		return false
	}
	return true
}

func (h *handler) identityPageError(response http.ResponseWriter, request *http.Request, snapshot *users.Snapshot, page, reason string) {
	h.validationError(request, "identity", reason)
	data := pageData{
		Title: "Validation error", Error: reason, Snapshot: snapshot,
	}
	current := h.deps.Users.Snapshot()
	switch page {
	case "groups.html":
		data.GroupRows = correctableGroupRows(snapshot.Groups, current.Groups, request.Pattern)
	case "claims.html":
		data.ClaimRows = correctableClaimRows(snapshot.Claims, current.Claims, request.Pattern)
	}
	h.render(response, request, page, http.StatusUnprocessableEntity, data)
}

func validateUserForm(user users.User) string {
	if user.NameIdentifier == "" {
		return "Name Identifier is required"
	}
	if user.Username == "" {
		return "Username is required"
	}
	if strings.TrimSpace(user.Password) == "" {
		return "Password is required"
	}
	if user.Email != "" {
		address, err := mail.ParseAddress(user.Email)
		if err != nil || address.Address != user.Email || !strings.Contains(user.Email, "@") {
			return "Email must be a valid address"
		}
	}
	if user.UPN == "" {
		return "UPN is required"
	}
	return ""
}

func splitList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func pageForPath(path string) string {
	switch {
	case strings.Contains(path, "/groups"):
		return "groups.html"
	case strings.Contains(path, "/claims"):
		return "claims.html"
	default:
		return "users.html"
	}
}
