package users

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

const maxRecordBytes = 1 << 20

// Parse reads a users file, retaining valid records and reporting invalid ones.
func Parse(reader io.Reader) (*Snapshot, []Diagnostic, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), maxRecordBytes)

	var (
		section     string
		claims      []Claim
		groups      []Group
		userRecords [][]string
		userLines   []int
		diagnostics []Diagnostic
		claimNames  = make(map[string]struct{})
		groupNames  = make(map[string]struct{})
	)

	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[claims]":
			section = "claims"
			continue
		case "[groups]":
			section = "groups"
			continue
		case "[users]":
			section = "users"
			continue
		}

		fields, err := parseRecord(line)
		if err != nil {
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: section, Err: err,
			})
			continue
		}

		switch section {
		case "claims":
			trimRecordFields(fields, -1)
			if len(fields) != 2 {
				diagnostics = append(diagnostics, fieldCountDiagnostic(lineNumber, section, fields, 2))
				continue
			}
			if err := validateEntryName("claim", fields[0]); err != nil {
				diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: section, Entry: fields[0], Err: err})
				continue
			}
			if _, exists := claimNames[fields[0]]; exists {
				diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: section, Entry: fields[0], Err: fmt.Errorf("duplicate claim")})
				continue
			}
			claimNames[fields[0]] = struct{}{}
			claims = append(claims, Claim{Name: fields[0], Comment: fields[1]})
		case "groups":
			trimRecordFields(fields, -1)
			if len(fields) != 2 {
				diagnostics = append(diagnostics, fieldCountDiagnostic(lineNumber, section, fields, 2))
				continue
			}
			if err := validateEntryName("group", fields[0]); err != nil {
				diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: section, Entry: fields[0], Err: err})
				continue
			}
			if _, exists := groupNames[fields[0]]; exists {
				diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: section, Entry: fields[0], Err: fmt.Errorf("duplicate group")})
				continue
			}
			groupNames[fields[0]] = struct{}{}
			groups = append(groups, Group{Name: fields[0], Comment: fields[1]})
		case "users":
			userRecords = append(userRecords, fields)
			userLines = append(userLines, lineNumber)
		default:
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Err: fmt.Errorf("record appears before a known section"),
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, diagnostics, fmt.Errorf("scan users file: %w", err)
	}

	usersByName := make(map[string]User)
	usersByNameIdentifier := make(map[string]struct{})
	usersInOrder := make([]User, 0, len(userRecords))
	oldUserFields := 6 + len(claims)
	currentUserFields := 8 + len(claims)
	for index, fields := range userRecords {
		lineNumber := userLines[index]
		var (
			nameIdentifier string
			username       string
			password       string
			displayName    string
			email          string
			upn            string
			groupsValue    string
			claimOffset    int
		)
		switch len(fields) {
		case oldUserFields:
			trimRecordFields(fields, 1)
			username = fields[0]
			nameIdentifier = username
			password = fields[1]
			displayName = fields[2]
			email = fields[3]
			upn = email
			if upn == "" {
				upn = username
			}
			groupsValue = fields[4]
			claimOffset = 5
		case currentUserFields:
			trimRecordFields(fields, 2)
			nameIdentifier = fields[0]
			username = fields[1]
			password = fields[2]
			displayName = fields[3]
			email = fields[4]
			upn = fields[5]
			groupsValue = fields[6]
			claimOffset = 7
		default:
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: "users", Entry: firstField(fields),
				Err: fmt.Errorf("got %d fields, want %d (legacy) or %d (current)", len(fields), oldUserFields, currentUserFields),
			})
			continue
		}
		if strings.TrimSpace(nameIdentifier) == "" {
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: "users", Entry: username,
				Err: fmt.Errorf("name identifier is required"),
			})
			continue
		}
		if _, exists := usersByNameIdentifier[nameIdentifier]; exists {
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: "users", Entry: username,
				Err: fmt.Errorf("duplicate name identifier %q", nameIdentifier),
			})
			continue
		}
		if err := validateEntryName("username", username); err != nil {
			diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: "users", Entry: username, Err: err})
			continue
		}
		if strings.TrimSpace(password) == "" {
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: "users", Entry: username,
				Err: fmt.Errorf("password is required"),
			})
			continue
		}
		if strings.TrimSpace(upn) == "" {
			diagnostics = append(diagnostics, Diagnostic{
				Line: lineNumber, Section: "users", Entry: username,
				Err: fmt.Errorf("UPN is required"),
			})
			continue
		}
		if _, exists := usersByName[username]; exists {
			diagnostics = append(diagnostics, Diagnostic{Line: lineNumber, Section: "users", Entry: username, Err: fmt.Errorf("duplicate user")})
			continue
		}
		claimValues := make(map[string]string, len(claims))
		for claimIndex, claim := range claims {
			claimValues[claim.Name] = fields[claimOffset+claimIndex]
		}
		user := User{
			NameIdentifier: nameIdentifier,
			Username:       username,
			Password:       password,
			DisplayName:    displayName,
			Email:          email,
			UPN:            upn,
			Groups:         splitGroups(groupsValue),
			Claims:         claimValues,
			Comment:        fields[len(fields)-1],
		}
		usersByName[username] = user
		usersByNameIdentifier[nameIdentifier] = struct{}{}
		usersInOrder = append(usersInOrder, user)
	}

	snapshot, err := NewSnapshot(claims, groups, usersInOrder)
	if err != nil {
		return nil, diagnostics, err
	}
	return snapshot, diagnostics, nil
}

// Write emits a canonical users file with regenerated layout comments.
func Write(writer io.Writer, snapshot *Snapshot) error {
	if snapshot == nil {
		return fmt.Errorf("snapshot is required")
	}

	lines := []string{
		"# Format: claim-name | entry-comment",
		"# Claim order defines the custom-claim column order in [users].",
		"[claims]",
	}
	for _, claim := range snapshot.Claims {
		lines = append(lines, encodeRecord([]string{claim.Name, claim.Comment}))
	}
	lines = append(lines, "",
		"# Format: group-name | entry-comment",
		"# Only groups listed here are eligible for release in SAML assertions.",
		"[groups]",
	)
	for _, group := range snapshot.Groups {
		lines = append(lines, encodeRecord([]string{group.Name, group.Comment}))
	}

	formatFields := []string{
		"name-identifier",
		"username",
		"plaintext-password",
		"display-name",
		"email",
		"upn",
		"comma-separated-groups",
	}
	formatFields = append(formatFields, snapshot.ClaimOrder...)
	formatFields = append(formatFields, "entry-comment")
	lines = append(lines, "",
		"# Format: "+strings.Join(formatFields, " | "),
		"# Passwords are stored in plaintext. This file is for test use only.",
		"[users]",
	)

	for _, username := range snapshot.UserOrder {
		user := snapshot.Users[username]
		fields := []string{
			user.NameIdentifier,
			user.Username,
			user.Password,
			user.DisplayName,
			user.Email,
			user.UPN,
			strings.Join(user.Groups, ","),
		}
		for _, claim := range snapshot.ClaimOrder {
			fields = append(fields, user.Claims[claim])
		}
		fields = append(fields, user.Comment)
		lines = append(lines, encodeRecord(fields))
	}

	_, err := io.WriteString(writer, strings.Join(lines, "\n")+"\n")
	return err
}

func firstField(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func parseRecord(line string) ([]string, error) {
	reader := csv.NewReader(strings.NewReader(normalizeRecordSpacing(line)))
	reader.Comma = '|'
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	fields, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("parse record: %w", err)
	}
	if _, err := reader.Read(); err != io.EOF {
		return nil, fmt.Errorf("record contains multiple rows")
	}
	return fields, nil
}

func trimRecordFields(fields []string, preserveIndex int) {
	for index := range fields {
		if index != preserveIndex {
			fields[index] = strings.TrimSpace(fields[index])
		}
	}
}

func normalizeRecordSpacing(line string) string {
	result := make([]byte, 0, len(line))
	inQuotes := false
	for index := 0; index < len(line); index++ {
		current := line[index]
		if current == '"' {
			result = append(result, current)
			if inQuotes && index+1 < len(line) && line[index+1] == '"' {
				result = append(result, line[index+1])
				index++
				continue
			}
			inQuotes = !inQuotes
			continue
		}
		if current == '|' && !inQuotes {
			for len(result) > 0 && (result[len(result)-1] == ' ' || result[len(result)-1] == '\t') {
				result = result[:len(result)-1]
			}
			result = append(result, current)
			for index+1 < len(line) && (line[index+1] == ' ' || line[index+1] == '\t') {
				index++
			}
			continue
		}
		result = append(result, current)
	}
	return string(result)
}

func encodeRecord(fields []string) string {
	encoded := make([]string, len(fields))
	for index, field := range fields {
		if strings.ContainsAny(field, "\"|\r\n") ||
			strings.TrimSpace(field) != field {
			encoded[index] = `"` + strings.ReplaceAll(field, `"`, `""`) + `"`
		} else {
			encoded[index] = field
		}
	}
	return strings.Join(encoded, " | ")
}

func fieldCountDiagnostic(line int, section string, fields []string, want int) Diagnostic {
	entry := ""
	if len(fields) > 0 {
		entry = fields[0]
	}
	return Diagnostic{
		Line: line, Section: section, Entry: entry,
		Err: fmt.Errorf("got %d fields, want %d", len(fields), want),
	}
}

func splitGroups(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	groups := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			groups = append(groups, part)
		}
	}
	return groups
}
