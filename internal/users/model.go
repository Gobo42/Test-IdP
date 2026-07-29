package users

import (
	"fmt"
	"regexp"
	"strings"
)

var entryNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/-]*$`)

// Claim defines one ordered custom claim.
type Claim struct {
	Name    string
	Comment string
}

// Group defines one group that is eligible for assertion release.
type Group struct {
	Name    string
	Comment string
}

// User is one plaintext test identity.
type User struct {
	NameIdentifier string
	Username       string
	Password       string
	DisplayName    string
	Email          string
	UPN            string
	Groups         []string
	Claims         map[string]string
	Comment        string
}

// Diagnostic describes one skipped record.
type Diagnostic struct {
	Line    int
	Section string
	Entry   string
	Err     error
}

func (d Diagnostic) Error() string {
	return fmt.Sprintf("line %d [%s] %s: %v", d.Line, d.Section, d.Entry, d.Err)
}

// Snapshot is an immutable set of claims, groups, and users.
type Snapshot struct {
	Claims     []Claim
	Groups     []Group
	Users      map[string]User
	ClaimOrder []string
	UserOrder  []string
	groupSet   map[string]struct{}
}

// NewSnapshot validates values and returns a deep-copied snapshot.
func NewSnapshot(claims []Claim, groups []Group, users []User) (*Snapshot, error) {
	snapshot := &Snapshot{
		Claims:     append([]Claim(nil), claims...),
		Groups:     append([]Group(nil), groups...),
		Users:      make(map[string]User, len(users)),
		ClaimOrder: make([]string, 0, len(claims)),
		UserOrder:  make([]string, 0, len(users)),
		groupSet:   make(map[string]struct{}, len(groups)),
	}

	claimSet := make(map[string]struct{}, len(claims))
	nameIdentifierSet := make(map[string]struct{}, len(users))
	for _, claim := range claims {
		if err := validateEntryName("claim", claim.Name); err != nil {
			return nil, err
		}
		if _, exists := claimSet[claim.Name]; exists {
			return nil, fmt.Errorf("duplicate claim %q", claim.Name)
		}
		claimSet[claim.Name] = struct{}{}
		snapshot.ClaimOrder = append(snapshot.ClaimOrder, claim.Name)
	}
	for _, group := range groups {
		if err := validateEntryName("group", group.Name); err != nil {
			return nil, err
		}
		if _, exists := snapshot.groupSet[group.Name]; exists {
			return nil, fmt.Errorf("duplicate group %q", group.Name)
		}
		snapshot.groupSet[group.Name] = struct{}{}
	}
	for _, user := range users {
		if strings.TrimSpace(user.NameIdentifier) == "" {
			return nil, fmt.Errorf("name identifier is required")
		}
		if _, exists := nameIdentifierSet[user.NameIdentifier]; exists {
			return nil, fmt.Errorf("duplicate name identifier %q", user.NameIdentifier)
		}
		nameIdentifierSet[user.NameIdentifier] = struct{}{}
		if err := validateEntryName("username", user.Username); err != nil {
			return nil, err
		}
		if strings.TrimSpace(user.Password) == "" {
			return nil, fmt.Errorf("password is required")
		}
		if strings.TrimSpace(user.UPN) == "" {
			return nil, fmt.Errorf("UPN is required")
		}
		if _, exists := snapshot.Users[user.Username]; exists {
			return nil, fmt.Errorf("duplicate user %q", user.Username)
		}
		for name := range user.Claims {
			if _, exists := claimSet[name]; !exists {
				return nil, fmt.Errorf("user %q has unknown claim %q", user.Username, name)
			}
		}
		copy := cloneUser(user)
		if copy.Claims == nil {
			copy.Claims = make(map[string]string, len(claims))
		}
		for _, name := range snapshot.ClaimOrder {
			if _, exists := copy.Claims[name]; !exists {
				copy.Claims[name] = ""
			}
		}
		snapshot.Users[copy.Username] = copy
		snapshot.UserOrder = append(snapshot.UserOrder, copy.Username)
	}
	return snapshot, nil
}

// AllowedGroups returns a user's memberships that exist in the group section.
func (s *Snapshot) AllowedGroups(user User) []string {
	result := make([]string, 0, len(user.Groups))
	for _, group := range user.Groups {
		if _, exists := s.groupSet[group]; exists {
			result = append(result, group)
		}
	}
	return result
}

// CloneSnapshot returns a deep copy suitable for a proposed mutation.
func CloneSnapshot(snapshot *Snapshot) *Snapshot {
	if snapshot == nil {
		return nil
	}
	users, err := orderedUsers(snapshot)
	if err != nil {
		panic(err)
	}
	for index := range users {
		users[index] = cloneUser(users[index])
	}
	copy, err := NewSnapshot(snapshot.Claims, snapshot.Groups, users)
	if err != nil {
		panic(err)
	}
	return copy
}

func orderedUsers(snapshot *Snapshot) ([]User, error) {
	if len(snapshot.UserOrder) != len(snapshot.Users) {
		return nil, fmt.Errorf("user order must contain every user exactly once")
	}
	seen := make(map[string]struct{}, len(snapshot.UserOrder))
	result := make([]User, 0, len(snapshot.UserOrder))
	for _, username := range snapshot.UserOrder {
		if _, duplicate := seen[username]; duplicate {
			return nil, fmt.Errorf("duplicate user order entry %q", username)
		}
		user, exists := snapshot.Users[username]
		if !exists {
			return nil, fmt.Errorf("unknown user order entry %q", username)
		}
		if user.Username != username {
			return nil, fmt.Errorf("user map key %q does not match username %q", username, user.Username)
		}
		seen[username] = struct{}{}
		result = append(result, user)
	}
	return result, nil
}

func cloneUser(user User) User {
	user.Groups = append([]string(nil), user.Groups...)
	claims := make(map[string]string, len(user.Claims))
	for name, value := range user.Claims {
		claims[name] = value
	}
	user.Claims = claims
	return user
}

func validateEntryName(kind, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s is required", kind)
	}
	if !entryNamePattern.MatchString(value) {
		return fmt.Errorf("invalid %s %q", kind, value)
	}
	return nil
}
