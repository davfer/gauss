package authz

import "strings"

// Permission represents an action or verb that can be executed against a Resource.
type Permission interface {
	// Action returns the action string (e.g. "read", "write", "auth:Create:User", "api:Update:User").
	Action() string
	// Namespace returns an optional namespace or domain grouping (e.g. "auth", "api", "core", "data").
	Namespace() string
}

// SimplePermission is a reference implementation of Permission.
type SimplePermission struct {
	Act       string
	NamespacePart string
}

// NewPermission creates a SimplePermission. If action contains a colon (e.g. "auth:Create:User"),
// the first segment is parsed as the default namespace if not explicitly provided.
func NewPermission(action string) *SimplePermission {
	ns := ""
	if parts := strings.SplitN(action, ":", 2); len(parts) > 1 {
		ns = parts[0]
	}
	return &SimplePermission{
		Act:           action,
		NamespacePart: ns,
	}
}

func (p SimplePermission) Action() string {
	return p.Act
}

func (p SimplePermission) Namespace() string {
	return p.NamespacePart
}
