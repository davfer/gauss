package authz

// Principal represents an identifiable actor in the system (e.g., User, ServiceAccount, Device, System).
type Principal interface {
	// ID returns the unique identifier of the principal (e.g. "user:123", "alice", "svc:core").
	ID() string
	// Type returns the category or kind of principal (e.g. "user", "service", "system").
	Type() string
	// Attributes returns arbitrary metadata or claims associated with the principal.
	Attributes() map[string]any
}

// Role represents a named collection of permissions or policies that can be assumed by or assigned to a Subject.
type Role interface {
	// ID returns the unique identifier or slug of the role (e.g. "admin", "editor", "auditor").
	ID() string
	// Name returns a human-friendly name for the role.
	Name() string
}

// Group represents an aggregation of subjects (e.g., "engineering", "finance", "kiosks").
type Group interface {
	// ID returns the unique identifier of the group.
	ID() string
	// Name returns a human-friendly name for the group.
	Name() string
}

// Subject represents the active security actor requesting access to a resource.
// It embeds Principal and exposes associated role and group memberships.
type Subject interface {
	Principal
	// Roles returns the list of role IDs assigned to or assumed by this subject.
	Roles() []string
	// Groups returns the list of group IDs this subject belongs to.
	Groups() []string
}

// SimplePrincipal is a reference in-memory implementation of Principal.
type SimplePrincipal struct {
	PrincipalID   string
	PrincipalType string
	Attrs         map[string]any
}

func (p SimplePrincipal) ID() string {
	return p.PrincipalID
}

func (p SimplePrincipal) Type() string {
	if p.PrincipalType == "" {
		return "user"
	}
	return p.PrincipalType
}

func (p SimplePrincipal) Attributes() map[string]any {
	if p.Attrs == nil {
		return map[string]any{}
	}
	return p.Attrs
}

// SimpleSubject is a reference in-memory implementation of Subject.
type SimpleSubject struct {
	SimplePrincipal
	AssignedRoles  []string
	AssignedGroups []string
}

// NewSubject creates a basic Subject with the given ID, roles, and groups.
func NewSubject(id string, roles []string, groups []string) *SimpleSubject {
	return &SimpleSubject{
		SimplePrincipal: SimplePrincipal{
			PrincipalID:   id,
			PrincipalType: "user",
			Attrs:         make(map[string]any),
		},
		AssignedRoles:  roles,
		AssignedGroups: groups,
	}
}

func (s SimpleSubject) Roles() []string {
	return s.AssignedRoles
}

func (s SimpleSubject) Groups() []string {
	return s.AssignedGroups
}
