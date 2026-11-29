package authz

import "context"

// Policy represents an abstract security policy evaluated by a DecisionEngine.
type Policy interface {
	// ID returns the unique identifier of the policy.
	ID() string
	// Name returns the human-readable name of the policy.
	Name() string
}

// PolicyResolver resolves all relevant security policies applicable to a Subject.
// Separates the retrieval / persistence / caching layer from the decision logic.
type PolicyResolver interface {
	// ResolvePolicies returns all policies directly attached to the subject,
	// as well as policies inherited through roles and group memberships.
	ResolvePolicies(ctx context.Context, subject Subject) ([]Policy, error)
}
