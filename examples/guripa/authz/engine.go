package authz

import "context"

// DecisionEngine is the pure evaluation component of the authorization framework.
// Given an access Request and a set of resolved Policies, it produces a definitive Verdict.
type DecisionEngine interface {
	// Evaluate analyzes the request against the resolved policies and returns a Verdict.
	Evaluate(ctx context.Context, req Request, policies []Policy) (Verdict, error)
}

// Authorizer is the unified high-level facade coordinating policy resolution and decision.
type Authorizer interface {
	// Authorize performs end-to-end authorization: resolves policies for the subject,
	// evaluates them against the requested permission and resource, and yields a Verdict.
	Authorize(ctx context.Context, subject Subject, permission Permission, resource Resource) (Verdict, error)
}

// DefaultAuthorizer coordinates a PolicyResolver and a DecisionEngine.
type DefaultAuthorizer struct {
	resolver PolicyResolver
	engine   DecisionEngine
}

// NewAuthorizer creates a ready-to-use Authorizer connecting a resolver and decision engine.
func NewAuthorizer(resolver PolicyResolver, engine DecisionEngine) *DefaultAuthorizer {
	return &DefaultAuthorizer{
		resolver: resolver,
		engine:   engine,
	}
}

// Authorize coordinates policy resolution and decision engine evaluation.
func (a *DefaultAuthorizer) Authorize(ctx context.Context, subject Subject, permission Permission, resource Resource) (Verdict, error) {
	policies, err := a.resolver.ResolvePolicies(ctx, subject)
	if err != nil {
		return nil, err
	}
	req := Request{
		Subject:    subject,
		Permission: permission,
		Resource:   resource,
	}
	return a.engine.Evaluate(ctx, req, policies)
}
