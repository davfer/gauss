package engine

import (
	"context"
	"fmt"

	"github.com/davfer/guripa/authz"
)

// DefaultDecisionEngine evaluates policies against an access request using Deny-Overrides logic.
type DefaultDecisionEngine struct{}

// NewDecisionEngine creates an instance of DefaultDecisionEngine.
func NewDecisionEngine() *DefaultDecisionEngine {
	return &DefaultDecisionEngine{}
}

var _ authz.DecisionEngine = (*DefaultDecisionEngine)(nil)

// Evaluate applies all statements from the resolved policies against the request.
// Evaluation Rules:
// 1. Explicit Deny: If ANY matching statement has Effect == Deny, access is immediately DENIED.
// 2. Explicit Allow: If at least one matching statement has Effect == Allow (and no Deny matches), access is ALLOWED.
// 3. Default Deny: If no statements match, access is DENIED.
func (e *DefaultDecisionEngine) Evaluate(ctx context.Context, req authz.Request, policies []authz.Policy) (authz.Verdict, error) {
	if req.Permission == nil || req.Resource == nil || req.Subject == nil {
		return authz.NewDeny("", "invalid request: missing subject, permission, or resource"), nil
	}

	requestedAction := req.Permission.Action()
	requestedURI := req.Resource.URI()

	var matchedAllowPolicyID string
	var matchedAllowSid string

	for _, pol := range policies {
		doc, ok := toPolicyDoc(pol)
		if !ok {
			continue
		}

		for _, stmt := range doc.Statements {
			if !matchesAction(stmt.Actions, requestedAction) {
				continue
			}
			if !matchesResource(stmt.Resources, requestedURI) {
				continue
			}

			// Statement matches!
			if stmt.Effect == authz.EffectDeny {
				return authz.NewDeny(
					doc.ID(),
					fmt.Sprintf("explicit deny by statement %q in policy %q", stmt.Sid, doc.ID()),
				), nil
			}

			if stmt.Effect == authz.EffectAllow && matchedAllowPolicyID == "" {
				matchedAllowPolicyID = doc.ID()
				matchedAllowSid = stmt.Sid
			}
		}
	}

	if matchedAllowPolicyID != "" {
		reason := fmt.Sprintf("allowed by policy %q", matchedAllowPolicyID)
		if matchedAllowSid != "" {
			reason = fmt.Sprintf("allowed by statement %q in policy %q", matchedAllowSid, matchedAllowPolicyID)
		}
		return authz.NewAllow(matchedAllowPolicyID, reason), nil
	}

	return authz.NewDeny("", "default deny: no matching allow rule"), nil
}

func matchesAction(actions []string, targetAction string) bool {
	for _, a := range actions {
		if MatchPattern(a, targetAction) {
			return true
		}
	}
	return false
}

func matchesResource(resources []string, targetURI string) bool {
	for _, r := range resources {
		if MatchPattern(r, targetURI) {
			return true
		}
	}
	return false
}

func toPolicyDoc(p authz.Policy) (PolicyDoc, bool) {
	switch v := p.(type) {
	case PolicyDoc:
		return v, true
	case *PolicyDoc:
		if v != nil {
			return *v, true
		}
	}
	return PolicyDoc{}, false
}
