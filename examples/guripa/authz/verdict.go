package authz

import "fmt"

// Effect represents the authorization outcome: Allow or Deny.
type Effect string

const (
	EffectAllow Effect = "ALLOW"
	EffectDeny  Effect = "DENY"
)

// Verdict encapsulates the evaluation result of an authorization decision.
type Verdict interface {
	// IsAllowed returns true if the request is permitted.
	IsAllowed() bool
	// Effect returns EffectAllow or EffectDeny.
	Effect() Effect
	// Reason returns human-readable diagnostic rationale for the verdict.
	Reason() string
	// MatchedPolicyID returns the ID of the policy that triggered this decision, if any.
	MatchedPolicyID() string
	// Diagnostics returns auxiliary debugging metadata (e.g. evaluated rules, time taken).
	Diagnostics() map[string]any
}

// Request encapsulates all contextual factors evaluated by an authorization decision engine.
type Request struct {
	Subject    Subject
	Permission Permission
	Resource   Resource
	Context    map[string]any
}

// SimpleVerdict is a concrete implementation of Verdict.
type SimpleVerdict struct {
	ResultEffect    Effect
	ReasonMessage   string
	PolicyID        string
	DiagnosticData  map[string]any
}

func (v SimpleVerdict) IsAllowed() bool {
	return v.ResultEffect == EffectAllow
}

func (v SimpleVerdict) Effect() Effect {
	return v.ResultEffect
}

func (v SimpleVerdict) Reason() string {
	return v.ReasonMessage
}

func (v SimpleVerdict) MatchedPolicyID() string {
	return v.PolicyID
}

func (v SimpleVerdict) Diagnostics() map[string]any {
	if v.DiagnosticData == nil {
		return map[string]any{}
	}
	return v.DiagnosticData
}

func (v SimpleVerdict) String() string {
	return fmt.Sprintf("Verdict(%s: %s [Policy: %s])", v.ResultEffect, v.ReasonMessage, v.PolicyID)
}

// NewAllow creates an Allow verdict.
func NewAllow(policyID, reason string) *SimpleVerdict {
	return &SimpleVerdict{
		ResultEffect:  EffectAllow,
		ReasonMessage: reason,
		PolicyID:      policyID,
		DiagnosticData: make(map[string]any),
	}
}

// NewDeny creates a Deny verdict.
func NewDeny(policyID, reason string) *SimpleVerdict {
	return &SimpleVerdict{
		ResultEffect:  EffectDeny,
		ReasonMessage: reason,
		PolicyID:      policyID,
		DiagnosticData: make(map[string]any),
	}
}
