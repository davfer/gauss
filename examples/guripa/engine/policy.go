package engine

import (
	"github.com/davfer/guripa/authz"
)

// Statement defines an individual rule inside a policy document.
type Statement struct {
	Sid       string       `json:"sid,omitempty"`
	Effect    authz.Effect `json:"effect"`
	Actions   []string     `json:"actions"`
	Resources []string     `json:"resources"`
}

// PolicyDoc is a concrete implementation of authz.Policy.
type PolicyDoc struct {
	PolicyID    string      `json:"id"`
	PolicyName  string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Statements  []Statement `json:"statements"`
}

var _ authz.Policy = (*PolicyDoc)(nil)

func (p PolicyDoc) ID() string {
	return p.PolicyID
}

func (p PolicyDoc) Name() string {
	return p.PolicyName
}
