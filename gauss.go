package gauss

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/davfer/gorfc/rfc7519"
)

var (
	ErrSessionNotFound   = errors.New("gauss: session not found")
	ErrStepNotFound      = errors.New("gauss: step not found in active challenge")
	ErrFlowNotCompleted  = errors.New("gauss: authentication flow not yet completed")
)

// Session represents an in-flight authentication challenge state.
type Session struct {
	IdentInfo   IdentInfo
	ActiveSteps []AuthStep
	IsComplete  bool
}

// Gauss orchestrates authentication step resolution, session lifecycles, and identity extraction.
type Gauss struct {
	mu       sync.RWMutex
	decider  LoginSystem
	sessions map[string]*Session
}

// New constructs a Gauss orchestrator with the provided LoginSystem decider.
// If decider is nil, it defaults to NewBasicDecider().
func New(decider LoginSystem) *Gauss {
	if decider == nil {
		decider = NewBasicDecider()
	}
	return &Gauss{
		decider:  decider,
		sessions: make(map[string]*Session),
	}
}

// Decider returns the underlying LoginSystem decider.
func (g *Gauss) Decider() LoginSystem {
	return g.decider
}

// Init initializes a new authentication flow and returns the first required steps.
func (g *Gauss) Init(ctx context.Context, flowID, clientID, loginHint string, params map[string]string) (IdentInfo, []AuthStep, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	identID := "ident_" + randomHex(16)
	ident := IdentInfo{
		ID:         identID,
		ClientID:   clientID,
		FlowID:     flowID,
		User:       loginHint,
		Claims:     make(map[string]any),
		Parameters: params,
		Metadata:   make(map[string]any),
	}

	if loginHint != "" {
		ident = ident.AddClaim("username", loginHint)
	}

	nextSteps, err := g.decider.Decide(ctx, nil, ident)
	if err != nil {
		return ident, nil, err
	}

	sess := &Session{
		IdentInfo:   ident,
		ActiveSteps: nextSteps,
		IsComplete:  len(nextSteps) == 0,
	}
	g.sessions[identID] = sess

	return ident, nextSteps, nil
}

// Resume retrieves the current session state and remaining required steps.
func (g *Gauss) Resume(ctx context.Context, identID string) (IdentInfo, []AuthStep, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	sess, ok := g.sessions[identID]
	if !ok {
		return IdentInfo{}, nil, ErrSessionNotFound
	}

	return sess.IdentInfo, sess.ActiveSteps, nil
}

// Submit submits credentials to the specified active step, verifies it, and progresses the flow.
func (g *Gauss) Submit(ctx context.Context, identID string, stepName string, input map[string]any) (IdentInfo, []AuthStep, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	sess, ok := g.sessions[identID]
	if !ok {
		return IdentInfo{}, nil, ErrSessionNotFound
	}

	// Find the targeted active step
	var targetStep AuthStep
	for _, s := range sess.ActiveSteps {
		if s.Name() == stepName {
			targetStep = s
			break
		}
	}

	if targetStep == nil {
		return sess.IdentInfo, nil, fmt.Errorf("%w: %s", ErrStepNotFound, stepName)
	}

	// Submit input to the step
	if err := targetStep.Submit(ctx, sess.IdentInfo, input); err != nil {
		return sess.IdentInfo, sess.ActiveSteps, err
	}

	// If fulfilled, incorporate claims and record completed step
	if targetStep.Status().IsFulfilled() {
		sess.IdentInfo = sess.IdentInfo.AddCompletedStep(stepName)
		for k, v := range targetStep.SuccessfulClaims() {
			sess.IdentInfo = sess.IdentInfo.AddClaim(k, v)
		}
		if u, ok := sess.IdentInfo.Claims["username"].(string); ok && sess.IdentInfo.User == "" {
			sess.IdentInfo.User = u
		}
	}

	// Let the decider evaluate next steps
	nextSteps, err := g.decider.Decide(ctx, targetStep, sess.IdentInfo)
	if err != nil {
		return sess.IdentInfo, nil, err
	}

	sess.ActiveSteps = nextSteps
	sess.IsComplete = len(nextSteps) == 0

	return sess.IdentInfo, nextSteps, nil
}

// ResolveIdentity extracts the final authenticated Identity once all steps are complete.
func (g *Gauss) ResolveIdentity(ctx context.Context, identID string) (*Identity, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	sess, ok := g.sessions[identID]
	if !ok {
		return nil, ErrSessionNotFound
	}

	if !sess.IsComplete {
		return nil, ErrFlowNotCompleted
	}

	var amr []string
	switch a := sess.IdentInfo.Claims[rfc7519.ClaimAmr].(type) {
	case []string:
		amr = a
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s != "" {
				amr = append(amr, s)
			}
		}
	case string:
		if a != "" {
			amr = []string{a}
		}
	}

	return &Identity{
		Subject:  sess.IdentInfo.User,
		Username: sess.IdentInfo.User,
		Claims:   sess.IdentInfo.Claims,
		AMR:      amr,
		ACR:      "0",
	}, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
