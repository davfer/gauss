package gauss

import (
	"context"
	"errors"

	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

const StepNameWebAuthn = "WebAuthn"

var (
	ErrWebAuthnAssertionRequired = errors.New("webauthn assertion is required")
	ErrWebAuthnVerificationFailed = errors.New("webauthn verification failed")
)

// WebAuthnVerifier verifies FIDO2 / WebAuthn assertions or registrations.
type WebAuthnVerifier interface {
	VerifyAssertion(ctx context.Context, ident IdentInfo, assertion map[string]any) (username string, valid bool, err error)
}

// WebAuthnVerifierFunc allows a plain function to act as a WebAuthnVerifier.
type WebAuthnVerifierFunc func(ctx context.Context, ident IdentInfo, assertion map[string]any) (string, bool, error)

func (f WebAuthnVerifierFunc) VerifyAssertion(ctx context.Context, ident IdentInfo, assertion map[string]any) (string, bool, error) {
	return f(ctx, ident, assertion)
}

// WebAuthnMode distinguishes passkey authentication from enrollment/pairing.
type WebAuthnMode string

const (
	WebAuthnModeAuthenticate WebAuthnMode = "authenticate"
	WebAuthnModePairing      WebAuthnMode = "pairing"
)

// WebAuthnStep represents a WebAuthn/FIDO passkey challenge or pairing step.
type WebAuthnStep struct {
	BaseStep
	mode     WebAuthnMode
	verifier WebAuthnVerifier
	optional bool
}

// NewWebAuthnStep constructs a WebAuthnStep.
func NewWebAuthnStep(mode WebAuthnMode, optional bool, verifier WebAuthnVerifier) *WebAuthnStep {
	var required []string
	if mode == WebAuthnModePairing {
		required = []string{StepNameUsername}
	}

	return &WebAuthnStep{
		BaseStep: NewBaseStep(StepNameWebAuthn, required, nil),
		mode:     mode,
		verifier: verifier,
		optional: optional,
	}
}

// IsOptional returns whether this step can be skipped by the user.
func (s *WebAuthnStep) IsOptional() bool {
	return s.optional
}

// Mode returns whether this step is for authentication or pairing.
func (s *WebAuthnStep) Mode() WebAuthnMode {
	return s.mode
}

// Submit evaluates the WebAuthn assertion or skip action.
func (s *WebAuthnStep) Submit(ctx context.Context, ident IdentInfo, input map[string]any) error {
	// If optional step and user chooses to skip
	if s.optional {
		if skip, ok := input["skip"].(bool); ok && skip {
			s.SetStatus(SkippedStatus())
			return nil
		}
	}

	assertion, ok := input["assertion"].(map[string]any)
	if !ok {
		// Also accept passkey or credential object directly
		if v, exists := input["passkey"].(map[string]any); exists {
			assertion = v
		} else if v, exists := input["credential"].(map[string]any); exists {
			assertion = v
		}
	}

	if assertion == nil && !s.optional {
		err := ErrWebAuthnAssertionRequired
		s.SetStatus(FailedStatus(err))
		return err
	}

	var resolvedUser string
	if s.verifier != nil {
		user, valid, err := s.verifier.VerifyAssertion(ctx, ident, assertion)
		if err != nil {
			s.SetStatus(FailedStatus(err))
			return err
		}
		if !valid {
			err := ErrWebAuthnVerificationFailed
			s.SetStatus(FailedStatus(err))
			return err
		}
		resolvedUser = user
	}

	if resolvedUser != "" {
		s.SetClaim("username", resolvedUser)
	}

	if s.mode == WebAuthnModePairing {
		s.SetClaim("webauthn_paired", true)
	} else {
		s.SetClaim("webauthn_verified", true)
		s.SetClaim(rfc7519.ClaimAmr, []string{rfc8176.AMRUser, rfc8176.AMRHwk})
	}

	s.SetStatus(FulfilledStatus())
	return nil
}
