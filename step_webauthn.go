package gauss

import (
	"context"
	"errors"

	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

const StepNameWebAuthn = "WebAuthn"

var (
	ErrWebAuthnAssertionRequired  = errors.New("webauthn assertion is required")
	ErrWebAuthnVerificationFailed = errors.New("webauthn verification failed")
	ErrWebAuthnRegistrarRequired  = errors.New("webauthn registrar is required for pairing")
)

// WebAuthnVerifier verifies FIDO2 / WebAuthn assertions during authentication.
type WebAuthnVerifier interface {
	VerifyAssertion(ctx context.Context, ident IdentInfo, assertion map[string]any) (username string, valid bool, err error)
}

// WebAuthnVerifierFunc allows a plain function to act as a WebAuthnVerifier.
type WebAuthnVerifierFunc func(ctx context.Context, ident IdentInfo, assertion map[string]any) (string, bool, error)

func (f WebAuthnVerifierFunc) VerifyAssertion(ctx context.Context, ident IdentInfo, assertion map[string]any) (string, bool, error) {
	return f(ctx, ident, assertion)
}

// WebAuthnRegistrar verifies and persists FIDO2 / WebAuthn passkey registrations (attestations)
// during a WebAuthnModePairing step (e.g., pre-token post-auth enrollment).
type WebAuthnRegistrar interface {
	VerifyRegistration(ctx context.Context, ident IdentInfo, credential map[string]any, label string) error
}

// WebAuthnRegistrarFunc allows a plain function to act as a WebAuthnRegistrar.
type WebAuthnRegistrarFunc func(ctx context.Context, ident IdentInfo, credential map[string]any, label string) error

func (f WebAuthnRegistrarFunc) VerifyRegistration(ctx context.Context, ident IdentInfo, credential map[string]any, label string) error {
	return f(ctx, ident, credential, label)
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
	mode      WebAuthnMode
	verifier  WebAuthnVerifier
	registrar WebAuthnRegistrar
	optional  bool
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

// NewWebAuthnPairingStep constructs a WebAuthnStep in WebAuthnModePairing backed by a WebAuthnRegistrar.
func NewWebAuthnPairingStep(optional bool, registrar WebAuthnRegistrar) *WebAuthnStep {
	return &WebAuthnStep{
		BaseStep:  NewBaseStep(StepNameWebAuthn, []string{StepNameUsername}, nil),
		mode:      WebAuthnModePairing,
		registrar: registrar,
		optional:  optional,
	}
}

// WithRegistrar attaches a WebAuthnRegistrar to an existing WebAuthnStep.
func (s *WebAuthnStep) WithRegistrar(registrar WebAuthnRegistrar) *WebAuthnStep {
	s.registrar = registrar
	return s
}

// IsOptional returns whether this step can be skipped by the user.
func (s *WebAuthnStep) IsOptional() bool {
	return s.optional
}

// Mode returns whether this step is for authentication or pairing.
func (s *WebAuthnStep) Mode() WebAuthnMode {
	return s.mode
}

// Submit evaluates the WebAuthn assertion, registration attestation, or skip action.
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
		// Also accept passkey, credential, or registration object directly
		if v, exists := input["passkey"].(map[string]any); exists {
			assertion = v
		} else if v, exists := input["credential"].(map[string]any); exists {
			assertion = v
		} else if v, exists := input["registration"].(map[string]any); exists {
			assertion = v
		}
	}

	if assertion == nil {
		err := ErrWebAuthnAssertionRequired
		s.SetStatus(FailedStatus(err))
		return err
	}

	if s.mode == WebAuthnModePairing {
		if s.registrar != nil {
			label, _ := input["label"].(string)
			if err := s.registrar.VerifyRegistration(ctx, ident, assertion, label); err != nil {
				s.SetStatus(FailedStatus(err))
				return err
			}
			s.SetClaim("webauthn_paired", true)
			s.SetStatus(FulfilledStatus())
			return nil
		}
		if s.verifier == nil {
			err := ErrWebAuthnRegistrarRequired
			s.SetStatus(FailedStatus(err))
			return err
		}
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
