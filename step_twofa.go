package gauss

import (
	"context"
	"errors"

	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

const StepName2FA = "2FA"

var (
	ErrCodeRequired = errors.New("two-factor code is required")
	ErrInvalidCode  = errors.New("invalid two-factor code")
)

// TwoFAVerifier verifies a secondary one-time verification code or TOTP.
type TwoFAVerifier interface {
	Verify2FA(ctx context.Context, username, code string) (bool, error)
}

// TwoFAVerifierFunc allows a plain function to act as a TwoFAVerifier.
type TwoFAVerifierFunc func(ctx context.Context, username, code string) (bool, error)

func (f TwoFAVerifierFunc) Verify2FA(ctx context.Context, username, code string) (bool, error) {
	return f(ctx, username, code)
}

// TwoFAStep collects and verifies a two-factor one-time verification code.
type TwoFAStep struct {
	BaseStep
	verifier TwoFAVerifier
}

// NewTwoFAStep constructs a new 2FA step.
func NewTwoFAStep(verifier TwoFAVerifier) *TwoFAStep {
	return &TwoFAStep{
		BaseStep: NewBaseStep(StepName2FA, []string{StepNameUsername}, nil),
		verifier: verifier,
	}
}

// Submit evaluates the presented two-factor authentication code.
func (s *TwoFAStep) Submit(ctx context.Context, ident IdentInfo, input map[string]any) error {
	var code string
	if v, ok := input["code"].(string); ok {
		code = v
	} else if v, ok := input["otp"].(string); ok {
		code = v
	} else if v, ok := input["totp"].(string); ok {
		code = v
	}

	if code == "" {
		err := ErrCodeRequired
		s.SetStatus(FailedStatus(err))
		return err
	}

	user := ident.User
	if user == "" {
		if u, ok := ident.Claims["username"].(string); ok {
			user = u
		}
	}

	if s.verifier != nil {
		valid, err := s.verifier.Verify2FA(ctx, user, code)
		if err != nil {
			s.SetStatus(FailedStatus(err))
			return err
		}
		if !valid {
			err := ErrInvalidCode
			s.SetStatus(FailedStatus(err))
			return err
		}
	}

	s.SetClaim("2fa_verified", true)
	s.SetClaim(rfc7519.ClaimAmr, []string{rfc8176.AMRMfa, rfc8176.AMROtp})
	s.SetStatus(FulfilledStatus())
	return nil
}
