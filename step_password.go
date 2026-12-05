package gauss

import (
	"context"
	"errors"

	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

const StepNamePassword = "Password"

var (
	ErrPasswordRequired = errors.New("password is required")
	ErrInvalidPassword  = errors.New("invalid password")
)

// PasswordVerifier checks whether a password matches the user's secret.
type PasswordVerifier interface {
	VerifyPassword(ctx context.Context, username, password string) (bool, error)
}

// PasswordVerifierFunc allows a plain function to act as a PasswordVerifier.
type PasswordVerifierFunc func(ctx context.Context, username, password string) (bool, error)

func (f PasswordVerifierFunc) VerifyPassword(ctx context.Context, username, password string) (bool, error) {
	return f(ctx, username, password)
}

// PasswordStep collects and validates the user's password.
type PasswordStep struct {
	BaseStep
	verifier PasswordVerifier
}

// NewPasswordStep constructs a new PasswordStep requiring Username.
func NewPasswordStep(verifier PasswordVerifier) *PasswordStep {
	return &PasswordStep{
		BaseStep: NewBaseStep(StepNamePassword, []string{StepNameUsername}, nil),
		verifier: verifier,
	}
}

// Submit evaluates the presented password.
func (s *PasswordStep) Submit(ctx context.Context, ident IdentInfo, input map[string]any) error {
	var password string
	if v, ok := input[rfc6749.ParamPassword].(string); ok {
		password = v
	} else if v, ok := input["pass"].(string); ok {
		password = v
	}

	if password == "" {
		err := ErrPasswordRequired
		s.SetStatus(FailedStatus(err))
		return err
	}

	// Resolve username from ident context or input
	user := ident.User
	if user == "" {
		if u, ok := ident.Claims[rfc6749.ParamUsername].(string); ok {
			user = u
		} else if u, ok := input[rfc6749.ParamUsername].(string); ok {
			user = u
		}
	}

	if s.verifier != nil {
		valid, err := s.verifier.VerifyPassword(ctx, user, password)
		if err != nil {
			s.SetStatus(FailedStatus(err))
			return err
		}
		if !valid {
			err := ErrInvalidPassword
			s.SetStatus(FailedStatus(err))
			return err
		}
	}

	s.SetClaim("pwd_verified", true)
	s.SetClaim(rfc7519.ClaimAmr, []string{rfc8176.AMRPwd})
	s.SetStatus(FulfilledStatus())
	return nil
}
