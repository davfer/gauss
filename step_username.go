package gauss

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/davfer/gorfc/rfc6749"
)

const StepNameUsername = "Username"

var (
	ErrUsernameRequired = errors.New("username is required")
	ErrUserNotFound     = errors.New("user not found")
)

// UserLookup abstracts user existence checks.
type UserLookup interface {
	UserExists(ctx context.Context, username string) (bool, error)
}

// UserLookupFunc allows a plain function to act as a UserLookup.
type UserLookupFunc func(ctx context.Context, username string) (bool, error)

func (f UserLookupFunc) UserExists(ctx context.Context, username string) (bool, error) {
	return f(ctx, username)
}

// UsernameStep collects and verifies the user's identifier.
type UsernameStep struct {
	BaseStep
	lookup UserLookup
}

// NewUsernameStep constructs a new UsernameStep.
func NewUsernameStep(lookup UserLookup) *UsernameStep {
	return &UsernameStep{
		BaseStep: NewBaseStep(StepNameUsername, nil, nil),
		lookup:   lookup,
	}
}

// Submit evaluates the presented username or identifier.
func (s *UsernameStep) Submit(ctx context.Context, ident IdentInfo, input map[string]any) error {
	var user string
	if v, ok := input[rfc6749.ParamUsername].(string); ok {
		user = v
	} else if v, ok := input["user"].(string); ok {
		user = v
	} else if v, ok := input["identifier"].(string); ok {
		user = v
	}

	user = strings.TrimSpace(user)
	if user == "" {
		err := ErrUsernameRequired
		s.SetStatus(FailedStatus(err))
		return err
	}

	if s.lookup != nil {
		exists, err := s.lookup.UserExists(ctx, user)
		if err != nil {
			s.SetStatus(FailedStatus(err))
			return err
		}
		if !exists {
			err := fmt.Errorf("%w: %s", ErrUserNotFound, user)
			s.SetStatus(FailedStatus(err))
			return err
		}
	}

	s.SetClaim("username", user)
	s.SetStatus(FulfilledStatus())
	return nil
}
