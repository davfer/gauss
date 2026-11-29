package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/davfer/gorfc/oidc/identity"
	"golang.org/x/crypto/bcrypt"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/repository"
)

var (
	// ErrUserNotFound is returned when the requested user does not exist.
	ErrUserNotFound = errors.New("user not found")
	// ErrInvalidUserCredentials is returned when authentication fails.
	ErrInvalidUserCredentials = errors.New("invalid username or password")
)

// UserService manages user principals and provides UserInfo claims according to OIDC Core 1.0.
type UserService struct {
	repos *repository.Repositories
}

// NewUserService creates a new UserService instance.
func NewUserService(repos *repository.Repositories) *UserService {
	return &UserService{repos: repos}
}

// GetUserInfo retrieves UserInfo claims for a subject filtered by granted scopes,
// satisfying identity.UserInfoProvider.
// Reference: OpenID Connect Core 1.0, Section 5.3 & Section 5.4
func (s *UserService) GetUserInfo(ctx context.Context, subject string, scopes []string) (*identity.StandardClaims, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}

	user, err := s.findUser(ctx, subject)
	if err != nil || user == nil {
		return nil, fmt.Errorf("%w: %s", ErrUserNotFound, subject)
	}

	claims := &identity.StandardClaims{
		Subject: subject,
	}

	scopeSet := make(map[string]struct{}, len(scopes))
	for _, sc := range scopes {
		scopeSet[sc] = struct{}{}
	}

	// Reference: OpenID Connect Core 1.0, Section 5.4 (Scope values requesting specific claims)
	if _, ok := scopeSet["profile"]; ok {
		claims.Name = user.Name
		claims.PreferredUsername = user.Username
	}

	if _, ok := scopeSet["email"]; ok {
		claims.Email = user.Email
		claims.EmailVerified = true
	}

	return claims, nil
}

// findUser attempts to find a user by username or email.
func (s *UserService) findUser(ctx context.Context, subject string) (*domain.User, error) {
	if user, err := s.repos.FindUserByUsername(ctx, subject); err == nil && user != nil {
		return user, nil
	}
	if user, err := s.repos.FindUserByEmail(ctx, subject); err == nil && user != nil {
		return user, nil
	}
	return nil, ErrUserNotFound
}

// Authenticate verifies the user's password against the stored bcrypt hash.
func (s *UserService) Authenticate(ctx context.Context, usernameOrEmail, password string) (*domain.User, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}

	user, err := s.findUser(ctx, usernameOrEmail)
	if err != nil || user == nil {
		return nil, ErrInvalidUserCredentials
	}

	if user.PasswordHash == "" {
		return nil, ErrInvalidUserCredentials
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, ErrInvalidUserCredentials
	}

	return user, nil
}

// FindByUsername queries a user by username.
func (s *UserService) FindByUsername(ctx context.Context, username string) (*domain.User, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}
	return s.repos.FindUserByUsername(ctx, username)
}

// FindByEmail queries a user by email.
func (s *UserService) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}
	return s.repos.FindUserByEmail(ctx, email)
}

// UserInfoProvider returns the identity.UserInfoProvider interface adapter.
func (s *UserService) UserInfoProvider() identity.UserInfoProvider {
	return s
}

// Compile-time check that UserService satisfies identity.UserInfoProvider.
var _ identity.UserInfoProvider = (*UserService)(nil)
