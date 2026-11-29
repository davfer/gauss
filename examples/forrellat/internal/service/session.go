package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/oidc/userinfo"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/repository"
)

const (
	// DefaultSessionCookieName is the standard cookie name for authenticated sessions.
	DefaultSessionCookieName = "forrellat_session"
)

var (
	// ErrSessionNotFound is returned when the session does not exist.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionExpired is returned when the session has expired.
	ErrSessionExpired = errors.New("session expired")
)

// SessionAdapter wraps a *domain.Session to satisfy gorfc identity session interfaces:
// identity.Session, identity.AuthenticatedSession, and identity.ACRSession.
// Reference: OpenID Connect Core 1.0, Section 2 & Section 3.1.2.1
type SessionAdapter struct {
	session *domain.Session
}

// NewSessionAdapter creates a new SessionAdapter for the given domain.Session.
func NewSessionAdapter(s *domain.Session) *SessionAdapter {
	return &SessionAdapter{session: s}
}

// Subject returns the authenticated principal identifier (sub).
func (a *SessionAdapter) Subject() string {
	if a.session == nil {
		return ""
	}
	return a.session.Subject
}

// AuthTime returns the authentication timestamp as epoch seconds (auth_time).
func (a *SessionAdapter) AuthTime() int64 {
	if a.session == nil {
		return 0
	}
	return a.session.AuthTime.Unix()
}

// ACR returns the Authentication Context Class Reference.
func (a *SessionAdapter) ACR() string {
	if a.session == nil {
		return ""
	}
	return a.session.ACR
}

// AMR returns the Authentication Methods References.
func (a *SessionAdapter) AMR() []string {
	if a.session == nil {
		return nil
	}
	return a.session.AMR
}

// DomainSession returns the underlying domain.Session.
func (a *SessionAdapter) DomainSession() *domain.Session {
	return a.session
}

// Compile-time check that SessionAdapter satisfies gorfc session interfaces.
var (
	_ identity.Session              = (*SessionAdapter)(nil)
	_ identity.AuthenticatedSession = (*SessionAdapter)(nil)
	_ identity.ACRSession           = (*SessionAdapter)(nil)
)

// SessionService manages active authentication sessions and provides the IdentityProvider
// interface required by the OIDC server builder.
type SessionService struct {
	repos      *repository.Repositories
	lifetime   time.Duration
	cookieName string
}

// NewSessionService creates a new SessionService instance.
func NewSessionService(repos *repository.Repositories, lifetime time.Duration) *SessionService {
	if lifetime <= 0 {
		lifetime = 24 * time.Hour
	}
	return &SessionService{
		repos:      repos,
		lifetime:   lifetime,
		cookieName: DefaultSessionCookieName,
	}
}

// SetCookieName sets the name of the session cookie to read.
func (s *SessionService) SetCookieName(name string) {
	if name != "" {
		s.cookieName = name
	}
}

// GetSession extracts and validates the active session for the incoming request,
// satisfying identity.IdentityProvider.
// Returns nil, nil if unauthenticated or expired.
// Reference: OpenID Connect Core 1.0, Section 3.1.2.1
func (s *SessionService) GetSession(ctx context.Context, r *http.Request) (identity.Session, error) {
	if s.repos == nil {
		return nil, nil
	}

	sessionID := s.extractSessionID(r)
	if sessionID == "" {
		return nil, nil
	}

	session, err := s.repos.FindSessionByID(ctx, sessionID)
	if err != nil || session == nil {
		return nil, nil
	}

	// Verify expiration
	if !session.ExpiresAt.IsZero() && time.Now().After(session.ExpiresAt) {
		return nil, nil
	}

	return NewSessionAdapter(session), nil
}

// CreateSession creates and stores a new authenticated session in MongoDB.
func (s *SessionService) CreateSession(ctx context.Context, subject, clientID, acr string, amr []string) (*domain.Session, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, fmt.Errorf("failed to generate random session id: %w", err)
	}
	sessionID := hex.EncodeToString(rawBytes)

	now := time.Now().UTC()
	sess := &domain.Session{
		SessionID: sessionID,
		Subject:   subject,
		ClientID:  clientID,
		ACR:       acr,
		AMR:       amr,
		AuthTime:  now,
		ExpiresAt: now.Add(s.lifetime),
		CreatedAt: now,
	}

	created, err := s.repos.Sessions.Create(ctx, sess)
	if err != nil {
		return nil, fmt.Errorf("failed to persist session: %w", err)
	}

	return created, nil
}

// GetSessionByID retrieves a session entity by session_id.
func (s *SessionService) GetSessionByID(ctx context.Context, sessionID string) (*domain.Session, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}
	sess, err := s.repos.FindSessionByID(ctx, sessionID)
	if err != nil || sess == nil {
		return nil, ErrSessionNotFound
	}
	if !sess.ExpiresAt.IsZero() && time.Now().After(sess.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	return sess, nil
}

// RevokeSession deletes a session by session ID.
func (s *SessionService) RevokeSession(ctx context.Context, sessionID string) error {
	if s.repos == nil {
		return ErrRepositoryUnavailable
	}
	sess, err := s.repos.FindSessionByID(ctx, sessionID)
	if err != nil || sess == nil {
		return nil
	}
	return s.repos.Sessions.Delete(ctx, sess)
}

// IdentityProvider returns the identity.IdentityProvider interface adapter.
func (s *SessionService) IdentityProvider() identity.IdentityProvider {
	return s
}

// extractSessionID extracts the session token from cookie or Authorization header.
func (s *SessionService) extractSessionID(r *http.Request) string {
	if cookie, err := r.Cookie(s.cookieName); err == nil && cookie.Value != "" {
		return cookie.Value
	}

	// Check Authorization: Bearer <session_id>
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}

	// Check X-Session-ID header
	if xSessionID := r.Header.Get("X-Session-ID"); xSessionID != "" {
		return strings.TrimSpace(xSessionID)
	}

	return ""
}

// ValidateAccessToken verifies an access token string or session identifier for UserInfo requests,
// satisfying userinfo.TokenValidator.
// Reference: OpenID Connect Core 1.0, Section 5.3.1
func (s *SessionService) ValidateAccessToken(ctx context.Context, tokenStr string) (string, []string, error) {
	if s.repos == nil {
		return "", nil, ErrRepositoryUnavailable
	}
	sess, err := s.repos.FindSessionByID(ctx, tokenStr)
	if err != nil || sess == nil {
		return "", nil, ErrSessionNotFound
	}
	if !sess.ExpiresAt.IsZero() && time.Now().After(sess.ExpiresAt) {
		return "", nil, ErrSessionExpired
	}
	return sess.Subject, []string{"openid", "profile", "email"}, nil
}

// TokenValidator returns the userinfo.TokenValidator adapter interface.
func (s *SessionService) TokenValidator() userinfo.TokenValidator {
	return s
}

// Compile-time checks that SessionService satisfies IdentityProvider and TokenValidator.
var (
	_ identity.IdentityProvider = (*SessionService)(nil)
	_ userinfo.TokenValidator   = (*SessionService)(nil)
)
