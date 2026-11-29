package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/davfer/gorfc/oauth/grant"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7636"
)

var (
	ErrCodeNotFound     = errors.New("authorization code not found")
	ErrCodeAlreadyUsed  = errors.New("authorization code already used")
	ErrCodeExpired      = errors.New("authorization code has expired")
	ErrClientMismatch   = errors.New("client_id mismatch for authorization code")
	ErrRedirectMismatch = errors.New("redirect_uri mismatch for authorization code")
)

// AuthCodeService manages authorization code creation, storage, and single-use exchange.
// It satisfies both grant.CodeCreator and grant.CodeExchanger.
type AuthCodeService struct {
	mu    sync.RWMutex
	codes map[string]*grant.AuthorizationCode
	ttl   time.Duration
}

// NewAuthCodeService creates a new AuthCodeService with the specified expiration duration.
func NewAuthCodeService(ttl time.Duration) *AuthCodeService {
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	return &AuthCodeService{
		codes: make(map[string]*grant.AuthorizationCode),
		ttl:   ttl,
	}
}

// CreateCode generates and persists a single-use authorization code for the authenticated subject.
func (s *AuthCodeService) CreateCode(ctx context.Context, req rfc6749.AuthorizationRequest, subject string) (*grant.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("failed to generate random authorization code: %w", err)
	}
	codeStr := "ac_" + hex.EncodeToString(raw)

	expiresAt := time.Now().Add(s.ttl).Unix()

	// Extract optional PKCE parameters from context
	var challenge, method string
	if v, ok := ctx.Value("code_challenge").(string); ok {
		challenge = v
	} else if v, ok := ctx.Value(rfc7636.ParamCodeChallenge).(string); ok {
		challenge = v
	}

	if v, ok := ctx.Value("code_challenge_method").(string); ok {
		method = v
	} else if v, ok := ctx.Value(rfc7636.ParamCodeChallengeMethod).(string); ok {
		method = v
	}

	authCode := &grant.AuthorizationCode{
		Code:                codeStr,
		ClientID:            req.ClientID,
		RedirectURI:         req.RedirectURI,
		Scope:               req.Scope,
		Subject:             subject,
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		ExpiresAt:           expiresAt,
		Used:                false,
	}

	s.codes[codeStr] = authCode
	return authCode, nil
}

// ExchangeCode validates and burns an authorization code, returning its details.
// Reference: RFC 6749 Section 4.1.2 & Section 4.1.3
func (s *AuthCodeService) ExchangeCode(ctx context.Context, code string, clientID string, redirectURI string) (*grant.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ac, exists := s.codes[code]
	if !exists {
		return nil, ErrCodeNotFound
	}

	if ac.Used {
		// Single-use revocation: if code was already used, reject immediately (RFC 6749 Section 4.1.2)
		delete(s.codes, code)
		return nil, ErrCodeAlreadyUsed
	}

	if ac.ExpiresAt > 0 && time.Now().Unix() >= ac.ExpiresAt {
		delete(s.codes, code)
		return nil, ErrCodeExpired
	}

	if clientID != "" && ac.ClientID != clientID {
		return nil, ErrClientMismatch
	}

	if ac.RedirectURI != "" && redirectURI != "" && ac.RedirectURI != redirectURI {
		return nil, ErrRedirectMismatch
	}

	// Burn code
	ac.Used = true
	delete(s.codes, code)

	return ac, nil
}
