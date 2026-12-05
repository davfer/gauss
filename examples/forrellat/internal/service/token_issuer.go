package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/oauth/grant"
	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/oidc/idtoken"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7519"
)

var (
	// ErrMissingSession is returned when an ID token is requested without an authenticated session.
	ErrMissingSession = errors.New("session is required to issue ID token")
	// ErrMissingClientID is returned when clientID is empty.
	ErrMissingClientID = errors.New("client_id is required to issue ID token")
	// ErrNoSigningKey is returned when no signing key is available in JWKSKeyService.
	ErrNoSigningKey = errors.New("no active signing key configured")
)

// TokenIssuer issues digitally signed OpenID Connect ID Tokens conforming to OIDC Core 1.0.
// Reference: OpenID Connect Core 1.0, Section 2 & Section 3.1.3.3
type TokenIssuer struct {
	issuerURI     string
	keyService    *JWKSKeyService
	defaultExpiry time.Duration
}

// NewTokenIssuer constructs a new TokenIssuer with the given Issuer URI and JWKSKeyService.
func NewTokenIssuer(issuerURI string, keyService *JWKSKeyService, defaultExpiry time.Duration) *TokenIssuer {
	if defaultExpiry <= 0 {
		defaultExpiry = 1 * time.Hour
	}
	return &TokenIssuer{
		issuerURI:     issuerURI,
		keyService:    keyService,
		defaultExpiry: defaultExpiry,
	}
}

// IssueIDToken builds and signs an ID Token, satisfying idtoken.IDTokenIssuer.
// Reference: OpenID Connect Core 1.0, Section 3.1.3.3 & Section 3.1.3.6 (at_hash)
func (t *TokenIssuer) IssueIDToken(
	ctx context.Context,
	session identity.Session,
	clientID string,
	nonce string,
	accessToken string,
	code string,
) (string, error) {
	if session == nil {
		return "", ErrMissingSession
	}
	if clientID == "" {
		return "", ErrMissingClientID
	}
	if t.keyService == nil || t.keyService.ActivePrivateKey() == nil {
		return "", ErrNoSigningKey
	}

	now := time.Now().UTC()
	alg := t.keyService.Alg()
	kid := t.keyService.KeyID()

	// 1. Build JOSE Header (RFC 7515 / RFC 7519)
	header := rfc7519.Header{
		Typ: rfc7519.HeaderTypJWT,
		Alg: alg,
		Kid: kid,
	}

	// 2. Build ID Token Claims (OIDC Core 1.0, Section 2)
	claims := map[string]any{
		rfc7519.ClaimIss: t.issuerURI,
		rfc7519.ClaimSub: session.Subject(),
		rfc7519.ClaimAud: clientID,
		rfc7519.ClaimIat: now.Unix(),
		rfc7519.ClaimExp: now.Add(t.defaultExpiry).Unix(),
	}

	if nonce != "" {
		claims[rfc7519.ClaimNonce] = nonce
	}

	if authTime := identity.GetAuthTime(session); authTime > 0 {
		claims[rfc7519.ClaimAuthTime] = authTime
	}

	if acr := identity.GetACR(session); acr != "" {
		claims[rfc7519.ClaimAcr] = acr
	}

	if amr := identity.GetAMR(session); len(amr) > 0 {
		claims[rfc7519.ClaimAmr] = amr
	}

	// Section 3.1.3.6: Access Token Hash (at_hash)
	if accessToken != "" {
		atHash, err := idtoken.ComputeHash(accessToken, alg)
		if err == nil && atHash != "" {
			claims[rfc7519.ClaimAtHash] = atHash
			claims[rfc7519.ClaimAzp] = clientID
		}
	}

	// Section 3.3.2.11: Code Hash (c_hash)
	if code != "" {
		cHash, err := idtoken.ComputeHash(code, alg)
		if err == nil && cHash != "" {
			claims[rfc7519.ClaimCHash] = cHash
			claims[rfc7519.ClaimAzp] = clientID
		}
	}

	// 3. Sign compact JWS via gorfc/rfc7519
	token, err := rfc7519.Sign(t.keyService.ActivePrivateKey(), header, claims)
	if err != nil {
		return "", fmt.Errorf("failed to sign ID token: %w", err)
	}
	return token, nil
}

// IssueToken issues an OAuth 2.0 access token response, satisfying oauth/grant.TokenIssuer.
// Reference: RFC 6749 Section 5.1
func (t *TokenIssuer) IssueToken(ctx context.Context, req rfc6749.TokenRequest, c client.Client) (*rfc6749.TokenResponse, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}
	accessToken := hex.EncodeToString(b)

	return &rfc6749.TokenResponse{
		AccessToken: accessToken,
		TokenType:   rfc6749.TokenTypeBearer,
		ExpiresIn:   int64(t.defaultExpiry.Seconds()),
		Scope:       req.Scope,
	}, nil
}

// IDTokenIssuer returns the idtoken.IDTokenIssuer adapter interface.
func (t *TokenIssuer) IDTokenIssuer() idtoken.IDTokenIssuer {
	return t
}

// Compile-time checks that TokenIssuer satisfies idtoken.IDTokenIssuer and grant.TokenIssuer.
var (
	_ idtoken.IDTokenIssuer = (*TokenIssuer)(nil)
	_ grant.TokenIssuer     = (*TokenIssuer)(nil)
)
