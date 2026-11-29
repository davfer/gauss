package service

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/oauth/grant"
	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/oidc/idtoken"
	"github.com/davfer/gorfc/rfc6749"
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
	header := map[string]string{
		"typ": "JWT",
		"alg": alg,
		"kid": kid,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JOSE header: %w", err)
	}

	// 2. Build ID Token Claims (OIDC Core 1.0, Section 2)
	claims := map[string]any{
		"iss": t.issuerURI,
		"sub": session.Subject(),
		"aud": clientID,
		"iat": now.Unix(),
		"exp": now.Add(t.defaultExpiry).Unix(),
	}

	if nonce != "" {
		claims["nonce"] = nonce
	}

	if authTime := identity.GetAuthTime(session); authTime > 0 {
		claims["auth_time"] = authTime
	}

	if acr := identity.GetACR(session); acr != "" {
		claims["acr"] = acr
	}

	if amr := identity.GetAMR(session); len(amr) > 0 {
		claims["amr"] = amr
	}

	// Section 3.1.3.6: Access Token Hash (at_hash)
	if accessToken != "" {
		atHash, err := idtoken.ComputeHash(accessToken, alg)
		if err == nil && atHash != "" {
			claims["at_hash"] = atHash
			claims["azp"] = clientID
		}
	}

	// Section 3.3.2.11: Code Hash (c_hash)
	if code != "" {
		cHash, err := idtoken.ComputeHash(code, alg)
		if err == nil && cHash != "" {
			claims["c_hash"] = cHash
			claims["azp"] = clientID
		}
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal ID token claims: %w", err)
	}

	// 3. Encode header and claims
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := encodedHeader + "." + encodedClaims

	// 4. Sign using RSA-SHA256 (RS256)
	hasher := sha256.New()
	hasher.Write([]byte(signingInput))
	digest := hasher.Sum(nil)

	signature, err := rsa.SignPKCS1v15(rand.Reader, t.keyService.ActivePrivateKey(), crypto.SHA256, digest)
	if err != nil {
		return "", fmt.Errorf("failed to sign ID token: %w", err)
	}

	encodedSignature := base64.RawURLEncoding.EncodeToString(signature)

	// 5. Assemble compact JWS
	return signingInput + "." + encodedSignature, nil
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
		TokenType:   "Bearer",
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
