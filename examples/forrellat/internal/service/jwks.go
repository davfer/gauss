package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/davfer/gorfc/jwks"
	"github.com/davfer/gorfc/rfc7517"
	"github.com/davfer/gorfc/rfc7518"
)

// JWKSKeyService manages cryptographic keys and provides public JWK sets conforming to RFC 7517.
// It also provides the active signing key for OIDC ID Token issuance.
// Reference: RFC 7517 Section 5 & RFC 7518 Section 3.1
type JWKSKeyService struct {
	mu        sync.RWMutex
	activeKey *rsa.PrivateKey
	keyID     string
	alg       string
	publicJWK rfc7517.JWK
}

// NewJWKSKeyService initializes a new JWKSKeyService generating a default 2048-bit RSA key pair.
func NewJWKSKeyService() (*JWKSKeyService, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA private key: %w", err)
	}

	// Generate deterministic key ID from public modulus hash
	h := sha256.Sum256(privKey.N.Bytes())
	kid := hex.EncodeToString(h[:8])

	return NewJWKSKeyServiceWithKey(privKey, kid)
}

// NewJWKSKeyServiceWithKey initializes a JWKSKeyService with the provided RSA private key and key ID.
// Crucially, it extracts ONLY the public components for the JWKS endpoint, enforcing key safety guardrails.
func NewJWKSKeyServiceWithKey(privKey *rsa.PrivateKey, kid string) (*JWKSKeyService, error) {
	if privKey == nil {
		return nil, fmt.Errorf("private key cannot be nil")
	}

	// Extract public JWK representation (stripping private components d, p, q, dp, dq, qi)
	pubJWK, err := jwks.KeyToJWK(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to convert key to JWK: %w", err)
	}

	pubJWK.Kid = kid
	pubJWK.Use = rfc7517.UseSig
	pubJWK.Alg = rfc7518.AlgRS256

	return &JWKSKeyService{
		activeKey: privKey,
		keyID:     kid,
		alg:       rfc7518.AlgRS256,
		publicJWK: pubJWK,
	}, nil
}

// GetKeys returns the public JWK set, satisfying jwks.KeyProvider.
// Reference: RFC 7517 Section 5
func (s *JWKSKeyService) GetKeys(ctx context.Context) ([]rfc7517.JWK, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return []rfc7517.JWK{s.publicJWK}, nil
}

// ActivePrivateKey returns the active RSA private key used for digital signatures.
// Guardrail note: This is internal to the service and must NEVER be serialized over HTTP.
func (s *JWKSKeyService) ActivePrivateKey() *rsa.PrivateKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeKey
}

// KeyID returns the active key identifier (kid).
func (s *JWKSKeyService) KeyID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyID
}

// Alg returns the signing algorithm name (e.g. "RS256").
func (s *JWKSKeyService) Alg() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.alg
}

// KeyProvider returns the jwks.KeyProvider adapter interface.
func (s *JWKSKeyService) KeyProvider() jwks.KeyProvider {
	return s
}

// Compile-time check that JWKSKeyService satisfies jwks.KeyProvider.
var _ jwks.KeyProvider = (*JWKSKeyService)(nil)
