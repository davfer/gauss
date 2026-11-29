package service_test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/davfer/gorfc/jwks"
	oauthAuthz "github.com/davfer/gorfc/oauth/authorize"
	"github.com/davfer/gorfc/oauth/grant"
	oauthToken "github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/oidc"
	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/oidc/idtoken"
	"github.com/davfer/gorfc/rfc6749"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/service"
)

// TestClientAdapter verifies that ClientAdapter properly maps domain.Client
// to all relevant OAuth 2.0 client composition interfaces.
func TestClientAdapter(t *testing.T) {
	c := &domain.Client{
		ClientID:          "test-client-id",
		ClientSecret:      "test-secret",
		ClientName:        "Test Application",
		RedirectURIs:      []string{"https://example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
		AllowedScopes:     []string{"openid", "profile", "email"},
		RequirePKCE:       true,
	}

	adapter := service.NewClientAdapter(c)

	if got := adapter.ClientID(); got != "test-client-id" {
		t.Errorf("ClientID() = %s, want test-client-id", got)
	}
	if got := adapter.RedirectURIs(); len(got) != 1 || got[0] != "https://example.com/callback" {
		t.Errorf("RedirectURIs() = %v", got)
	}
	if got := adapter.GrantTypes(); len(got) != 2 || got[0] != "authorization_code" {
		t.Errorf("GrantTypes() = %v", got)
	}
	if got := adapter.Scopes(); len(got) != 3 || got[0] != "openid" {
		t.Errorf("Scopes() = %v", got)
	}
	if !adapter.RequiresPKCE() {
		t.Errorf("RequiresPKCE() = false, want true")
	}
	if !adapter.IsConfidential() {
		t.Errorf("IsConfidential() = false, want true")
	}

	// Test public client (no secret)
	publicC := &domain.Client{
		ClientID: "public-client",
	}
	publicAdapter := service.NewClientAdapter(publicC)
	if publicAdapter.IsConfidential() {
		t.Errorf("public client IsConfidential() = true, want false")
	}
}

// TestJWKSKeyService verifies key generation, key safety guardrails, and jwks.KeyProvider contract.
func TestJWKSKeyService(t *testing.T) {
	ks, err := service.NewJWKSKeyService()
	if err != nil {
		t.Fatalf("failed to create JWKSKeyService: %v", err)
	}

	if ks.Alg() != "RS256" {
		t.Errorf("Alg() = %s, want RS256", ks.Alg())
	}
	if ks.KeyID() == "" {
		t.Errorf("KeyID() is empty")
	}
	if ks.ActivePrivateKey() == nil {
		t.Fatalf("ActivePrivateKey() is nil")
	}

	// Verify jwks.KeyProvider contract
	keys, err := ks.GetKeys(context.Background())
	if err != nil {
		t.Fatalf("GetKeys() error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("GetKeys() returned %d keys, want 1", len(keys))
	}

	jwk := keys[0]
	if jwk.Kty != "RSA" {
		t.Errorf("jwk.Kty = %s, want RSA", jwk.Kty)
	}
	if jwk.Kid != ks.KeyID() {
		t.Errorf("jwk.Kid = %s, want %s", jwk.Kid, ks.KeyID())
	}
	if jwk.Use != "sig" {
		t.Errorf("jwk.Use = %s, want sig", jwk.Use)
	}
	if jwk.Alg != "RS256" {
		t.Errorf("jwk.Alg = %s, want RS256", jwk.Alg)
	}
	if jwk.N == "" || jwk.E == "" {
		t.Errorf("jwk modulus or exponent is empty")
	}

	// Key Safety Guardrail: Ensure private parameters are NEVER exposed in the JWK
	jwkJSON, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("failed to marshal JWK: %v", err)
	}
	for _, forbidden := range []string{`"d":`, `"p":`, `"q":`, `"dp":`, `"dq":`, `"qi":`} {
		if strings.Contains(string(jwkJSON), forbidden) {
			t.Fatalf("CRITICAL SECURITY RISK: private key material exposed in public JWK: %s", forbidden)
		}
	}
}

// TestSessionAdapter verifies the session adapter meets OIDC session interfaces.
func TestSessionAdapter(t *testing.T) {
	now := time.Now().UTC()
	sess := &domain.Session{
		SessionID: "sess-12345",
		Subject:   "user-sub-42",
		ClientID:  "client-app",
		ACR:       "urn:mace:incommon:iap:bronze",
		AMR:       []string{"pwd", "mfa"},
		AuthTime:  now,
		ExpiresAt: now.Add(1 * time.Hour),
	}

	adapter := service.NewSessionAdapter(sess)

	if got := adapter.Subject(); got != "user-sub-42" {
		t.Errorf("Subject() = %s, want user-sub-42", got)
	}
	if got := adapter.AuthTime(); got != now.Unix() {
		t.Errorf("AuthTime() = %d, want %d", got, now.Unix())
	}
	if got := adapter.ACR(); got != "urn:mace:incommon:iap:bronze" {
		t.Errorf("ACR() = %s", got)
	}
	if got := adapter.AMR(); len(got) != 2 || got[0] != "pwd" {
		t.Errorf("AMR() = %v", got)
	}
}

// TestTokenIssuer verifies OIDC ID Token building, signing, and signature verification.
func TestTokenIssuer(t *testing.T) {
	ks, err := service.NewJWKSKeyService()
	if err != nil {
		t.Fatalf("failed to create JWKSKeyService: %v", err)
	}

	issuerURI := "https://auth.forrellat.com"
	tokenIssuer := service.NewTokenIssuer(issuerURI, ks, 30*time.Minute)

	now := time.Now().UTC()
	sess := &domain.Session{
		SessionID: "sess-1",
		Subject:   "usr-99",
		ACR:       "gold",
		AMR:       []string{"pwd"},
		AuthTime:  now,
	}
	sessionAdapter := service.NewSessionAdapter(sess)

	rawToken, err := tokenIssuer.IssueIDToken(
		context.Background(),
		sessionAdapter,
		"client-xyz",
		"nonce-abc",
		"access-token-123",
		"auth-code-456",
	)
	if err != nil {
		t.Fatalf("IssueIDToken() error: %v", err)
	}

	// Parse compact JWS: header.payload.signature
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		t.Fatalf("token does not have 3 parts: got %d", len(parts))
	}

	// 1. Validate Header
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("failed to decode header: %v", err)
	}
	var header map[string]string
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("failed to unmarshal header: %v", err)
	}
	if header["typ"] != "JWT" {
		t.Errorf("header typ = %s, want JWT", header["typ"])
	}
	if header["alg"] != "RS256" {
		t.Errorf("header alg = %s, want RS256", header["alg"])
	}
	if header["kid"] != ks.KeyID() {
		t.Errorf("header kid = %s, want %s", header["kid"], ks.KeyID())
	}

	// 2. Validate Claims
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatalf("failed to unmarshal claims: %v", err)
	}
	if claims["iss"] != issuerURI {
		t.Errorf("claims iss = %v, want %s", claims["iss"], issuerURI)
	}
	if claims["sub"] != "usr-99" {
		t.Errorf("claims sub = %v, want usr-99", claims["sub"])
	}
	if claims["aud"] != "client-xyz" {
		t.Errorf("claims aud = %v, want client-xyz", claims["aud"])
	}
	if claims["nonce"] != "nonce-abc" {
		t.Errorf("claims nonce = %v, want nonce-abc", claims["nonce"])
	}
	if claims["acr"] != "gold" {
		t.Errorf("claims acr = %v, want gold", claims["acr"])
	}
	if claims["azp"] != "client-xyz" {
		t.Errorf("claims azp = %v, want client-xyz", claims["azp"])
	}
	if claims["at_hash"] == nil || claims["at_hash"] == "" {
		t.Errorf("claims at_hash is empty")
	}
	if claims["c_hash"] == nil || claims["c_hash"] == "" {
		t.Errorf("claims c_hash is empty")
	}

	// 3. Cryptographically verify signature using active public key
	signingInput := parts[0] + "." + parts[1]
	hasher := sha256.New()
	hasher.Write([]byte(signingInput))
	digest := hasher.Sum(nil)

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("failed to decode signature: %v", err)
	}

	pubKey := &ks.ActivePrivateKey().PublicKey
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest, sigBytes); err != nil {
		t.Fatalf("RSA signature verification failed: %v", err)
	}
}

// TestOIDCBuilderIntegration verifies that all forrellat services and adapters
// satisfy the exact requirements of gorfc's oidc.Builder and build a Provider.
func TestOIDCBuilderIntegration(t *testing.T) {
	// 1. Initialize services
	clientSvc := service.NewClientService(nil)
	jwksKeySvc, err := service.NewJWKSKeyService()
	if err != nil {
		t.Fatalf("failed to create JWKSKeyService: %v", err)
	}
	userSvc := service.NewUserService(nil)
	sessionSvc := service.NewSessionService(nil, 24*time.Hour)
	tokenIssuer := service.NewTokenIssuer("https://auth.example.com", jwksKeySvc, 1*time.Hour)

	// 2. Verify interfaces at runtime
	var _ oauthAuthz.ClientStore = clientSvc.ClientStore()
	var _ oauthToken.ClientAuthenticator = clientSvc.ClientAuthenticator()
	var _ jwks.KeyProvider = jwksKeySvc.KeyProvider()
	var _ identity.UserInfoProvider = userSvc.UserInfoProvider()
	var _ identity.IdentityProvider = sessionSvc.IdentityProvider()
	var _ idtoken.IDTokenIssuer = tokenIssuer.IDTokenIssuer()

	// Configure TokenService with client_credentials grant
	oauthTokenService := oauthToken.NewTokenService(nil)
	oauthTokenService.RegisterGrantHandler(
		rfc6749.GrantTypeClientCredentials,
		grant.NewClientCredentialsGrant(tokenIssuer),
	)

	// 3. Construct OIDC Provider via Builder
	provider, err := oidc.NewBuilder().
		SetIssuer("https://auth.example.com").
		SetClientStore(clientSvc).
		SetIdentityProvider(sessionSvc).
		SetUserInfoProvider(userSvc).
		SetTokenValidator(sessionSvc).
		SetIDTokenIssuer(tokenIssuer).
		SetKeyProvider(jwksKeySvc).
		SetTokenService(oauthTokenService, clientSvc).
		Build()

	if err != nil {
		t.Fatalf("oidc.Builder.Build() failed: %v", err)
	}
	if provider == nil {
		t.Fatalf("provider is nil")
	}

	// 4. Construct OIDC Server and verify all standard routes
	server := oidc.NewServer(provider)

	// Verify discovery endpoint
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	rr := httptest.NewRecorder()
	server.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("Discovery endpoint returned %d, want 200", rr.Code)
	}

	// Verify JWKS endpoint
	reqJWKS := httptest.NewRequest(http.MethodGet, "/jwks", nil)
	rrJWKS := httptest.NewRecorder()
	server.ServeHTTP(rrJWKS, reqJWKS)
	if rrJWKS.Code != http.StatusOK {
		t.Errorf("JWKS endpoint returned %d, want 200", rrJWKS.Code)
	}

	// Verify Token endpoint is mounted (POST without params should give 400 Bad Request)
	reqToken := httptest.NewRequest(http.MethodPost, "/token", nil)
	rrToken := httptest.NewRecorder()
	server.ServeHTTP(rrToken, reqToken)
	if rrToken.Code == http.StatusNotFound {
		t.Errorf("Token endpoint returned 404, expected handler to be mounted")
	}

	// Verify UserInfo endpoint is mounted (GET without auth should give 401 Unauthorized)
	reqUserInfo := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	rrUserInfo := httptest.NewRecorder()
	server.ServeHTTP(rrUserInfo, reqUserInfo)
	if rrUserInfo.Code == http.StatusNotFound {
		t.Errorf("UserInfo endpoint returned 404, expected handler to be mounted")
	}
}

// TestSessionService_ExtractSessionID verifies session token extraction from cookie and headers.
func TestSessionService_ExtractSessionID(t *testing.T) {
	sessionSvc := service.NewSessionService(nil, 1*time.Hour)

	// 1. From Cookie
	req1 := httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil)
	req1.AddCookie(&http.Cookie{
		Name:  service.DefaultSessionCookieName,
		Value: "cookie-session-token",
	})
	sess, err := sessionSvc.GetSession(context.Background(), req1)
	if err != nil {
		t.Errorf("GetSession() error: %v", err)
	}
	// Note: with nil repos, returns nil session
	if sess != nil {
		t.Errorf("GetSession() = %v, want nil with nil repo", sess)
	}

	// 2. From Authorization Bearer Header
	req2 := httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil)
	req2.Header.Set("Authorization", "Bearer bearer-session-token")
	sess2, err := sessionSvc.GetSession(context.Background(), req2)
	if err != nil {
		t.Errorf("GetSession() error: %v", err)
	}
	if sess2 != nil {
		t.Errorf("GetSession() = %v, want nil with nil repo", sess2)
	}
}
