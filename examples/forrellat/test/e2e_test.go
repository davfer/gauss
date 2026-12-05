package test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/davfer/gauss"
	oauthAuthz "github.com/davfer/gorfc/oauth/authorize"
	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/oauth/grant"
	oauthToken "github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/oidc"
	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7517"
	"github.com/davfer/gorfc/rfc7519"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/frontend"
	"github.com/davfer/forrellat/internal/service"
)

// mockClientStore satisfies oauthAuthz.ClientStore and oauthToken.ClientAuthenticator
type mockClientStore struct {
	client *mockClient
}

func (m *mockClientStore) GetClient(ctx context.Context, clientID string) (client.Client, error) {
	if clientID == m.client.ClientID() {
		return m.client, nil
	}
	return nil, errors.New("client not found")
}

func (m *mockClientStore) AuthenticateClient(ctx context.Context, r *http.Request) (client.Client, error) {
	return m.client, nil
}

type mockClient struct {
	id     string
	secret string
	uris   []string
}

func (c *mockClient) ClientID() string            { return c.id }
func (c *mockClient) ClientSecret() string        { return c.secret }
func (c *mockClient) RedirectURIs() []string      { return c.uris }
func (c *mockClient) ValidateRedirectURI(uri string) bool {
	for _, u := range c.uris {
		if u == uri {
			return true
		}
	}
	return false
}

// inMemorySessionStore satisfies frontend.SessionCreator and identity.IdentityProvider
type inMemorySessionStore struct {
	sessions map[string]*domain.Session
}

func newInMemorySessionStore() *inMemorySessionStore {
	return &inMemorySessionStore{
		sessions: make(map[string]*domain.Session),
	}
}

func (m *inMemorySessionStore) CreateSession(ctx context.Context, subject, clientID, acr string, amr []string) (*domain.Session, error) {
	sessID := fmt.Sprintf("sess_%d", time.Now().UnixNano())
	sess := &domain.Session{
		SessionID: sessID,
		Subject:   subject,
		ClientID:  clientID,
		ACR:       acr,
		AMR:       amr,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}
	m.sessions[sessID] = sess
	return sess, nil
}

func (m *inMemorySessionStore) GetSession(ctx context.Context, r *http.Request) (identity.Session, error) {
	cookie, err := r.Cookie("forrellat_session")
	if err != nil || cookie.Value == "" {
		return nil, nil
	}

	sess, ok := m.sessions[cookie.Value]
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, nil
	}

	return service.NewSessionAdapter(sess), nil
}

func setupE2EEnvironment(t *testing.T) (*http.ServeMux, *mockClient) {
	t.Helper()

	const issuerURI = "http://localhost:8080"

	testClient := &mockClient{
		id:     "client_cloud_console",
		secret: "secret_123",
		uris:   []string{"https://example.com/oauth/callback"},
	}
	clientStore := &mockClientStore{client: testClient}
	sessionStore := newInMemorySessionStore()

	jwksService, err := service.NewJWKSKeyService()
	if err != nil {
		t.Fatalf("failed to init JWKS service: %v", err)
	}
	tokenIssuer := service.NewTokenIssuer(issuerURI, jwksService, 1*time.Hour)

	// Gauss & Adapter
	gaussEngine := gauss.New(nil)
	gaussAdapter := frontend.NewGaussAdapter(gaussEngine, &gauss.ClientInfo{
		ClientId:   testClient.id,
		ClientName: "Forrellat Identity Hub",
		Verified:   true,
	})

	frontendHandler, err := frontend.NewHandler(frontend.Config{
		SessionCookieName: "forrellat_ident",
		Secure:            false,
		LoginPath:         "/login",
	}, gaussAdapter, nil)
	if err != nil {
		t.Fatalf("failed to init frontend handler: %v", err)
	}
	frontendHandler.SetSessionCreator(sessionStore)

	// Auth code & Token grant
	authCodeService := service.NewAuthCodeService(10 * time.Minute)
	authorizationCodeGrant := grant.NewAuthorizationCodeGrant(authCodeService, tokenIssuer)

	oauthTokenService := oauthToken.NewTokenService(nil)
	oauthTokenService.RegisterGrantHandler(
		rfc6749.GrantTypeAuthorizationCode,
		authorizationCodeGrant,
	)

	// Human interaction handler
	interactionHandler := oauthAuthz.HumanInteractionHandlerFunc(func(w http.ResponseWriter, r *http.Request, req rfc6749.AuthorizationRequest) {
		returnTo := r.URL.RequestURI()
		loginURL := fmt.Sprintf("/login?return_to=%s&client_id=%s", url.QueryEscape(returnTo), url.QueryEscape(req.ClientID))
		http.Redirect(w, r, loginURL, http.StatusFound)
	})

	oidcBuilder := oidc.NewBuilder().
		SetIssuer(issuerURI).
		SetClientStore(clientStore).
		SetIdentityProvider(sessionStore).
		SetIDTokenIssuer(tokenIssuer).
		SetJWKSProvider(jwksService).
		SetTokenService(oauthTokenService, clientStore).
		SetCodeCreator(authCodeService).
		SetHumanInteractionHandler(interactionHandler)

	oidcProvider, err := oidcBuilder.Build()
	if err != nil {
		t.Fatalf("failed to build OIDC provider: %v", err)
	}

	oidcServer := oidc.NewServer(oidcProvider)

	mux := http.NewServeMux()
	mux.Handle(oidc.AuthorizePath, oidcServer)
	mux.Handle(oidc.TokenPath, oidcServer)
	mux.Handle(oidc.JWKSPath, oidcServer)
	mux.Handle("/login", frontendHandler)
	mux.Handle("/login/", frontendHandler)
	mux.Handle("/api/proof", frontendHandler)

	return mux, testClient
}

func TestE2E_AuthorizationCodeFlow_WithGaussInteraction(t *testing.T) {
	mux, testClient := setupE2EEnvironment(t)

	// Step 1: Client navigates to /authorize without being authenticated
	authzQuery := url.Values{
		"response_type": {"code"},
		"client_id":     {testClient.id},
		"redirect_uri":  {testClient.uris[0]},
		"scope":         {"openid profile"},
		"state":         {"state_token_123"},
	}

	req1 := httptest.NewRequest(http.MethodGet, "/authorize?"+authzQuery.Encode(), nil)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	res1 := rec1.Result()
	defer res1.Body.Close()

	if res1.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect from /authorize to login, got %d", res1.StatusCode)
	}

	loc1 := res1.Header.Get("Location")
	if !strings.HasPrefix(loc1, "/login?return_to=") {
		t.Fatalf("expected redirect to /login with return_to, got %q", loc1)
	}

	// Step 2: User opens the redirected /login page
	req2 := httptest.NewRequest(http.MethodGet, loc1, nil)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	res2 := rec2.Result()
	defer res2.Body.Close()

	if res2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /login, got %d", res2.StatusCode)
	}

	// Capture CSRF, Ident, and return_to cookies
	var csrfCookie, identCookie, returnToCookie *http.Cookie
	for _, c := range res2.Cookies() {
		switch c.Name {
		case frontend.CSRFCookieName:
			csrfCookie = c
		case frontend.DefaultSessionCookieName:
			identCookie = c
		case frontend.DefaultReturnToCookieName:
			returnToCookie = c
		}
	}

	if csrfCookie == nil || identCookie == nil || returnToCookie == nil {
		t.Fatalf("missing required cookies on /login visit: csrf=%v, ident=%v, return_to=%v",
			csrfCookie != nil, identCookie != nil, returnToCookie != nil)
	}

	// Step 3: User submits Username to Gauss (/api/proof)
	userPayload := frontend.LoginProofPayload{
		IdentID: identCookie.Value,
		Proofs: []frontend.Proof{
			{Type: "username", User: "alice_e2e@example.com"},
		},
	}
	userBytes, _ := json.Marshal(userPayload)
	req3 := httptest.NewRequest(http.MethodPost, "/api/proof", bytes.NewReader(userBytes))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set(frontend.CSRFHeaderName, csrfCookie.Value)
	req3.AddCookie(csrfCookie)
	req3.AddCookie(identCookie)
	req3.AddCookie(returnToCookie)

	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	res3 := rec3.Result()
	defer res3.Body.Close()

	if res3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on username proof, got %d", res3.StatusCode)
	}

	var userResp frontend.LoginProofResponse
	_ = json.NewDecoder(res3.Body).Decode(&userResp)
	if len(userResp.RequiredProofs) == 0 || userResp.RequiredProofs[0].Type != "password" {
		t.Fatalf("expected Gauss to require password, got: %+v", userResp.RequiredProofs)
	}

	// Step 4: User submits Password to Gauss (/api/proof)
	passPayload := frontend.LoginProofPayload{
		IdentID: identCookie.Value,
		Proofs: []frontend.Proof{
			{Type: "password", Pass: "supersecret"},
		},
	}
	passBytes, _ := json.Marshal(passPayload)
	req4 := httptest.NewRequest(http.MethodPost, "/api/proof", bytes.NewReader(passBytes))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set(frontend.CSRFHeaderName, csrfCookie.Value)
	req4.AddCookie(csrfCookie)
	req4.AddCookie(identCookie)
	req4.AddCookie(returnToCookie)

	rec4 := httptest.NewRecorder()
	mux.ServeHTTP(rec4, req4)
	res4 := rec4.Result()
	defer res4.Body.Close()

	if res4.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on password proof, got %d", res4.StatusCode)
	}

	// Verify authenticated session cookie was set
	var authSessionCookie *http.Cookie
	for _, c := range res4.Cookies() {
		if c.Name == frontend.DefaultAuthSessionCookieName {
			authSessionCookie = c
			break
		}
	}
	if authSessionCookie == nil || authSessionCookie.Value == "" {
		t.Fatal("expected forrellat_session cookie to be issued upon completing Gauss login")
	}

	var passResp frontend.LoginProofResponse
	_ = json.NewDecoder(res4.Body).Decode(&passResp)
	if !strings.HasPrefix(passResp.RedirectTo, "/authorize?") {
		t.Fatalf("expected redirect_to pointing back to /authorize, got %q", passResp.RedirectTo)
	}

	// Step 5: User follows redirect back to /authorize with authenticated session cookie
	req5 := httptest.NewRequest(http.MethodGet, passResp.RedirectTo, nil)
	req5.AddCookie(authSessionCookie)

	rec5 := httptest.NewRecorder()
	mux.ServeHTTP(rec5, req5)
	res5 := rec5.Result()
	defer res5.Body.Close()

	if res5.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect from /authorize with session cookie, got %d", res5.StatusCode)
	}

	finalRedirect := res5.Header.Get("Location")
	redirectParsed, err := url.Parse(finalRedirect)
	if err != nil {
		t.Fatalf("failed to parse client redirect URL: %v", err)
	}

	if redirectParsed.Host != "example.com" || redirectParsed.Path != "/oauth/callback" {
		t.Fatalf("unexpected callback URL: %s", finalRedirect)
	}

	authCode := redirectParsed.Query().Get("code")
	if authCode == "" {
		t.Fatal("expected authorization code in callback query params")
	}
	if redirectParsed.Query().Get("state") != "state_token_123" {
		t.Errorf("expected state 'state_token_123', got %q", redirectParsed.Query().Get("state"))
	}

	// Step 6: Client exchanges authorization code at /token
	tokenForm := url.Values{
		rfc6749.ParamGrantType:    {rfc6749.GrantTypeAuthorizationCode},
		rfc6749.ParamCode:         {authCode},
		rfc6749.ParamClientID:     {testClient.id},
		rfc6749.ParamClientSecret: {testClient.secret},
		rfc6749.ParamRedirectURI:  {testClient.uris[0]},
	}

	req6 := httptest.NewRequest(http.MethodPost, oidc.TokenPath, strings.NewReader(tokenForm.Encode()))
	req6.Header.Set(rfc6749.HeaderContentType, rfc6749.ContentTypeFormUrlEncoded)

	rec6 := httptest.NewRecorder()
	mux.ServeHTTP(rec6, req6)
	res6 := rec6.Result()
	defer res6.Body.Close()

	if res6.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /token, got %d", res6.StatusCode)
	}

	var tokenResp map[string]any
	if err := json.NewDecoder(res6.Body).Decode(&tokenResp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}

	if tokenResp[rfc6749.ParamAccessToken] == nil || tokenResp[rfc6749.ParamAccessToken] == "" {
		t.Error("expected non-empty access_token")
	}
	if tokenResp[rfc6749.ParamTokenType] != rfc6749.TokenTypeBearer {
		t.Errorf("expected token_type %q, got %v", rfc6749.TokenTypeBearer, tokenResp[rfc6749.ParamTokenType])
	}

	// Step 7: Fetch JWKS and verify the signed ID Token using gorfc/rfc7517 & gorfc/rfc7519
	if idTok, ok := tokenResp["id_token"].(string); ok && idTok != "" {
		jwksReq := httptest.NewRequest(http.MethodGet, oidc.JWKSPath, nil)
		jwksRec := httptest.NewRecorder()
		mux.ServeHTTP(jwksRec, jwksReq)
		if jwksRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from %s, got %d", oidc.JWKSPath, jwksRec.Code)
		}
		var jwkSet rfc7517.JWKS
		if err := json.NewDecoder(jwksRec.Body).Decode(&jwkSet); err != nil {
			t.Fatalf("decode JWKS failed: %v", err)
		}
		_, claims, err := rfc7519.Verify(idTok, func(hdr rfc7519.Header) (crypto.PublicKey, error) {
			for _, k := range jwkSet.Keys {
				if k.Kid == hdr.Kid {
					return k.PublicKey()
				}
			}
			return nil, fmt.Errorf("key %q not found in JWKS", hdr.Kid)
		})
		if err != nil {
			t.Fatalf("ID token signature verification failed: %v", err)
		}
		if claims[rfc7519.ClaimSub] != "alice_e2e@example.com" {
			t.Errorf("expected ID token sub 'alice_e2e@example.com', got %v", claims[rfc7519.ClaimSub])
		}
	}
}
