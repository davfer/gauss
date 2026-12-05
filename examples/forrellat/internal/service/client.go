package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"

	"github.com/davfer/gorfc/oauth/client"
	oauthAuthz "github.com/davfer/gorfc/oauth/authorize"
	oauthToken "github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/rfc6749"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/repository"
)

var (
	// ErrClientNotFound is returned when the client application does not exist.
	ErrClientNotFound = errors.New("client not found")
	// ErrInvalidClientCredentials is returned when client authentication fails.
	ErrInvalidClientCredentials = errors.New("invalid client credentials")
	// ErrRepositoryUnavailable is returned when the underlying database is disconnected.
	ErrRepositoryUnavailable = errors.New("repository unavailable")
)

// ClientAdapter wraps a *domain.Client to satisfy the gorfc client interfaces:
// client.Client, client.ScopedClient, client.RedirectURIClient, client.GrantTypesClient,
// client.PKCEClient, and client.ConfidentialClient.
// Reference: RFC 6749 Section 2.1 & RFC 7636
type ClientAdapter struct {
	client *domain.Client
}

// NewClientAdapter creates a new ClientAdapter for the given domain.Client.
func NewClientAdapter(c *domain.Client) *ClientAdapter {
	return &ClientAdapter{client: c}
}

// ClientID returns the client identifier.
func (a *ClientAdapter) ClientID() string {
	if a.client == nil {
		return ""
	}
	return a.client.ClientID
}

// Scopes returns the authorized scopes for the client.
func (a *ClientAdapter) Scopes() []string {
	if a.client == nil {
		return nil
	}
	return a.client.AllowedScopes
}

// RedirectURIs returns the registered redirect URIs for the client.
func (a *ClientAdapter) RedirectURIs() []string {
	if a.client == nil {
		return nil
	}
	return a.client.RedirectURIs
}

// GrantTypes returns the permitted OAuth 2.0 grant types for the client.
func (a *ClientAdapter) GrantTypes() []string {
	if a.client == nil {
		return nil
	}
	return a.client.AllowedGrantTypes
}

// RequiresPKCE returns true if PKCE is enforced for this client.
func (a *ClientAdapter) RequiresPKCE() bool {
	if a.client == nil {
		return false
	}
	return a.client.RequirePKCE
}

// IsConfidential returns true if the client has a registered client secret.
func (a *ClientAdapter) IsConfidential() bool {
	if a.client == nil {
		return false
	}
	return a.client.ClientSecret != ""
}

// DomainClient returns the underlying domain.Client.
func (a *ClientAdapter) DomainClient() *domain.Client {
	return a.client
}

// Compile-time checks that ClientAdapter implements all gorfc client interfaces.
var (
	_ client.Client             = (*ClientAdapter)(nil)
	_ client.ScopedClient       = (*ClientAdapter)(nil)
	_ client.RedirectURIClient  = (*ClientAdapter)(nil)
	_ client.GrantTypesClient   = (*ClientAdapter)(nil)
	_ client.PKCEClient         = (*ClientAdapter)(nil)
	_ client.ConfidentialClient = (*ClientAdapter)(nil)
)

// ClientService manages OAuth 2.0 / OIDC clients and adapts them to gorfc interfaces.
type ClientService struct {
	repos *repository.Repositories
}

// NewClientService creates a new ClientService instance.
func NewClientService(repos *repository.Repositories) *ClientService {
	return &ClientService{repos: repos}
}

// GetClient retrieves an OAuth 2.0 client by ID, satisfying oauthAuthz.ClientStore.
// Reference: RFC 6749 Section 2
func (s *ClientService) GetClient(ctx context.Context, clientID string) (client.Client, error) {
	if s.repos == nil {
		return nil, ErrRepositoryUnavailable
	}
	c, err := s.repos.FindClientByID(ctx, clientID)
	if err != nil || c == nil {
		return nil, fmt.Errorf("%w: %s", ErrClientNotFound, clientID)
	}
	return NewClientAdapter(c), nil
}

// AuthenticateClient authenticates the client via HTTP Basic Auth or POST body parameters,
// satisfying oauthToken.ClientAuthenticator.
// Reference: RFC 6749 Section 2.3.1
func (s *ClientService) AuthenticateClient(ctx context.Context, r *http.Request) (client.Client, error) {
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID = r.FormValue(rfc6749.ParamClientID)
		clientSecret = r.FormValue(rfc6749.ParamClientSecret)
	}

	if clientID == "" {
		return nil, ErrInvalidClientCredentials
	}

	c, err := s.GetClient(ctx, clientID)
	if err != nil {
		return nil, ErrInvalidClientCredentials
	}

	adapter, ok := c.(*ClientAdapter)
	if !ok || adapter.client == nil {
		return nil, ErrInvalidClientCredentials
	}

	// For confidential clients, verify the secret in constant time.
	if adapter.IsConfidential() {
		if subtle.ConstantTimeCompare([]byte(adapter.client.ClientSecret), []byte(clientSecret)) != 1 {
			return nil, ErrInvalidClientCredentials
		}
	}

	return c, nil
}

// ClientStore returns the oauthAuthz.ClientStore interface adapter.
func (s *ClientService) ClientStore() oauthAuthz.ClientStore {
	return s
}

// ClientAuthenticator returns the oauthToken.ClientAuthenticator interface adapter.
func (s *ClientService) ClientAuthenticator() oauthToken.ClientAuthenticator {
	return s
}

// Compile-time checks that ClientService implements ClientStore and ClientAuthenticator.
var (
	_ oauthAuthz.ClientStore       = (*ClientService)(nil)
	_ oauthToken.ClientAuthenticator = (*ClientService)(nil)
)
