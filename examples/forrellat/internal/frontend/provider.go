package frontend

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"

	"github.com/davfer/gauss"
)

// Provider abstracts the authentication and identity step engine.
// Its signature matches gauss.ExternalProvider from github.com/davfer/gauss.
type Provider interface {
	Init(ctx context.Context, req *gauss.InitRequest) (*gauss.AuthResult, error)
	Authenticate(ctx context.Context, payload *gauss.ProofPayload) (*gauss.AuthResult, error)
	Resume(ctx context.Context, req *gauss.ResumeRequest) (*gauss.AuthResult, error)
	Cancel(ctx context.Context, req *gauss.CancelRequest) (*gauss.CancelResult, error)
}

// DefaultProvider is a built-in in-memory challenge provider used when Gauss is not yet externally connected.
type DefaultProvider struct {
	mu       sync.RWMutex
	sessions map[string]*gauss.AuthResult
}

// NewDefaultProvider returns a new in-memory challenge provider.
func NewDefaultProvider() *DefaultProvider {
	return &DefaultProvider{
		sessions: make(map[string]*gauss.AuthResult),
	}
}

// Init initializes a new authentication challenge flow.
func (p *DefaultProvider) Init(ctx context.Context, req *gauss.InitRequest) (*gauss.AuthResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	identID := "ident_" + randomHex(12)

	client := &gauss.ClientInfo{
		ClientId:   "client_cloud_console",
		ClientName: "Forrellat Identity Hub",
		LogoUrl:    "https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60",
		PolicyUri:  "https://example.com/privacy",
		TosUri:     "https://example.com/terms",
		Verified:   true,
	}
	if req != nil && req.ClientId != "" {
		client.ClientId = req.ClientId
	}

	result := &gauss.AuthResult{
		IdentId: identID,
		RequiredProofs: []*gauss.RequiredProof{
			{
				ProofId:     "proof_req_username",
				Type:        "username",
				Description: "Enter your username or email address",
			},
		},
		Client:     client,
		IsComplete: false,
	}

	p.sessions[identID] = result
	return result, nil
}

// Resume retrieves the current challenge state for an active session.
func (p *DefaultProvider) Resume(ctx context.Context, req *gauss.ResumeRequest) (*gauss.AuthResult, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if req == nil || req.IdentId == "" {
		return p.Init(ctx, nil)
	}

	if session, ok := p.sessions[req.IdentId]; ok {
		return session, nil
	}

	// If session expired or unknown, initialize a new one
	return p.Init(ctx, nil)
}

// Authenticate evaluates submitted proofs and progresses the challenge state machine.
func (p *DefaultProvider) Authenticate(ctx context.Context, payload *gauss.ProofPayload) (*gauss.AuthResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if payload == nil || payload.IdentId == "" {
		return &gauss.AuthResult{
			Error: &gauss.AuthError{
				Code:    "INVALID_REQUEST",
				Message: "Missing session identId",
			},
		}, nil
	}

	session, exists := p.sessions[payload.IdentId]
	if !exists {
		return &gauss.AuthResult{
			Error: &gauss.AuthError{
				Code:    "SESSION_EXPIRED",
				Message: "Authentication session expired or not found",
			},
		}, nil
	}

	// Inspect submitted proof
	for _, pr := range payload.Proofs {
		switch pr.Type {
		case "username", "identifier":
			// Progress to password step
			session.RequiredProofs = []*gauss.RequiredProof{
				{
					ProofId:     "proof_req_password",
					Type:        "password",
					User:        pr.User,
					Description: "Enter the password for " + pr.User,
				},
			}
			return session, nil

		case "password":
			// Password received; finish authentication
			session.RequiredProofs = nil
			session.IsComplete = true
			session.RedirectTo = "/"
			return session, nil

		case "userpass":
			// Single-step username + password
			session.RequiredProofs = nil
			session.IsComplete = true
			session.RedirectTo = "/"
			return session, nil
		}
	}

	return session, nil
}

// Cancel terminates the session and returns redirect URL.
func (p *DefaultProvider) Cancel(ctx context.Context, req *gauss.CancelRequest) (*gauss.CancelResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if req != nil && req.IdentId != "" {
		delete(p.sessions, req.IdentId)
	}

	return &gauss.CancelResult{RedirectTo: "/login"}, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ToBffBootstrap converts a gauss.AuthResult into a BffBootstrapData structure for template injection.
func ToBffBootstrap(res *gauss.AuthResult, csrfToken, path, rawURL string) *BffBootstrapData {
	if res == nil {
		return &BffBootstrapData{
			CSRFToken: csrfToken,
			Path:      path,
			URL:       rawURL,
		}
	}

	data := &BffBootstrapData{
		CSRFToken:  csrfToken,
		IdentID:    res.IdentId,
		RedirectTo: res.RedirectTo,
		Path:       path,
		URL:        rawURL,
	}

	if res.Client != nil {
		data.Client = &ClientInfo{
			ClientID:   res.Client.ClientId,
			ClientName: res.Client.ClientName,
			LogoURL:    res.Client.LogoUrl,
			PolicyURI:  res.Client.PolicyUri,
			TosURI:     res.Client.TosUri,
			Verified:   res.Client.Verified,
		}
	}

	for _, rp := range res.RequiredProofs {
		var opts map[string]any
		if len(rp.Options) > 0 {
			opts = make(map[string]any, len(rp.Options))
			for k, v := range rp.Options {
				opts[k] = v
			}
		}
		data.RequiredProofs = append(data.RequiredProofs, RequiredProof{
			ProofID:     rp.ProofId,
			Type:        rp.Type,
			User:        rp.User,
			Description: rp.Description,
			Options:     opts,
			Channel:     rp.Channel,
		})
	}
	data.InitialRequiredProofs = data.RequiredProofs

	return data
}

// ToLoginProofResponse converts a gauss.AuthResult to a client LoginProofResponse.
func ToLoginProofResponse(res *gauss.AuthResult) *LoginProofResponse {
	if res == nil {
		return &LoginProofResponse{}
	}

	resp := &LoginProofResponse{
		IdentID:    res.IdentId,
		RedirectTo: res.RedirectTo,
	}

	for _, rp := range res.RequiredProofs {
		var opts map[string]any
		if len(rp.Options) > 0 {
			opts = make(map[string]any, len(rp.Options))
			for k, v := range rp.Options {
				opts[k] = v
			}
		}
		resp.RequiredProofs = append(resp.RequiredProofs, RequiredProof{
			ProofID:     rp.ProofId,
			Type:        rp.Type,
			User:        rp.User,
			Description: rp.Description,
			Options:     opts,
			Channel:     rp.Channel,
		})
	}

	if res.Error != nil {
		var details map[string]any
		if len(res.Error.Details) > 0 {
			details = make(map[string]any, len(res.Error.Details))
			for k, v := range res.Error.Details {
				details[k] = v
			}
		}
		resp.Error = &AuthError{
			Code:    res.Error.Code,
			Message: res.Error.Message,
			Details: details,
		}
	}

	return resp
}
