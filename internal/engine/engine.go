package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/davfer/gauss"
	"github.com/davfer/gauss/internal/config"
	"github.com/davfer/gauss/internal/store"
	"github.com/davfer/gorfc/rfc6749"
)

// AuthEngine implements the business logic for authentication flow decision and challenge progression.
type AuthEngine struct {
	store store.SessionStore
	cfg   *config.Config
}

// NewAuthEngine creates a new authentication engine.
func NewAuthEngine(store store.SessionStore, cfg *config.Config) *AuthEngine {
	return &AuthEngine{
		store: store,
		cfg:   cfg,
	}
}

// Init initializes a new authentication flow when a user visits the login provider.
func (e *AuthEngine) Init(ctx context.Context, req *gauss.InitRequest) (*gauss.AuthResult, error) {
	identID := generateID("ident")
	client := e.resolveClient(req.ClientId)

	session := &store.Session{
		IdentID:   identID,
		FlowID:    req.FlowId,
		ClientID:  client.ClientId,
		Client:    client,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(e.cfg.SessionTTL),
	}

	var initialRequired []*gauss.RequiredProof
	if req.LoginHint != "" {
		session.User = strings.ToLower(strings.TrimSpace(req.LoginHint))
		initialRequired = append(initialRequired, &gauss.RequiredProof{
			ProofId: generateID("pfg"),
			Type:    "password",
			User:    session.User,
			Channel: gauss.ChannelAPI,
		})
	} else {
		initialRequired = append(initialRequired, &gauss.RequiredProof{
			ProofId: generateID("pfg"),
			Type:    "username",
			Channel: gauss.ChannelAPI,
		})
	}

	session.RequiredProofs = initialRequired
	if err := e.store.Save(ctx, session); err != nil {
		return nil, fmt.Errorf("engine: failed to save initial session: %w", err)
	}

	return &gauss.AuthResult{
		IdentId:        identID,
		RequiredProofs: initialRequired,
		Client:         client,
		IsComplete:     false,
	}, nil
}

// Authenticate evaluates presented proofs and determines the next challenge or completion.
func (e *AuthEngine) Authenticate(ctx context.Context, payload *gauss.ProofPayload) (*gauss.AuthResult, error) {
	var session *store.Session
	var err error

	if payload.IdentId != "" {
		session, err = e.store.Get(ctx, payload.IdentId)
		if err != nil && err != store.ErrSessionNotFound {
			return nil, fmt.Errorf("engine: error reading session: %w", err)
		}
	}

	if session == nil {
		identID := payload.IdentId
		if identID == "" {
			identID = generateID("ident")
		}
		session = &store.Session{
			IdentID:   identID,
			Client:    e.resolveClient(""),
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(e.cfg.SessionTTL),
		}
	}

	if len(payload.Proofs) == 0 {
		required := []*gauss.RequiredProof{
			{
				ProofId: generateID("pfg"),
				Type:    "username",
				Channel: gauss.ChannelAPI,
			},
		}
		session.RequiredProofs = required
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:        session.IdentID,
			RequiredProofs: required,
			Client:         session.Client,
			IsComplete:     false,
		}, nil
	}

	session.CurrentProofs = append(session.CurrentProofs, payload.Proofs...)

	var usernameProof, passwordProof, mfaProof, passkeyProof, userpassProof *gauss.Proof
	for _, p := range payload.Proofs {
		switch p.Type {
		case "username", "identifier":
			usernameProof = p
		case "password":
			passwordProof = p
		case "mfa":
			mfaProof = p
		case "passkey":
			passkeyProof = p
		case "userpass":
			userpassProof = p
		}
	}

	// 1. Evaluate MFA
	if mfaProof != nil {
		code := strings.TrimSpace(mfaProof.User)
		if code != "123456" && code != "000000" {
			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: session.RequiredProofs,
				Client:         session.Client,
				Error: &gauss.AuthError{
					Code:    "INVALID_MFA",
					Message: "Invalid verification code. Enter 123456.",
				},
				IsComplete: false,
			}, nil
		}

		session.IsComplete = true
		session.RequiredProofs = nil
		session.RedirectTo = "https://example.com/oauth/callback?code=gauss_mfa_success"
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:    session.IdentID,
			RedirectTo: session.RedirectTo,
			Client:     session.Client,
			IsComplete: true,
		}, nil
	}

	// 2. Evaluate Passkey
	if passkeyProof != nil {
		session.IsComplete = true
		session.RequiredProofs = nil
		session.RedirectTo = "https://example.com/oauth/callback?code=gauss_passkey_success"
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:    session.IdentID,
			RedirectTo: session.RedirectTo,
			Client:     session.Client,
			IsComplete: true,
		}, nil
	}

	// 3. Evaluate Username (Home Realm Discovery & Routing)
	if usernameProof != nil {
		username := strings.ToLower(strings.TrimSpace(usernameProof.User))
		if username == "" {
			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: session.RequiredProofs,
				Client:         session.Client,
				Error: &gauss.AuthError{
					Code:    "EMPTY_USERNAME",
					Message: "Username or email cannot be empty.",
				},
				IsComplete: false,
			}, nil
		}
		session.User = username

		// Enterprise Federation check
		if strings.HasSuffix(username, "@corp.com") || strings.Contains(username, "federated") {
			session.IsComplete = true
			session.RedirectTo = fmt.Sprintf("https://idp.corp.com/saml/sso?SAMLRequest=gauss_saml_authn_req&RelayState=%s", session.IdentID)
			_ = e.store.Save(ctx, session)

			return &gauss.AuthResult{
				IdentId:    session.IdentID,
				RedirectTo: session.RedirectTo,
				Client:     session.Client,
				IsComplete: true,
			}, nil
		}

		if strings.Contains(username, "passkey") {
			required := []*gauss.RequiredProof{
				{
					ProofId: generateID("pfg"),
					Type:    "passkey",
					User:    username,
					Channel: gauss.ChannelAPI,
				},
			}
			session.RequiredProofs = required
			_ = e.store.Save(ctx, session)

			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: required,
				Client:         session.Client,
				IsComplete:     false,
			}, nil
		}

		required := []*gauss.RequiredProof{
			{
				ProofId: generateID("pfg"),
				Type:    "password",
				User:    username,
				Channel: gauss.ChannelAPI,
			},
		}
		session.RequiredProofs = required
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:        session.IdentID,
			RequiredProofs: required,
			Client:         session.Client,
			IsComplete:     false,
		}, nil
	}

	// 4. Evaluate Password
	if passwordProof != nil {
		pass := passwordProof.Pass
		user := session.User
		if passwordProof.User != "" {
			user = passwordProof.User
		}

		if len(pass) < 4 {
			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: session.RequiredProofs,
				Client:         session.Client,
				Error: &gauss.AuthError{
					Code:    "INVALID_CREDENTIALS",
					Message: "Invalid password (minimum 4 characters).",
				},
				IsComplete: false,
			}, nil
		}

		if !strings.Contains(user, "nomfa") {
			required := []*gauss.RequiredProof{
				{
					ProofId: generateID("pfg"),
					Type:    "mfa",
					Options: map[string]string{
						"length":    "6",
						"inputType": "numeric",
					},
					Channel: gauss.ChannelAPI,
				},
			}
			session.RequiredProofs = required
			_ = e.store.Save(ctx, session)

			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: required,
				Client:         session.Client,
				IsComplete:     false,
			}, nil
		}

		session.IsComplete = true
		session.RequiredProofs = nil
		session.RedirectTo = "https://example.com/oauth/callback?code=gauss_direct_success"
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:    session.IdentID,
			RedirectTo: session.RedirectTo,
			Client:     session.Client,
			IsComplete: true,
		}, nil
	}

	// 5. UserPass legacy combined proof
	if userpassProof != nil {
		user := strings.ToLower(strings.TrimSpace(userpassProof.User))
		pass := userpassProof.Pass

		if pass == "" {
			required := []*gauss.RequiredProof{
				{
					ProofId: generateID("pfg"),
					Type:    "password",
					User:    user,
					Channel: gauss.ChannelAPI,
				},
			}
			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: required,
				Client:         session.Client,
				IsComplete:     false,
			}, nil
		}

		if len(pass) < 4 {
			return &gauss.AuthResult{
				IdentId:        session.IdentID,
				RequiredProofs: session.RequiredProofs,
				Client:         session.Client,
				Error: &gauss.AuthError{
					Code:    "INVALID_CREDENTIALS",
					Message: "Invalid credentials.",
				},
				IsComplete: false,
			}, nil
		}

		session.IsComplete = true
		session.RedirectTo = "https://example.com/oauth/callback?code=gauss_userpass_success"
		_ = e.store.Save(ctx, session)

		return &gauss.AuthResult{
			IdentId:    session.IdentID,
			RedirectTo: session.RedirectTo,
			Client:     session.Client,
			IsComplete: true,
		}, nil
	}

	return &gauss.AuthResult{
		IdentId:        session.IdentID,
		RequiredProofs: session.RequiredProofs,
		Client:         session.Client,
		Error: &gauss.AuthError{
			Code:    "UNKNOWN_PROOF",
			Message: "Unrecognized proof type submitted.",
		},
		IsComplete: false,
	}, nil
}

// Resume retrieves in-flight challenges for an active session.
func (e *AuthEngine) Resume(ctx context.Context, req *gauss.ResumeRequest) (*gauss.AuthResult, error) {
	session, err := e.store.Get(ctx, req.IdentId)
	if err != nil {
		if err == store.ErrSessionNotFound {
			return e.Init(ctx, &gauss.InitRequest{})
		}
		return nil, fmt.Errorf("engine: error reading session: %w", err)
	}

	return &gauss.AuthResult{
		IdentId:        session.IdentID,
		RequiredProofs: session.RequiredProofs,
		RedirectTo:     session.RedirectTo,
		Client:         session.Client,
		IsComplete:     session.IsComplete,
	}, nil
}

// Cancel terminates an active authentication session.
func (e *AuthEngine) Cancel(ctx context.Context, req *gauss.CancelRequest) (*gauss.CancelResult, error) {
	_ = e.store.Delete(ctx, req.IdentId)
	return &gauss.CancelResult{
		RedirectTo: fmt.Sprintf("https://example.com/oauth/callback?%s=%s&%s=user_cancelled", rfc6749.ParamError, rfc6749.ErrAccessDenied, rfc6749.ParamErrorDescription),
	}, nil
}

func (e *AuthEngine) resolveClient(clientID string) *gauss.ClientInfo {
	if clientID == "" {
		clientID = e.cfg.DefaultClientID
	}

	return &gauss.ClientInfo{
		ClientId:   clientID,
		ClientName: "Generic Identity Provider",
		PolicyUri:  "https://example.com/privacy",
		TosUri:     "https://example.com/terms",
		Verified:   true,
	}
}

func generateID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s_%d_%s", prefix, time.Now().UnixMilli(), hex.EncodeToString(b))
}
