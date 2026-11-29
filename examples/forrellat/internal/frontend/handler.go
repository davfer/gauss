package frontend

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"

	"github.com/davfer/forrellat/internal/domain"
	forrellatweb "github.com/davfer/forrellat/web/forrellat"
	"github.com/davfer/gauss"
)

// Default configurations
const (
	DefaultSessionCookieName     = "forrellat_ident"
	DefaultAuthSessionCookieName = "forrellat_session"
	DefaultReturnToCookieName    = "forrellat_return_to"
	DefaultLoginPath             = "/login"
)

// SessionCreator defines the contract for creating persistent authenticated sessions upon login completion.
type SessionCreator interface {
	CreateSession(ctx context.Context, subject, clientID, acr string, amr []string) (*domain.Session, error)
}

// Config holds frontend renderer and route options.
type Config struct {
	SessionCookieName string
	Secure            bool
	LoginPath         string
	DevMode           bool
}

// Handler serves login routes, CSRF checks, proof APIs, and static assets.
type Handler struct {
	cfg            Config
	provider       Provider
	sessionCreator SessionCreator
	assetsFS       fs.FS
	indexTemplate  *template.Template
	mux            *http.ServeMux
}

// NewHandler initializes a new frontend handler with embedded or custom assets.
func NewHandler(cfg Config, provider Provider, assetsFS fs.FS) (*Handler, error) {
	if cfg.SessionCookieName == "" {
		cfg.SessionCookieName = DefaultSessionCookieName
	}
	if cfg.LoginPath == "" {
		cfg.LoginPath = DefaultLoginPath
	}
	if provider == nil {
		provider = NewDefaultProvider()
	}

	if assetsFS == nil {
		sub, err := fs.Sub(forrellatweb.DistFS, "dist/client")
		if err != nil {
			return nil, fmt.Errorf("failed to locate embedded dist/client: %w", err)
		}
		assetsFS = sub
	}

	tmplBytes, err := fs.ReadFile(assetsFS, "index.html")
	if err != nil {
		return nil, fmt.Errorf("failed to read index.html from assets: %w", err)
	}

	tmpl, err := template.New("index.html").Parse(string(tmplBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to parse index.html template: %w", err)
	}

	h := &Handler{
		cfg:           cfg,
		provider:      provider,
		assetsFS:      assetsFS,
		indexTemplate: tmpl,
		mux:           http.NewServeMux(),
	}

	h.registerRoutes()
	return h, nil
}

// Provider returns the underlying Gauss provider.
func (h *Handler) Provider() Provider {
	return h.provider
}

// SetProvider allows dynamic registration or swapping of the Gauss provider.
func (h *Handler) SetProvider(p Provider) {
	if p != nil {
		h.provider = p
	}
}

// SetSessionCreator configures the session service for establishing authenticated sessions upon completion.
func (h *Handler) SetSessionCreator(sc SessionCreator) {
	h.sessionCreator = sc
}

// ServeHTTP dispatches requests via the internal ServeMux.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) registerRoutes() {
	// 1. Static asset file server
	fileServer := http.FileServer(http.FS(h.assetsFS))
	h.mux.Handle("/assets/", fileServer)
	h.mux.Handle("/favicon.svg", fileServer)
	h.mux.Handle("/icons.svg", fileServer)

	// 2. Login Page rendering
	loginHandler := http.HandlerFunc(h.handleLogin)
	h.mux.Handle(h.cfg.LoginPath, loginHandler)
	if !strings.HasSuffix(h.cfg.LoginPath, "/") {
		h.mux.Handle(h.cfg.LoginPath+"/", loginHandler)
	}

	// 3. Proof submission endpoints
	proofHandler := http.HandlerFunc(h.handleProof)
	h.mux.Handle("/api/proof", proofHandler)
	h.mux.Handle("/login/proof", proofHandler)
}

// handleLogin handles GET /login requests, performs zero-API hydration, and serves index.html.
func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()

	// 0. Preserve return_to parameter if provided (e.g. from OIDC authorization endpoint)
	returnTo := r.URL.Query().Get("return_to")
	if returnTo != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     DefaultReturnToCookieName,
			Value:    returnTo,
			Path:     "/",
			HttpOnly: true,
			Secure:   h.cfg.Secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   1800,
		})
	}

	// 1. Resolve or establish CSRF token
	csrfToken := GetOrSetCSRFToken(w, r, h.cfg.Secure)

	// 2. Resolve or initialize authentication session with the Provider
	var authResult *gauss.AuthResult
	var err error

	cookie, cookieErr := r.Cookie(h.cfg.SessionCookieName)
	if cookieErr == nil && cookie.Value != "" {
		// Resume active session
		authResult, err = h.provider.Resume(ctx, &gauss.ResumeRequest{
			IdentId: cookie.Value,
		})
	}

	if authResult == nil || err != nil || authResult.IdentId == "" {
		// Initialize new flow
		params := make(map[string]string)
		for k, v := range r.URL.Query() {
			if len(v) > 0 {
				params[k] = v[0]
			}
		}

		flowID := r.URL.Query().Get("flow_id")
		if flowID == "" {
			flowID = r.URL.Query().Get("login_challenge")
		}

		authResult, err = h.provider.Init(ctx, &gauss.InitRequest{
			FlowId:     flowID,
			ClientId:   r.URL.Query().Get("client_id"),
			LoginHint:  r.URL.Query().Get("login_hint"),
			Prompt:     r.URL.Query().Get("prompt"),
			Parameters: params,
		})
		if err != nil {
			http.Error(w, "Authentication initialization error", http.StatusInternalServerError)
			return
		}

		// Set session cookie
		if authResult != nil && authResult.IdentId != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     h.cfg.SessionCookieName,
				Value:    authResult.IdentId,
				Path:     "/",
				HttpOnly: true,
				Secure:   h.cfg.Secure,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   3600 * 24,
			})
		}
	}

	// 3. Prepare bootstrap payload for zero-API hydration
	bootstrap := ToBffBootstrap(authResult, csrfToken, r.URL.Path, r.URL.String())
	if returnTo != "" {
		bootstrap.RedirectTo = returnTo
	}
	bootstrapJSON, err := json.Marshal(bootstrap)
	if err != nil {
		http.Error(w, "Failed to marshal bootstrap data", http.StatusInternalServerError)
		return
	}

	data := PageData{
		CSRFToken:        csrfToken,
		BffBootstrapJSON: template.JS(bootstrapJSON),
	}

	// 4. Render HTML template
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.indexTemplate.Execute(w, data)
}

// handleProof handles POST /api/proof and POST /login/proof submissions.
func (h *Handler) handleProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. Anti-CSRF validation
	if !ValidateCSRF(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]string{
				"code":    "CSRF_INVALID",
				"message": "Invalid or missing CSRF token",
			},
		})
		return
	}

	// 2. Decode payload
	var payload LoginProofPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]string{
				"code":    "INVALID_JSON",
				"message": "Malformed request payload",
			},
		})
		return
	}

	// Resolve identId from session cookie if omitted in payload body
	if payload.IdentID == "" {
		if c, err := r.Cookie(h.cfg.SessionCookieName); err == nil {
			payload.IdentID = c.Value
		}
	}

	// 3. Convert to Gauss ProofPayload
	var proofs []*gauss.Proof
	for _, p := range payload.Proofs {
		proofs = append(proofs, &gauss.Proof{
			ProofId:  p.ProofID,
			Type:     p.Type,
			User:     p.User,
			Pass:     p.Pass,
			Metadata: p.Metadata,
		})
	}

	gaussPayload := &gauss.ProofPayload{
		IdentId: payload.IdentID,
		Proofs:  proofs,
	}

	// 4. Evaluate challenge against provider
	authResult, err := h.provider.Authenticate(r.Context(), gaussPayload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]string{
				"code":    "INTERNAL_ERROR",
				"message": err.Error(),
			},
		})
		return
	}

	// 5. Respond with client-formatted response
	clientResp := ToLoginProofResponse(authResult)

	// 6. If flow is complete, establish authenticated session and resolve return_to
	if authResult != nil && authResult.IsComplete {
		subject := authResult.IdentId
		for _, p := range payload.Proofs {
			if p.User != "" {
				subject = p.User
				break
			}
		}

		clientID := "client_cloud_console"
		if authResult.Client != nil && authResult.Client.ClientId != "" {
			clientID = authResult.Client.ClientId
		}

		amr := []string{"pwd"}
		if resolver, ok := h.provider.(interface {
			ResolveIdentity(ctx context.Context, identID string) (*gauss.Identity, error)
		}); ok {
			if id, err := resolver.ResolveIdentity(r.Context(), authResult.IdentId); err == nil && id != nil && len(id.AMR) > 0 {
				amr = id.AMR
			}
		}

		if h.sessionCreator != nil {
			sess, err := h.sessionCreator.CreateSession(r.Context(), subject, clientID, "0", amr)
			if err == nil && sess != nil {
				http.SetCookie(w, &http.Cookie{
					Name:     DefaultAuthSessionCookieName,
					Value:    sess.SessionID,
					Path:     "/",
					HttpOnly: true,
					Secure:   h.cfg.Secure,
					SameSite: http.SameSiteLaxMode,
					MaxAge:   3600 * 24,
				})
			}
		}

		// Resolve return_to if user was redirected from OIDC /authorize
		if retCookie, err := r.Cookie(DefaultReturnToCookieName); err == nil && retCookie.Value != "" {
			clientResp.RedirectTo = retCookie.Value
			// Burn return_to cookie
			http.SetCookie(w, &http.Cookie{
				Name:     DefaultReturnToCookieName,
				Value:    "",
				Path:     "/",
				HttpOnly: true,
				MaxAge:   -1,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if clientResp.Error != nil {
		w.WriteHeader(http.StatusUnauthorized)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(clientResp)
}
