package frontend

import (
	"html/template"
)

// PageData represents the template data injected into index.html during server rendering.
type PageData struct {
	CSRFToken        string
	BffBootstrapJSON template.JS
}

// BffBootstrapData matches the client-side BffBootstrapData interface in bffContext.ts.
type BffBootstrapData struct {
	CSRFToken             string          `json:"csrfToken,omitempty"`
	FlowID                string          `json:"flowId,omitempty"`
	IdentID               string          `json:"identId,omitempty"`
	Client                *ClientInfo     `json:"client,omitempty"`
	RequiredProofs        []RequiredProof `json:"required_proofs,omitempty"`
	InitialRequiredProofs []RequiredProof `json:"initialRequiredProofs,omitempty"`
	RedirectTo            string          `json:"redirect_to,omitempty"`
	Path                  string          `json:"path,omitempty"`
	URL                   string          `json:"url,omitempty"`
}

// ClientInfo matches ClientInfo in types/auth.ts and gauss.ClientInfo.
type ClientInfo struct {
	ClientID   string `json:"clientId"`
	ClientName string `json:"clientName"`
	LogoURL    string `json:"logoUrl,omitempty"`
	PolicyURI  string `json:"policyUri,omitempty"`
	TosURI     string `json:"tosUri,omitempty"`
	Verified   bool   `json:"verified"`
}

// RequiredProof represents a challenge that must be satisfied by the user.
type RequiredProof struct {
	ProofID     string         `json:"proofId"`
	Type        string         `json:"type"`
	User        string         `json:"user,omitempty"`
	Description string         `json:"description,omitempty"`
	Options     map[string]any `json:"options,omitempty"`
	Channel     string         `json:"channel,omitempty"`
}

// Proof represents a credential assertion submitted by the user.
type Proof struct {
	ProofID  string            `json:"proofId,omitempty"`
	Type     string            `json:"type"`
	User     string            `json:"user,omitempty"`
	Pass     string            `json:"pass,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// LoginProofPayload encapsulates the POST /login/proof payload sent from Vue.
type LoginProofPayload struct {
	IdentID string  `json:"identId,omitempty"`
	Proofs  []Proof `json:"proofs"`
}

// AuthError standardizes errors returned across the authentication engine.
type AuthError struct {
	Code    string         `json:"code,omitempty"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// LoginProofResponse matches the POST /login/proof API response.
type LoginProofResponse struct {
	IdentID        string          `json:"identId"`
	RequiredProofs []RequiredProof `json:"required_proofs"`
	RedirectTo     string          `json:"redirect_to,omitempty"`
	Error          *AuthError      `json:"error,omitempty"`
	Message        string          `json:"message,omitempty"`
}
