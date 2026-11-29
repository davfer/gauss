package frontend

import (
	"context"
	"strings"

	"github.com/davfer/gauss"
)

// GaussAdapter bridges the pure gauss.Gauss domain orchestrator to the Forrellat frontend Provider interface.
type GaussAdapter struct {
	gauss      *gauss.Gauss
	clientInfo *gauss.ClientInfo
}

// NewGaussAdapter creates an adapter connecting Gauss to Forrellat's frontend rendering engine.
func NewGaussAdapter(g *gauss.Gauss, defaultClient *gauss.ClientInfo) *GaussAdapter {
	if defaultClient == nil {
		defaultClient = &gauss.ClientInfo{
			ClientId:   "client_cloud_console",
			ClientName: "Forrellat Identity Hub",
			LogoUrl:    "https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60",
			PolicyUri:  "https://example.com/privacy",
			TosUri:     "https://example.com/terms",
			Verified:   true,
		}
	}
	return &GaussAdapter{
		gauss:      g,
		clientInfo: defaultClient,
	}
}

// Init initializes an authentication flow in Gauss and maps steps to Forrellat's AuthResult format.
func (a *GaussAdapter) Init(ctx context.Context, req *gauss.InitRequest) (*gauss.AuthResult, error) {
	var flowID, clientID, loginHint string
	var params map[string]string

	if req != nil {
		flowID = req.FlowId
		clientID = req.ClientId
		loginHint = req.LoginHint
		params = req.Parameters
	}

	ident, steps, err := a.gauss.Init(ctx, flowID, clientID, loginHint, params)
	if err != nil {
		return &gauss.AuthResult{
			Error: &gauss.AuthError{
				Code:    "INIT_ERROR",
				Message: err.Error(),
			},
		}, nil
	}

	return a.toAuthResult(ident, steps, nil), nil
}

// Resume retrieves the active in-flight challenge state from Gauss.
func (a *GaussAdapter) Resume(ctx context.Context, req *gauss.ResumeRequest) (*gauss.AuthResult, error) {
	if req == nil || req.IdentId == "" {
		return a.Init(ctx, nil)
	}

	ident, steps, err := a.gauss.Resume(ctx, req.IdentId)
	if err != nil {
		return a.Init(ctx, nil)
	}

	return a.toAuthResult(ident, steps, nil), nil
}

// Authenticate maps submitted client proofs to active Gauss steps and progresses the flow.
func (a *GaussAdapter) Authenticate(ctx context.Context, payload *gauss.ProofPayload) (*gauss.AuthResult, error) {
	if payload == nil || payload.IdentId == "" {
		return &gauss.AuthResult{
			Error: &gauss.AuthError{
				Code:    "INVALID_REQUEST",
				Message: "ident_id is required",
			},
		}, nil
	}

	identID := payload.IdentId
	var lastIdent gauss.IdentInfo
	var lastSteps []gauss.AuthStep

	for _, p := range payload.Proofs {
		stepName := mapProofTypeToStepName(p.Type)
		input := make(map[string]any)
		if p.User != "" {
			input["username"] = p.User
			input["user"] = p.User
			input["code"] = p.User // for MFA
		}
		if p.Pass != "" {
			input["password"] = p.Pass
			input["pass"] = p.Pass
		}
		for k, v := range p.Metadata {
			input[k] = v
		}

		ident, nextSteps, err := a.gauss.Submit(ctx, identID, stepName, input)
		if err != nil {
			return &gauss.AuthResult{
				IdentId: identID,
				Error: &gauss.AuthError{
					Code:    "AUTHENTICATION_FAILED",
					Message: err.Error(),
				},
				RequiredProofs: stepsToRequiredProofs(nextSteps),
			}, nil
		}

		lastIdent = ident
		lastSteps = nextSteps
	}

	return a.toAuthResult(lastIdent, lastSteps, nil), nil
}

// Cancel terminates the session and returns redirect URL.
func (a *GaussAdapter) Cancel(ctx context.Context, req *gauss.CancelRequest) (*gauss.CancelResult, error) {
	return &gauss.CancelResult{RedirectTo: "/login"}, nil
}

// ResolveIdentity resolves the final authenticated identity and AMR references from Gauss.
func (a *GaussAdapter) ResolveIdentity(ctx context.Context, identID string) (*gauss.Identity, error) {
	return a.gauss.ResolveIdentity(ctx, identID)
}

func (a *GaussAdapter) toAuthResult(ident gauss.IdentInfo, steps []gauss.AuthStep, authErr *gauss.AuthError) *gauss.AuthResult {
	isComplete := len(steps) == 0
	var redirect string
	if isComplete {
		redirect = "/"
	}

	return &gauss.AuthResult{
		IdentId:        ident.ID,
		RequiredProofs: stepsToRequiredProofs(steps),
		Client:         a.clientInfo,
		RedirectTo:     redirect,
		IsComplete:     isComplete,
		Error:          authErr,
	}
}

func stepsToRequiredProofs(stepList []gauss.AuthStep) []*gauss.RequiredProof {
	var reqs []*gauss.RequiredProof
	for _, s := range stepList {
		channel := s.Channel()
		if channel == "" {
			channel = gauss.ChannelAPI
		}
		reqs = append(reqs, &gauss.RequiredProof{
			ProofId:     "proof_" + strings.ToLower(s.Name()),
			Type:        mapStepNameToProofType(s.Name()),
			Description: "Please complete " + s.Name(),
			Channel:     channel,
		})
	}
	return reqs
}

func mapProofTypeToStepName(proofType string) string {
	switch strings.ToLower(proofType) {
	case "username", "identifier":
		return gauss.StepNameUsername
	case "password":
		return gauss.StepNamePassword
	case "mfa", "2fa", "totp":
		return gauss.StepName2FA
	case "webauthn", "passkey", "fido":
		return gauss.StepNameWebAuthn
	default:
		return proofType
	}
}

func mapStepNameToProofType(stepName string) string {
	switch stepName {
	case gauss.StepNameUsername:
		return "username"
	case gauss.StepNamePassword:
		return "password"
	case gauss.StepName2FA:
		return "mfa"
	case gauss.StepNameWebAuthn:
		return "passkey"
	default:
		return strings.ToLower(stepName)
	}
}
