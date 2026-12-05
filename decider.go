package gauss

import (
	"context"
	"fmt"
)

// DeciderPolicy controls dynamic step decision policies such as MFA requirements and WebAuthn pairing prompts.
type DeciderPolicy struct {
	// Requires2FA determines whether the authenticated user must satisfy a secondary factor.
	Requires2FA func(ctx context.Context, ident IdentInfo) bool
	// PromptWebAuthnPairing determines whether to suggest WebAuthn passkey enrollment post-authentication.
	PromptWebAuthnPairing func(ctx context.Context, ident IdentInfo) bool
}

// StepHandlerFunc defines a function signature for handling step progression in Decider.
type StepHandlerFunc func(ctx context.Context, currentStep AuthStep, ident IdentInfo) ([]AuthStep, error)

// BasicDecider implements the opinionated 4-phase authentication algorithm.
//
// Algorithm Phases:
// 1. Initial Step: Offer Username, FIDO / WebAuthn passkey.
// 2. User Proofed: Once username is proved, provide possible authentications (Password, etc.).
// 3. Additional Steps: Once primary credentials pass, check if secondary steps are required (2FA/TOTP).
// 4. Post-Auth Pairing: Prompt optional WebAuthn pairing before completion.
type BasicDecider struct {
	Policy DeciderPolicy

	// Pluggable verifiers
	UserLookup        UserLookup
	PasswordVerifier  PasswordVerifier
	TwoFAVerifier     TwoFAVerifier
	WebAuthnVerifier  WebAuthnVerifier
	WebAuthnRegistrar WebAuthnRegistrar

	// Custom step handlers for open-closed extensibility
	customHandlers map[string]StepHandlerFunc
}

// NewBasicDecider constructs a new BasicDecider with sensible defaults.
func NewBasicDecider() *BasicDecider {
	return &BasicDecider{
		Policy: DeciderPolicy{
			Requires2FA: func(ctx context.Context, ident IdentInfo) bool {
				// Default: check if "mfa_required" claim or parameter is set
				if req, ok := ident.Claims["mfa_required"].(bool); ok {
					return req
				}
				if ident.Parameters["acr_values"] == "mfa" {
					return true
				}
				return false
			},
			PromptWebAuthnPairing: func(ctx context.Context, ident IdentInfo) bool {
				// Default: if passkey was not used and not already paired, suggest pairing
				if ident.HasCompleted(StepNameWebAuthn) {
					return false
				}
				return ident.Claims["prompt_pairing"] == true
			},
		},
		customHandlers: make(map[string]StepHandlerFunc),
	}
}

// RegisterCustomStep registers a handler for an additional or third-party step name.
func (d *BasicDecider) RegisterCustomStep(stepName string, handler StepHandlerFunc) {
	d.customHandlers[stepName] = handler
}

// Decide evaluates the current step status and determines the next required AuthStep(s).
func (d *BasicDecider) Decide(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	if currentStep == nil {
		return d.handleInitialStep(ctx, identInfo)
	}

	if !currentStep.Status().IsFulfilled() {
		next, err := d.handleUnfulfilledStep(ctx, currentStep, identInfo)
		if err != nil || next != nil {
			return next, err
		}
	}

	// Check if a custom step handler was registered
	if handler, exists := d.customHandlers[currentStep.Name()]; exists {
		return handler(ctx, currentStep, identInfo)
	}

	switch currentStep.Name() {
	case StepNameUsername:
		return d.handleUsernameStep(ctx, currentStep, identInfo)
	case StepNamePassword:
		return d.handlePasswordStep(ctx, currentStep, identInfo)
	case StepName2FA:
		return d.handleTwoFARequiredStep(ctx, currentStep, identInfo)
	case StepNameWebAuthn:
		return d.handleWebAuthnStep(ctx, currentStep, identInfo)
	default:
		return nil, fmt.Errorf("unknown step: %s", currentStep.Name())
	}
}

// 1st Phase: Offer initial identification (Username, FIDO / WebAuthn passkey).
func (d *BasicDecider) handleInitialStep(ctx context.Context, identInfo IdentInfo) ([]AuthStep, error) {
	// If login_hint is already provided in request parameters, pre-seed username
	if identInfo.User != "" {
		// Directly proceed to password step
		return []AuthStep{NewPasswordStep(d.PasswordVerifier)}, nil
	}

	return []AuthStep{
		NewUsernameStep(d.UserLookup),
		NewWebAuthnStep(WebAuthnModeAuthenticate, false, d.WebAuthnVerifier),
	}, nil
}

// Handles steps that are pending, failed, or skipped.
func (d *BasicDecider) handleUnfulfilledStep(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	status := currentStep.Status()

	// If step was skipped (e.g. optional WebAuthn pairing), allow progression to post-auth
	if status.State() == StepStateSkipped {
		return nil, nil
	}

	// If step produced an error, return it so the user can re-submit
	if err := status.IsError(); err != nil {
		return []AuthStep{currentStep}, err
	}

	// If step is still pending, keep waiting for submission
	return []AuthStep{currentStep}, nil
}

// 2nd Phase: Username is proofed -> provide possible authentications (Password, WebAuthn, OTP).
func (d *BasicDecider) handleUsernameStep(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	// Username is fulfilled. Offer password step.
	return []AuthStep{
		NewPasswordStep(d.PasswordVerifier),
	}, nil
}

// 3rd Phase: Primary authentication checked -> verify if additional steps (2FA) are required.
func (d *BasicDecider) handlePasswordStep(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	// Check if user or policy requires 2FA
	if d.Policy.Requires2FA != nil && d.Policy.Requires2FA(ctx, identInfo) {
		if !identInfo.HasCompleted(StepName2FA) {
			return []AuthStep{NewTwoFAStep(d.TwoFAVerifier)}, nil
		}
	}

	// 2FA not required or already completed; check 4th phase
	return d.handlePostAuthPhase(ctx, identInfo)
}

// 3rd Phase Completion: 2FA completed -> check 4th phase.
func (d *BasicDecider) handleTwoFARequiredStep(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	return d.handlePostAuthPhase(ctx, identInfo)
}

// Handles WebAuthn step completion (either initial passkey or pairing).
func (d *BasicDecider) handleWebAuthnStep(ctx context.Context, currentStep AuthStep, identInfo IdentInfo) ([]AuthStep, error) {
	// If WebAuthn was used as the initial passkey, it provides primary + MFA assurance.
	// We can proceed directly to completion.
	return nil, nil
}

// 4th Phase: Prompt steps if user wants to pair a WebAuthn passkey, or complete.
func (d *BasicDecider) handlePostAuthPhase(ctx context.Context, identInfo IdentInfo) ([]AuthStep, error) {
	if d.Policy.PromptWebAuthnPairing != nil && d.Policy.PromptWebAuthnPairing(ctx, identInfo) {
		if !identInfo.HasCompleted(StepNameWebAuthn) {
			// Offer optional WebAuthn pairing step
			if d.WebAuthnRegistrar != nil {
				return []AuthStep{
					NewWebAuthnPairingStep(true, d.WebAuthnRegistrar),
				}, nil
			}
			return []AuthStep{
				NewWebAuthnStep(WebAuthnModePairing, true, d.WebAuthnVerifier),
			}, nil
		}
	}

	// All steps fulfilled; authentication complete!
	return nil, nil
}
