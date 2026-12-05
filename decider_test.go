package gauss_test

import (
	"context"
	"errors"
	"testing"

	"github.com/davfer/gauss"
)

func TestBasicDecider_Phase1_InitialStep(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	// Case 1: Standard visit without login_hint
	ident := gauss.IdentInfo{ID: "sess_1"}
	steps, err := decider.Decide(ctx, nil, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(steps) != 2 {
		t.Fatalf("expected 2 initial step options (Username + WebAuthn), got %d", len(steps))
	}
	if steps[0].Name() != gauss.StepNameUsername {
		t.Errorf("expected first step to be %s, got %s", gauss.StepNameUsername, steps[0].Name())
	}
	if steps[1].Name() != gauss.StepNameWebAuthn {
		t.Errorf("expected second step to be %s, got %s", gauss.StepNameWebAuthn, steps[1].Name())
	}

	// Case 2: Pre-seeded login_hint / user
	identWithUser := gauss.IdentInfo{ID: "sess_2", User: "alice@example.com"}
	stepsWithUser, err := decider.Decide(ctx, nil, identWithUser)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(stepsWithUser) != 1 || stepsWithUser[0].Name() != gauss.StepNamePassword {
		t.Fatalf("expected Password step when user is pre-seeded, got: %+v", stepsWithUser)
	}
}

func TestBasicDecider_Phase2_UsernameToPassword(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	usernameStep := gauss.NewUsernameStep(nil)
	ident := gauss.IdentInfo{ID: "sess_1"}

	// Submit invalid username
	err := usernameStep.Submit(ctx, ident, map[string]any{"username": ""})
	if err == nil {
		t.Fatal("expected error on empty username")
	}

	unfulfilledSteps, unfulfilledErr := decider.Decide(ctx, usernameStep, ident)
	if unfulfilledErr == nil || len(unfulfilledSteps) != 1 {
		t.Fatalf("expected unfulfilled step error to be propagated, got err: %v", unfulfilledErr)
	}

	// Submit valid username
	err = usernameStep.Submit(ctx, ident, map[string]any{"username": "bob"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !usernameStep.Status().IsFulfilled() {
		t.Fatal("expected username step to be fulfilled")
	}

	ident = ident.AddCompletedStep(gauss.StepNameUsername).AddClaim("username", "bob")
	ident.User = "bob"

	nextSteps, err := decider.Decide(ctx, usernameStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(nextSteps) != 1 || nextSteps[0].Name() != gauss.StepNamePassword {
		t.Fatalf("expected Password step after Username fulfilled, got: %+v", nextSteps)
	}
}

func TestBasicDecider_Phase3_2FARequired(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	// Enable MFA in policy
	decider.Policy.Requires2FA = func(ctx context.Context, ident gauss.IdentInfo) bool {
		return true
	}

	pwdStep := gauss.NewPasswordStep(nil)
	ident := gauss.IdentInfo{
		ID:             "sess_1",
		User:           "alice",
		CompletedSteps: []string{gauss.StepNameUsername},
	}

	// Submit password
	err := pwdStep.Submit(ctx, ident, map[string]any{"password": "valid_password"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ident = ident.AddCompletedStep(gauss.StepNamePassword)
	nextSteps, err := decider.Decide(ctx, pwdStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(nextSteps) != 1 || nextSteps[0].Name() != gauss.StepName2FA {
		t.Fatalf("expected 2FA step when MFA is required, got: %+v", nextSteps)
	}

	// Complete 2FA
	twoFAStep := nextSteps[0]
	err = twoFAStep.Submit(ctx, ident, map[string]any{"code": "123456"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ident = ident.AddCompletedStep(gauss.StepName2FA)
	finalSteps, err := decider.Decide(ctx, twoFAStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should be complete (no further steps)
	if len(finalSteps) != 0 {
		t.Fatalf("expected 0 steps remaining after 2FA fulfilled, got %d", len(finalSteps))
	}
}

func TestBasicDecider_Phase4_WebAuthnPairingPrompt(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	// Enable WebAuthn pairing suggestion
	decider.Policy.PromptWebAuthnPairing = func(ctx context.Context, ident gauss.IdentInfo) bool {
		return true
	}

	pwdStep := gauss.NewPasswordStep(nil)
	ident := gauss.IdentInfo{
		ID:             "sess_1",
		User:           "alice",
		CompletedSteps: []string{gauss.StepNameUsername},
	}

	_ = pwdStep.Submit(ctx, ident, map[string]any{"password": "secret"})
	ident = ident.AddCompletedStep(gauss.StepNamePassword)

	pairingSteps, err := decider.Decide(ctx, pwdStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(pairingSteps) != 1 || pairingSteps[0].Name() != gauss.StepNameWebAuthn {
		t.Fatalf("expected WebAuthn pairing step in phase 4, got: %+v", pairingSteps)
	}

	webAuthnStep := pairingSteps[0].(*gauss.WebAuthnStep)
	if !webAuthnStep.IsOptional() {
		t.Fatal("expected pairing step to be optional")
	}

	// User skips optional pairing
	err = webAuthnStep.Submit(ctx, ident, map[string]any{"skip": true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if webAuthnStep.Status().State() != gauss.StepStateSkipped {
		t.Fatalf("expected skipped status, got %s", webAuthnStep.Status().State())
	}

	completedSteps, err := decider.Decide(ctx, webAuthnStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(completedSteps) != 0 {
		t.Fatalf("expected flow to complete after skipping pairing, got: %+v", completedSteps)
	}
}

func TestBasicDecider_WebAuthnPrimaryPasskey(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	passkeyStep := gauss.NewWebAuthnStep(gauss.WebAuthnModeAuthenticate, false, gauss.WebAuthnVerifierFunc(
		func(ctx context.Context, ident gauss.IdentInfo, assertion map[string]any) (string, bool, error) {
			return "carol", true, nil
		},
	))

	ident := gauss.IdentInfo{ID: "sess_passkey"}

	err := passkeyStep.Submit(ctx, ident, map[string]any{
		"assertion": map[string]any{"id": "cred_123"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if passkeyStep.SuccessfulClaims()["username"] != "carol" {
		t.Errorf("expected username 'carol', got %v", passkeyStep.SuccessfulClaims()["username"])
	}

	ident = ident.AddCompletedStep(gauss.StepNameWebAuthn).AddClaim("username", "carol")
	nextSteps, err := decider.Decide(ctx, passkeyStep, ident)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// WebAuthn as primary passkey directly completes authentication
	if len(nextSteps) != 0 {
		t.Fatalf("expected 0 steps remaining after passkey authentication, got %d", len(nextSteps))
	}
}

func TestBasicDecider_CustomStepExtensibility(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	// Register a custom step
	const StepNameCustomMagicLink = "MagicLink"
	decider.RegisterCustomStep(StepNameCustomMagicLink, func(ctx context.Context, step gauss.AuthStep, ident gauss.IdentInfo) ([]gauss.AuthStep, error) {
		// Custom progression: complete authentication
		return nil, nil
	})

	customStep := &customDummyStep{
		name: StepNameCustomMagicLink,
	}

	nextSteps, err := decider.Decide(ctx, customStep, gauss.IdentInfo{ID: "sess_cust"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nextSteps) != 0 {
		t.Fatalf("expected 0 steps from custom handler, got %d", len(nextSteps))
	}
}

type customDummyStep struct {
	name string
}

func (s *customDummyStep) Name() string                     { return s.name }
func (s *customDummyStep) RequiredSteps() []string          { return nil }
func (s *customDummyStep) MandatoryNextSteps() []string      { return nil }
func (s *customDummyStep) SuccessfulClaims() map[string]any { return nil }
func (s *customDummyStep) Submit(context.Context, gauss.IdentInfo, map[string]any) error {
	return nil
}
func (s *customDummyStep) Status() gauss.AuthStepStatus {
	return gauss.FulfilledStatus()
}
func (s *customDummyStep) Channel() string {
	return gauss.ChannelAPI
}

func TestCustomVerifierFailures(t *testing.T) {
	ctx := context.Background()

	// Password failure
	failingVerifier := gauss.PasswordVerifierFunc(func(ctx context.Context, username, password string) (bool, error) {
		return false, nil
	})
	pwdStep := gauss.NewPasswordStep(failingVerifier)
	err := pwdStep.Submit(ctx, gauss.IdentInfo{User: "alice"}, map[string]any{"password": "wrong"})
	if !errors.Is(err, gauss.ErrInvalidPassword) {
		t.Errorf("expected ErrInvalidPassword, got %v", err)
	}
	if pwdStep.Status().State() != gauss.StepStateFailed {
		t.Errorf("expected failed status, got %s", pwdStep.Status().State())
	}
}

func TestBasicDecider_Phase4_WebAuthnRegistrarPairing(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()
	decider.Policy.PromptWebAuthnPairing = func(ctx context.Context, ident gauss.IdentInfo) bool {
		return true
	}

	var capturedLabel string
	var capturedCred map[string]any
	decider.WebAuthnRegistrar = gauss.WebAuthnRegistrarFunc(
		func(ctx context.Context, ident gauss.IdentInfo, credential map[string]any, label string) error {
			capturedCred = credential
			capturedLabel = label
			return nil
		},
	)

	pwdStep := gauss.NewPasswordStep(nil)
	ident := gauss.IdentInfo{
		ID:             "sess_pair",
		User:           "alice",
		CompletedSteps: []string{gauss.StepNameUsername},
	}
	if err := pwdStep.Submit(ctx, ident, map[string]any{"password": "secret"}); err != nil {
		t.Fatalf("password submit failed: %v", err)
	}
	ident = ident.AddCompletedStep(gauss.StepNamePassword)

	steps, err := decider.Decide(ctx, pwdStep, ident)
	if err != nil {
		t.Fatalf("Decide failed: %v", err)
	}
	if len(steps) != 1 || steps[0].Name() != gauss.StepNameWebAuthn {
		t.Fatalf("expected WebAuthn pairing step, got %+v", steps)
	}

	waStep := steps[0].(*gauss.WebAuthnStep)
	if waStep.Mode() != gauss.WebAuthnModePairing || !waStep.IsOptional() {
		t.Fatalf("expected optional pairing step, got mode=%s optional=%v", waStep.Mode(), waStep.IsOptional())
	}

	// Empty submission without skip=true must fail rather than falsely pairing
	if err := waStep.Submit(ctx, ident, map[string]any{}); !errors.Is(err, gauss.ErrWebAuthnAssertionRequired) {
		t.Fatalf("expected ErrWebAuthnAssertionRequired on empty payload, got %v", err)
	}

	// Submit valid registration attestation using "registration" alias
	err = waStep.Submit(ctx, ident, map[string]any{
		"registration": map[string]any{"id": "new_cred_1"},
		"label":        "YubiKey 5",
	})
	if err != nil {
		t.Fatalf("pairing submit failed: %v", err)
	}
	if !waStep.Status().IsFulfilled() {
		t.Fatalf("expected fulfilled status, got %s", waStep.Status().State())
	}
	if capturedLabel != "YubiKey 5" || capturedCred["id"] != "new_cred_1" {
		t.Fatalf("unexpected registrar arguments: label=%q cred=%v", capturedLabel, capturedCred)
	}
	if waStep.SuccessfulClaims()["webauthn_paired"] != true {
		t.Fatalf("expected webauthn_paired=true claim, got %v", waStep.SuccessfulClaims())
	}

	// Registrar failure propagates and sets FailedStatus
	regErr := errors.New("attestation rejected")
	failingStep := gauss.NewWebAuthnStep(gauss.WebAuthnModePairing, true, nil).
		WithRegistrar(gauss.WebAuthnRegistrarFunc(func(context.Context, gauss.IdentInfo, map[string]any, string) error {
			return regErr
		}))
	if err := failingStep.Submit(ctx, ident, map[string]any{"credential": map[string]any{"id": "bad"}}); !errors.Is(err, regErr) {
		t.Fatalf("expected registrar error %v, got %v", regErr, err)
	}
	if failingStep.Status().State() != gauss.StepStateFailed {
		t.Fatalf("expected failed status, got %s", failingStep.Status().State())
	}

	// Misconfigured pairing step with nil registrar (and nil verifier) must reject credential submission
	nilRegStep := gauss.NewWebAuthnPairingStep(true, nil)
	if err := nilRegStep.Submit(ctx, ident, map[string]any{"credential": map[string]any{"id": "unverified"}}); !errors.Is(err, gauss.ErrWebAuthnRegistrarRequired) {
		t.Fatalf("expected ErrWebAuthnRegistrarRequired for nil registrar, got %v", err)
	}
	if nilRegStep.Status().State() != gauss.StepStateFailed {
		t.Fatalf("expected failed status for nil registrar, got %s", nilRegStep.Status().State())
	}
	// Skipping an optional pairing step with nil registrar is still permitted
	if err := nilRegStep.Submit(ctx, ident, map[string]any{"skip": true}); err != nil {
		t.Fatalf("expected skip to succeed on optional pairing step, got %v", err)
	}
	if nilRegStep.Status().State() != gauss.StepStateSkipped {
		t.Fatalf("expected skipped status, got %s", nilRegStep.Status().State())
	}
}
