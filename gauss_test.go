package gauss_test

import (
	"context"
	"errors"
	"testing"

	"github.com/davfer/gauss"
	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

func TestGauss_FullLifecycle(t *testing.T) {
	ctx := context.Background()
	g := gauss.New(nil) // uses BasicDecider

	// 1. Initialize flow
	ident, initialSteps, err := g.Init(ctx, "flow_123", "test_client", "", nil)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if len(initialSteps) != 2 {
		t.Fatalf("expected 2 initial steps, got %d", len(initialSteps))
	}

	// 2. Resume session
	resumedIdent, resumedSteps, err := g.Resume(ctx, ident.ID)
	if err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	if resumedIdent.ID != ident.ID {
		t.Errorf("expected resumed ID %s, got %s", ident.ID, resumedIdent.ID)
	}
	if len(resumedSteps) != len(initialSteps) {
		t.Errorf("expected %d resumed steps, got %d", len(initialSteps), len(resumedSteps))
	}

	// 3. Submit invalid step name
	_, _, err = g.Submit(ctx, ident.ID, "NonExistentStep", nil)
	if !errors.Is(err, gauss.ErrStepNotFound) {
		t.Errorf("expected ErrStepNotFound, got: %v", err)
	}

	// 4. Submit Username
	ident, afterUserSteps, err := g.Submit(ctx, ident.ID, gauss.StepNameUsername, map[string]any{
		"username": "dave@example.com",
	})
	if err != nil {
		t.Fatalf("Submit username failed: %v", err)
	}
	if ident.User != "dave@example.com" {
		t.Errorf("expected ident.User to be 'dave@example.com', got %q", ident.User)
	}
	if len(afterUserSteps) != 1 || afterUserSteps[0].Name() != gauss.StepNamePassword {
		t.Fatalf("expected Password step next, got: %+v", afterUserSteps)
	}

	// 5. Attempt ResolveIdentity before flow is complete
	_, err = g.ResolveIdentity(ctx, ident.ID)
	if !errors.Is(err, gauss.ErrFlowNotCompleted) {
		t.Errorf("expected ErrFlowNotCompleted before finishing steps, got: %v", err)
	}

	// 6. Submit Password
	ident, afterPassSteps, err := g.Submit(ctx, ident.ID, gauss.StepNamePassword, map[string]any{
		"password": "correct_horse_battery_staple",
	})
	if err != nil {
		t.Fatalf("Submit password failed: %v", err)
	}
	if len(afterPassSteps) != 0 {
		t.Fatalf("expected 0 steps remaining (flow complete), got %d", len(afterPassSteps))
	}

	// 7. Resolve Identity
	identity, err := g.ResolveIdentity(ctx, ident.ID)
	if err != nil {
		t.Fatalf("ResolveIdentity failed: %v", err)
	}
	if identity.Username != "dave@example.com" {
		t.Errorf("expected identity.Username 'dave@example.com', got %q", identity.Username)
	}
	if identity.Subject != "dave@example.com" {
		t.Errorf("expected identity.Subject 'dave@example.com', got %q", identity.Subject)
	}
	if len(identity.AMR) != 1 || identity.AMR[0] != rfc8176.AMRPwd {
		t.Errorf("expected AMR [%q], got %v", rfc8176.AMRPwd, identity.AMR)
	}
}

func TestGauss_StepSuccessfulClaims_AMR(t *testing.T) {
	ctx := context.Background()

	// 1. Password Step
	pwdStep := gauss.NewPasswordStep(nil)
	ident := gauss.IdentInfo{User: "alice"}
	if err := pwdStep.Submit(ctx, ident, map[string]any{"password": "valid"}); err != nil {
		t.Fatalf("Password submit failed: %v", err)
	}
	pwdAMR, ok := pwdStep.SuccessfulClaims()[rfc7519.ClaimAmr].([]string)
	if !ok || len(pwdAMR) != 1 || pwdAMR[0] != rfc8176.AMRPwd {
		t.Errorf("expected Password SuccessfulClaims['amr'] to be [%q], got %v", rfc8176.AMRPwd, pwdStep.SuccessfulClaims()[rfc7519.ClaimAmr])
	}

	// 2. 2FA Step
	twoFAStep := gauss.NewTwoFAStep(nil)
	if err := twoFAStep.Submit(ctx, ident, map[string]any{"code": "123456"}); err != nil {
		t.Fatalf("2FA submit failed: %v", err)
	}
	twoFAAMR, ok := twoFAStep.SuccessfulClaims()[rfc7519.ClaimAmr].([]string)
	if !ok || len(twoFAAMR) != 2 || twoFAAMR[0] != rfc8176.AMRMfa || twoFAAMR[1] != rfc8176.AMROtp {
		t.Errorf("expected 2FA SuccessfulClaims['amr'] to be [%q, %q], got %v", rfc8176.AMRMfa, rfc8176.AMROtp, twoFAStep.SuccessfulClaims()[rfc7519.ClaimAmr])
	}

	// 3. WebAuthn Step
	webAuthnStep := gauss.NewWebAuthnStep(gauss.WebAuthnModeAuthenticate, false, nil)
	if err := webAuthnStep.Submit(ctx, ident, map[string]any{"assertion": map[string]any{"id": "c1"}}); err != nil {
		t.Fatalf("WebAuthn submit failed: %v", err)
	}
	waAMR, ok := webAuthnStep.SuccessfulClaims()[rfc7519.ClaimAmr].([]string)
	if !ok || len(waAMR) != 2 || waAMR[0] != rfc8176.AMRUser || waAMR[1] != rfc8176.AMRHwk {
		t.Errorf("expected WebAuthn SuccessfulClaims['amr'] to be [%q, %q], got %v", rfc8176.AMRUser, rfc8176.AMRHwk, webAuthnStep.SuccessfulClaims()[rfc7519.ClaimAmr])
	}
}

func TestGauss_MultiFactor_AMR_Accumulation(t *testing.T) {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()
	decider.Policy.Requires2FA = func(ctx context.Context, ident gauss.IdentInfo) bool {
		return true
	}

	g := gauss.New(decider)

	ident, _, err := g.Init(ctx, "flow_mfa", "client_1", "", nil)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Submit username
	ident, _, err = g.Submit(ctx, ident.ID, gauss.StepNameUsername, map[string]any{"username": "carol@example.com"})
	if err != nil {
		t.Fatalf("Submit username failed: %v", err)
	}

	// Submit password
	ident, nextSteps, err := g.Submit(ctx, ident.ID, gauss.StepNamePassword, map[string]any{"password": "secret"})
	if err != nil {
		t.Fatalf("Submit password failed: %v", err)
	}
	if len(nextSteps) != 1 || nextSteps[0].Name() != gauss.StepName2FA {
		t.Fatalf("expected 2FA step next, got %v", nextSteps)
	}

	// Check AMR after password step
	amrAfterPass, ok := ident.Claims[rfc7519.ClaimAmr].([]string)
	if !ok || len(amrAfterPass) != 1 || amrAfterPass[0] != rfc8176.AMRPwd {
		t.Errorf("expected amr [%q] after password, got %v", rfc8176.AMRPwd, ident.Claims[rfc7519.ClaimAmr])
	}

	// Submit 2FA
	ident, finalSteps, err := g.Submit(ctx, ident.ID, gauss.StepName2FA, map[string]any{"code": "654321"})
	if err != nil {
		t.Fatalf("Submit 2FA failed: %v", err)
	}
	if len(finalSteps) != 0 {
		t.Fatalf("expected 0 steps remaining, got %d", len(finalSteps))
	}

	// Check AMR after 2FA step (must accumulate and not overwrite!)
	amrAfter2FA, ok := ident.Claims[rfc7519.ClaimAmr].([]string)
	if !ok {
		t.Fatalf("expected []string for amr claim, got %T: %v", ident.Claims[rfc7519.ClaimAmr], ident.Claims[rfc7519.ClaimAmr])
	}
	expectedAMR := []string{rfc8176.AMRPwd, rfc8176.AMRMfa, rfc8176.AMROtp}
	if len(amrAfter2FA) != len(expectedAMR) {
		t.Fatalf("expected AMR length %d, got %d: %v", len(expectedAMR), len(amrAfter2FA), amrAfter2FA)
	}
	for i, v := range expectedAMR {
		if amrAfter2FA[i] != v {
			t.Errorf("at index %d: expected %q, got %q", i, v, amrAfter2FA[i])
		}
	}

	// Check final resolved Identity
	resolved, err := g.ResolveIdentity(ctx, ident.ID)
	if err != nil {
		t.Fatalf("ResolveIdentity failed: %v", err)
	}
	if len(resolved.AMR) != 3 || resolved.AMR[0] != rfc8176.AMRPwd || resolved.AMR[1] != rfc8176.AMRMfa || resolved.AMR[2] != rfc8176.AMROtp {
		t.Errorf("expected resolved.AMR %v, got %v", expectedAMR, resolved.AMR)
	}
}

func TestGauss_SessionNotFound(t *testing.T) {
	ctx := context.Background()
	g := gauss.New(nil)

	_, _, err := g.Resume(ctx, "non_existent_session")
	if !errors.Is(err, gauss.ErrSessionNotFound) {
		t.Errorf("expected ErrSessionNotFound on Resume, got: %v", err)
	}

	_, _, err = g.Submit(ctx, "non_existent_session", gauss.StepNameUsername, nil)
	if !errors.Is(err, gauss.ErrSessionNotFound) {
		t.Errorf("expected ErrSessionNotFound on Submit, got: %v", err)
	}

	_, err = g.ResolveIdentity(ctx, "non_existent_session")
	if !errors.Is(err, gauss.ErrSessionNotFound) {
		t.Errorf("expected ErrSessionNotFound on ResolveIdentity, got: %v", err)
	}
}

func TestAuthStep_SubmissionChannel(t *testing.T) {
	// 1. Standard BaseStep defaults to ChannelAPI
	base := gauss.NewBaseStep("test_step", nil, nil)
	if base.Channel() != gauss.ChannelAPI {
		t.Errorf("expected default channel to be %q, got %q", gauss.ChannelAPI, base.Channel())
	}

	// 2. SetChannel to ChannelHTTPPost (full-page POST / form submit)
	base.SetChannel(gauss.ChannelHTTPPost)
	if base.Channel() != gauss.ChannelHTTPPost {
		t.Errorf("expected channel %q, got %q", gauss.ChannelHTTPPost, base.Channel())
	}

	// 3. WithChannel fluent builder
	base.WithChannel(gauss.ChannelWebSocket)
	if base.Channel() != gauss.ChannelWebSocket {
		t.Errorf("expected channel %q, got %q", gauss.ChannelWebSocket, base.Channel())
	}

	// 4. Built-in steps default to ChannelAPI
	userStep := gauss.NewUsernameStep(nil)
	if userStep.Channel() != gauss.ChannelAPI {
		t.Errorf("expected UsernameStep to default to %q, got %q", gauss.ChannelAPI, userStep.Channel())
	}

	// 5. Built-in steps can be configured for HTTP POST
	userStep.SetChannel(gauss.ChannelHTTPPost)
	if userStep.Channel() != gauss.ChannelHTTPPost {
		t.Errorf("expected UsernameStep channel %q, got %q", gauss.ChannelHTTPPost, userStep.Channel())
	}

	pwdStep := gauss.NewPasswordStep(nil)
	if pwdStep.Channel() != gauss.ChannelAPI {
		t.Errorf("expected PasswordStep to default to %q, got %q", gauss.ChannelAPI, pwdStep.Channel())
	}
}

