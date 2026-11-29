package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7636"

	"github.com/davfer/forrellat/internal/service"
)

func TestAuthCodeService_Lifecycle(t *testing.T) {
	ctx := context.WithValue(context.Background(), rfc7636.ParamCodeChallenge, "E9Melhoa2OwvFrGMTJguCH5rtx64NetqiST9yCfGwIA")
	ctx = context.WithValue(ctx, rfc7636.ParamCodeChallengeMethod, "S256")
	s := service.NewAuthCodeService(5 * time.Minute)

	req := rfc6749.AuthorizationRequest{
		ClientID:    "client_1",
		RedirectURI: "https://example.com/cb",
		Scope:       "openid profile",
	}

	// 1. Create code
	ac, err := s.CreateCode(ctx, req, "user_123")
	if err != nil {
		t.Fatalf("CreateCode failed: %v", err)
	}
	if ac.Code == "" {
		t.Fatal("expected non-empty authorization code")
	}
	if ac.Subject != "user_123" {
		t.Errorf("expected subject 'user_123', got %q", ac.Subject)
	}
	if ac.CodeChallenge == "" {
		t.Error("expected code_challenge to be recorded")
	}

	// 2. Client mismatch rejection
	_, err = s.ExchangeCode(ctx, ac.Code, "wrong_client", "https://example.com/cb")
	if !errors.Is(err, service.ErrClientMismatch) {
		t.Errorf("expected ErrClientMismatch, got: %v", err)
	}

	// 3. Redirect URI mismatch rejection
	_, err = s.ExchangeCode(ctx, ac.Code, "client_1", "https://example.com/other")
	if !errors.Is(err, service.ErrRedirectMismatch) {
		t.Errorf("expected ErrRedirectMismatch, got: %v", err)
	}

	// 4. Successful exchange
	exchanged, err := s.ExchangeCode(ctx, ac.Code, "client_1", "https://example.com/cb")
	if err != nil {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	if exchanged.Subject != "user_123" {
		t.Errorf("expected subject 'user_123', got %q", exchanged.Subject)
	}

	// 5. Replay attempt rejection (single-use burned)
	_, err = s.ExchangeCode(ctx, ac.Code, "client_1", "https://example.com/cb")
	if err == nil {
		t.Fatal("expected replay of burned code to fail")
	}
}

func TestAuthCodeService_Expiration(t *testing.T) {
	ctx := context.Background()
	// TTL in the past
	s := service.NewAuthCodeService(-1 * time.Second)

	req := rfc6749.AuthorizationRequest{
		ClientID:    "client_1",
		RedirectURI: "https://example.com/cb",
	}

	ac, err := s.CreateCode(ctx, req, "user_123")
	if err != nil {
		t.Fatalf("CreateCode failed: %v", err)
	}

	_, err = s.ExchangeCode(ctx, ac.Code, "client_1", "https://example.com/cb")
	if !errors.Is(err, service.ErrCodeExpired) && !errors.Is(err, service.ErrCodeNotFound) {
		t.Errorf("expected code to be expired, got: %v", err)
	}
}
