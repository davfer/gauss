package external_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	proto "github.com/davfer/gauss/api/proto"
	"github.com/davfer/gauss/internal/config"
	"github.com/davfer/gauss/internal/engine"
	"github.com/davfer/gauss/internal/handlers/external"
	"github.com/davfer/gauss/internal/store"
	"github.com/davfer/gorfc/rfc8259"
	"github.com/davfer/gorfc/rfc9110"
)

func setupTestHandler() *external.Handler {
	cfg := config.Load()
	memStore := store.NewMemoryStore()
	eng := engine.NewAuthEngine(memStore, cfg)
	return external.NewHandler(eng)
}

func TestHandlerInterfaceImplementation(t *testing.T) {
	handler := setupTestHandler()
	ctx := context.Background()

	// 1. Direct Init call
	initRes, err := handler.Init(ctx, &proto.InitRequest{
		ClientId: "client_test",
	})
	if err != nil {
		t.Fatalf("handler.Init failed: %v", err)
	}
	if initRes.IdentId == "" {
		t.Errorf("expected non-empty identId")
	}

	// 2. Direct Authenticate call
	authRes, err := handler.Authenticate(ctx, &proto.ProofPayload{
		IdentId: initRes.IdentId,
		Proofs: []*proto.Proof{
			{Type: "username", User: "alice@example.com"},
		},
	})
	if err != nil {
		t.Fatalf("handler.Authenticate failed: %v", err)
	}
	if len(authRes.RequiredProofs) != 1 || authRes.RequiredProofs[0].Type != "password" {
		t.Errorf("expected password proof challenge, got %+v", authRes.RequiredProofs)
	}
	if authRes.RequiredProofs[0].Channel != "api" {
		t.Errorf("expected channel 'api', got %q", authRes.RequiredProofs[0].Channel)
	}

	// 3. Direct Resume call
	resumeRes, err := handler.Resume(ctx, &proto.ResumeRequest{
		IdentId: initRes.IdentId,
	})
	if err != nil {
		t.Fatalf("handler.Resume failed: %v", err)
	}
	if resumeRes.IdentId != initRes.IdentId {
		t.Errorf("expected identId %s, got %s", initRes.IdentId, resumeRes.IdentId)
	}

	// 4. Direct Cancel call
	cancelRes, err := handler.Cancel(ctx, &proto.CancelRequest{
		IdentId: initRes.IdentId,
		Reason:  "abandoned",
	})
	if err != nil {
		t.Fatalf("handler.Cancel failed: %v", err)
	}
	if cancelRes.RedirectTo == "" {
		t.Errorf("expected non-empty cancel redirect_to")
	}
}

func TestHTTPHandlerBridge(t *testing.T) {
	handler := setupTestHandler()
	httpHandler := external.HTTPHandler(handler)

	// 1. Healthz
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}

	// 2. POST /v1/init
	initReq, _ := json.Marshal(map[string]any{"client_id": "test_client"})
	req = httptest.NewRequest(http.MethodPost, "/v1/init", bytes.NewReader(initReq))
	req.Header.Set(rfc9110.HeaderContentType, rfc8259.MediaTypeJSON)
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}

	var initRes struct {
		IdentID        string `json:"ident_id"`
		RequiredProofs []struct {
			Type    string `json:"type"`
			Channel string `json:"channel"`
		} `json:"required_proofs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&initRes)
	if initRes.IdentID == "" {
		t.Errorf("expected non-empty ident_id")
	}
	if len(initRes.RequiredProofs) == 0 || initRes.RequiredProofs[0].Channel != "api" {
		t.Errorf("expected required proof channel 'api', got %+v", initRes.RequiredProofs)
	}
}
