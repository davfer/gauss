package frontend_test

import (
	"context"
	"testing"

	"github.com/davfer/forrellat/internal/frontend"
	"github.com/davfer/gauss"
)

func TestGaussAdapter_Integration(t *testing.T) {
	ctx := context.Background()

	// 1. Construct pure Gauss instance
	g := gauss.New(nil)

	// 2. Wrap with Forrellat's GaussAdapter
	adapter := frontend.NewGaussAdapter(g, nil)

	// 3. Test Init
	initRes, err := adapter.Init(ctx, &gauss.InitRequest{
		FlowId:   "flow_forrellat_test",
		ClientId: "forrellat_client_1",
	})
	if err != nil {
		t.Fatalf("adapter.Init failed: %v", err)
	}
	if initRes.IdentId == "" {
		t.Fatal("expected non-empty IdentId")
	}
	if initRes.Client.ClientName != "Forrellat Identity Hub" {
		t.Errorf("expected Forrellat client name, got %q", initRes.Client.ClientName)
	}
	if len(initRes.RequiredProofs) == 0 {
		t.Fatal("expected required proofs from Gauss")
	}
	if initRes.RequiredProofs[0].Channel != "api" {
		t.Errorf("expected channel 'api', got %q", initRes.RequiredProofs[0].Channel)
	}

	// 4. Test Resume
	resumeRes, err := adapter.Resume(ctx, &gauss.ResumeRequest{
		IdentId: initRes.IdentId,
	})
	if err != nil {
		t.Fatalf("adapter.Resume failed: %v", err)
	}
	if resumeRes.IdentId != initRes.IdentId {
		t.Errorf("expected resumed IdentId %s, got %s", initRes.IdentId, resumeRes.IdentId)
	}

	// 5. Test Authenticate: Submit Username
	userRes, err := adapter.Authenticate(ctx, &gauss.ProofPayload{
		IdentId: initRes.IdentId,
		Proofs: []*gauss.Proof{
			{Type: "username", User: "alice@forrellat.local"},
		},
	})
	if err != nil {
		t.Fatalf("adapter.Authenticate username failed: %v", err)
	}
	if len(userRes.RequiredProofs) == 0 || userRes.RequiredProofs[0].Type != "password" {
		t.Fatalf("expected password proof next, got: %+v", userRes.RequiredProofs)
	}

	// 6. Test Authenticate: Submit Password
	passRes, err := adapter.Authenticate(ctx, &gauss.ProofPayload{
		IdentId: initRes.IdentId,
		Proofs: []*gauss.Proof{
			{Type: "password", Pass: "supersecret"},
		},
	})
	if err != nil {
		t.Fatalf("adapter.Authenticate password failed: %v", err)
	}
	if !passRes.IsComplete {
		t.Error("expected authentication flow to be complete")
	}
	if passRes.RedirectTo != "/" {
		t.Errorf("expected redirect to '/', got %q", passRes.RedirectTo)
	}
}
