package frontend_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davfer/forrellat/internal/frontend"
)

func setupTestHandler(t *testing.T) *frontend.Handler {
	t.Helper()
	h, err := frontend.NewHandler(frontend.Config{
		SessionCookieName: "forrellat_ident",
		Secure:            false,
		LoginPath:         "/login",
	}, nil, nil)
	if err != nil {
		t.Fatalf("failed to create frontend handler: %v", err)
	}
	return h
}

func TestHandler_LoginRender(t *testing.T) {
	h := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/login?client_id=test_client", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)
	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	htmlStr := string(body)

	// 1. Verify CSRF cookie is set
	var csrfCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == frontend.CSRFCookieName {
			csrfCookie = c
			break
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("expected csrf_token cookie to be set")
	}

	// 2. Verify Session identId cookie is set
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "forrellat_ident" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("expected forrellat_ident session cookie to be set")
	}

	// 3. Verify HTML contains populated CSRF token meta tag
	expectedMeta := `<meta name="csrf-token" content="` + csrfCookie.Value + `"`
	if !strings.Contains(htmlStr, expectedMeta) {
		t.Errorf("HTML does not contain expected CSRF meta tag: %s", expectedMeta)
	}

	// 4. Verify HTML contains non-empty, valid JSON in __BFF_BOOTSTRAP__ script
	startMarker := `<script id="__BFF_BOOTSTRAP__" type="application/json">`
	endMarker := `</script>`
	startIdx := strings.Index(htmlStr, startMarker)
	if startIdx == -1 {
		t.Fatalf("missing __BFF_BOOTSTRAP__ tag in HTML")
	}
	jsonPart := htmlStr[startIdx+len(startMarker):]
	endIdx := strings.Index(jsonPart, endMarker)
	if endIdx == -1 {
		t.Fatalf("missing closing script tag for __BFF_BOOTSTRAP__")
	}
	rawJSON := strings.TrimSpace(jsonPart[:endIdx])

	var bootstrap frontend.BffBootstrapData
	if err := json.Unmarshal([]byte(rawJSON), &bootstrap); err != nil {
		t.Fatalf("failed to parse injected bootstrap JSON: %v, raw: %s", err, rawJSON)
	}

	if bootstrap.IdentID != sessionCookie.Value {
		t.Errorf("expected bootstrap identId %q, got %q", sessionCookie.Value, bootstrap.IdentID)
	}
	if bootstrap.CSRFToken != csrfCookie.Value {
		t.Errorf("expected bootstrap csrfToken %q, got %q", csrfCookie.Value, bootstrap.CSRFToken)
	}
	if len(bootstrap.RequiredProofs) == 0 {
		t.Fatal("expected initial required_proofs in bootstrap for zero-API hydration")
	}
	if bootstrap.RequiredProofs[0].Type != "username" {
		t.Errorf("expected initial proof type 'username', got %q", bootstrap.RequiredProofs[0].Type)
	}
}

func TestHandler_LoginResumeSession(t *testing.T) {
	h := setupTestHandler(t)

	// First request: initial visit
	req1 := httptest.NewRequest(http.MethodGet, "/login", nil)
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req1)
	resp1 := w1.Result()
	defer resp1.Body.Close()

	var sessionCookie *http.Cookie
	for _, c := range resp1.Cookies() {
		if c.Name == "forrellat_ident" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("session cookie missing on initial visit")
	}

	// Second request: resume with session cookie
	req2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	req2.AddCookie(sessionCookie)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	resp2 := w2.Result()
	defer resp2.Body.Close()

	body2, _ := io.ReadAll(resp2.Body)
	if !strings.Contains(string(body2), sessionCookie.Value) {
		t.Errorf("expected resumed session identId %s in HTML body", sessionCookie.Value)
	}
}

func TestHandler_ProofSubmission_CSRFProtection(t *testing.T) {
	h := setupTestHandler(t)

	payload := frontend.LoginProofPayload{
		IdentID: "some_ident",
		Proofs: []frontend.Proof{
			{Type: "username", User: "alice"},
		},
	}
	body, _ := json.Marshal(payload)

	// Attempt proof POST without CSRF token
	req := httptest.NewRequest(http.MethodPost, "/api/proof", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected HTTP 403 Forbidden without CSRF, got %d", resp.StatusCode)
	}
}

func TestHandler_ProofLifecycle(t *testing.T) {
	h := setupTestHandler(t)

	// 1. Initial GET to obtain session and CSRF cookie
	getReq := httptest.NewRequest(http.MethodGet, "/login", nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	getResp := getRec.Result()
	defer getResp.Body.Close()

	var csrfCookie, sessionCookie *http.Cookie
	for _, c := range getResp.Cookies() {
		if c.Name == frontend.CSRFCookieName {
			csrfCookie = c
		}
		if c.Name == "forrellat_ident" {
			sessionCookie = c
		}
	}

	if csrfCookie == nil || sessionCookie == nil {
		t.Fatal("missing initial cookies")
	}

	// 2. Submit Username Proof
	userProof := frontend.LoginProofPayload{
		IdentID: sessionCookie.Value,
		Proofs: []frontend.Proof{
			{Type: "username", User: "alice@example.com"},
		},
	}
	userBody, _ := json.Marshal(userProof)
	postReq1 := httptest.NewRequest(http.MethodPost, "/api/proof", bytes.NewReader(userBody))
	postReq1.Header.Set("Content-Type", "application/json")
	postReq1.Header.Set(frontend.CSRFHeaderName, csrfCookie.Value)
	postReq1.AddCookie(csrfCookie)
	postReq1.AddCookie(sessionCookie)

	postRec1 := httptest.NewRecorder()
	h.ServeHTTP(postRec1, postReq1)
	postResp1 := postRec1.Result()
	defer postResp1.Body.Close()

	if postResp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on username proof, got %d", postResp1.StatusCode)
	}

	var proofResp1 frontend.LoginProofResponse
	if err := json.NewDecoder(postResp1.Body).Decode(&proofResp1); err != nil {
		t.Fatalf("failed to decode proof response: %v", err)
	}

	if len(proofResp1.RequiredProofs) == 0 || proofResp1.RequiredProofs[0].Type != "password" {
		t.Fatalf("expected next required proof to be 'password', got: %+v", proofResp1.RequiredProofs)
	}

	// 3. Submit Password Proof
	passProof := frontend.LoginProofPayload{
		IdentID: sessionCookie.Value,
		Proofs: []frontend.Proof{
			{Type: "password", User: "alice@example.com", Pass: "supersecret"},
		},
	}
	passBody, _ := json.Marshal(passProof)
	postReq2 := httptest.NewRequest(http.MethodPost, "/api/proof", bytes.NewReader(passBody))
	postReq2.Header.Set("Content-Type", "application/json")
	postReq2.Header.Set(frontend.CSRFHeaderName, csrfCookie.Value)
	postReq2.AddCookie(csrfCookie)
	postReq2.AddCookie(sessionCookie)

	postRec2 := httptest.NewRecorder()
	h.ServeHTTP(postRec2, postReq2)
	postResp2 := postRec2.Result()
	defer postResp2.Body.Close()

	if postResp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on password proof, got %d", postResp2.StatusCode)
	}

	var proofResp2 frontend.LoginProofResponse
	if err := json.NewDecoder(postResp2.Body).Decode(&proofResp2); err != nil {
		t.Fatalf("failed to decode proof response: %v", err)
	}

	if len(proofResp2.RequiredProofs) != 0 {
		t.Errorf("expected 0 required proofs after password, got %d", len(proofResp2.RequiredProofs))
	}
	if proofResp2.RedirectTo == "" {
		t.Error("expected non-empty RedirectTo upon completion")
	}
}

func TestHandler_StaticAssets(t *testing.T) {
	h := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/favicon.svg", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected favicon.svg to return 200, got %d", resp.StatusCode)
	}
}
