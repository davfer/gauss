package webauthn_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/davfer/gauss"
	"github.com/davfer/gauss/webauthn"
	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

// virtualAuthenticator simulates a hardware/platform ES256 resident-key passkey authenticator.
type virtualAuthenticator struct {
	rpID       string
	origin     string
	credID     []byte
	userHandle []byte
	privKey    *ecdsa.PrivateKey
	signCount  uint32
}

func newVirtualAuthenticator(t *testing.T, rpID, origin string) *virtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("generate credential id: %v", err)
	}
	return &virtualAuthenticator{
		rpID:    rpID,
		origin:  origin,
		credID:  credID,
		privKey: priv,
	}
}

func (v *virtualAuthenticator) makeAttestation(t *testing.T, challengeB64 string, userHandle []byte) map[string]any {
	t.Helper()
	v.userHandle = append([]byte(nil), userHandle...)

	clientDataJSON, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    v.origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}

	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	v.privKey.X.FillBytes(xBytes)
	v.privKey.Y.FillBytes(yBytes)

	cosePub, err := cbor.Marshal(map[int]any{
		1:  2,  // EC2
		3:  -7, // ES256
		-1: 1,  // P-256
		-2: xBytes,
		-3: yBytes,
	})
	if err != nil {
		t.Fatalf("marshal COSE key: %v", err)
	}

	rpHash := sha256.Sum256([]byte(v.rpID))
	aaguid := make([]byte, 16)
	credLen := make([]byte, 2)
	binary.BigEndian.PutUint16(credLen, uint16(len(v.credID)))

	authData := make([]byte, 0, 32+1+4+16+2+len(v.credID)+len(cosePub))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x01|0x04|0x40) // UP | UV | AT
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], v.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, aaguid...)
	authData = append(authData, credLen...)
	authData = append(authData, v.credID...)
	authData = append(authData, cosePub...)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatalf("marshal attestationObject: %v", err)
	}

	idB64 := base64.RawURLEncoding.EncodeToString(v.credID)
	return map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	}
}

func (v *virtualAuthenticator) makeAssertion(t *testing.T, challengeB64 string) map[string]any {
	t.Helper()
	v.signCount++

	clientDataJSON, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    v.origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}

	rpHash := sha256.Sum256([]byte(v.rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x01|0x04) // UP | UV
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], v.signCount)
	authData = append(authData, sc[:]...)

	clientHash := sha256.Sum256(clientDataJSON)
	signedData := append(append([]byte(nil), authData...), clientHash[:]...)
	digest := sha256.Sum256(signedData)

	sig, err := ecdsa.SignASN1(rand.Reader, v.privKey, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	idB64 := base64.RawURLEncoding.EncodeToString(v.credID)
	return map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(v.userHandle),
		},
	}
}

func TestProvider_DisablesOnRawIPOrExplicitFlag(t *testing.T) {
	pIP, err := webauthn.NewProvider(webauthn.Config{
		IssuerURI: "http://192.168.1.140:8080",
	}, webauthn.NewMemoryStore())
	if err != nil {
		t.Fatalf("unexpected error for raw IP: %v", err)
	}
	if pIP.Enabled() {
		t.Fatal("expected provider to auto-disable when IssuerURI host is a raw IP")
	}

	disabled := false
	pOff, err := webauthn.NewProvider(webauthn.Config{
		Enabled:   &disabled,
		IssuerURI: "https://auth.example.com",
	}, webauthn.NewMemoryStore())
	if err != nil {
		t.Fatalf("unexpected error for disabled flag: %v", err)
	}
	if pOff.Enabled() {
		t.Fatal("expected provider to be disabled when Enabled=false")
	}
}

func TestProvider_GaussEndToEnd_PairingAndDiscoverableLogin(t *testing.T) {
	ctx := context.Background()
	store := webauthn.NewMemoryStore()
	store.PutUser(webauthn.UserRecord{
		Subject:     "alice",
		Username:    "alice",
		DisplayName: "Alice Example",
	})

	provider, err := webauthn.NewProvider(webauthn.Config{
		IssuerURI:     "https://auth.example.com",
		RPDisplayName: "Gauss Example",
	}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}
	if !provider.Enabled() {
		t.Fatal("expected provider to be enabled for https://auth.example.com")
	}

	// Wire Provider into BasicDecider as both WebAuthnVerifier and WebAuthnRegistrar!
	decider := gauss.NewBasicDecider()
	decider.PasswordVerifier = gauss.PasswordVerifierFunc(func(_ context.Context, user, pass string) (bool, error) {
		return user == "alice" && pass == "s3cret", nil
	})
	decider.WebAuthnVerifier = provider
	decider.WebAuthnRegistrar = provider
	decider.Policy.PromptWebAuthnPairing = func(_ context.Context, ident gauss.IdentInfo) bool {
		return !ident.HasCompleted(gauss.StepNameWebAuthn)
	}

	engine := gauss.New(decider)
	authDev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")

	// --- Flow 1: Password login -> Phase 4 Pre-Token Passkey Pairing ---
	ident, _, err := engine.Init(ctx, "flow-enroll", "client-1", "", nil)
	if err != nil {
		t.Fatalf("Init enroll flow failed: %v", err)
	}
	ident, _, err = engine.Submit(ctx, ident.ID, gauss.StepNameUsername, map[string]any{"username": "alice"})
	if err != nil {
		t.Fatalf("Submit username failed: %v", err)
	}
	ident, nextSteps, err := engine.Submit(ctx, ident.ID, gauss.StepNamePassword, map[string]any{"password": "s3cret"})
	if err != nil {
		t.Fatalf("Submit password failed: %v", err)
	}
	if len(nextSteps) != 1 || nextSteps[0].Name() != gauss.StepNameWebAuthn {
		t.Fatalf("expected Phase 4 WebAuthn pairing step, got %+v", nextSteps)
	}
	waStep, ok := nextSteps[0].(*gauss.WebAuthnStep)
	if !ok || waStep.Mode() != gauss.WebAuthnModePairing {
		t.Fatalf("expected WebAuthnStep in pairing mode, got %T (%v)", nextSteps[0], nextSteps[0])
	}

	// Begin registration bound to this Gauss session ID
	creationOpts, err := provider.BeginRegistration(ctx, ident.ID, ident.User)
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}
	challengeB64, _ := creationOpts["challenge"].(string)
	userMap, _ := creationOpts["user"].(map[string]any)
	userHandleB64, _ := userMap["id"].(string)
	userHandle, err := base64.RawURLEncoding.DecodeString(userHandleB64)
	if err != nil {
		t.Fatalf("decode user handle: %v", err)
	}

	attestation := authDev.makeAttestation(t, challengeB64, userHandle)
	ident, finalSteps, err := engine.Submit(ctx, ident.ID, gauss.StepNameWebAuthn, map[string]any{
		"credential": attestation,
		"label":      "Work MacBook Touch ID",
	})
	if err != nil {
		t.Fatalf("Submit WebAuthn pairing failed: %v", err)
	}
	if len(finalSteps) != 0 {
		t.Fatalf("expected flow completion after pairing, got %d remaining steps", len(finalSteps))
	}

	// Verify credential persisted in store
	creds, err := provider.ListCredentials(ctx, "alice")
	if err != nil || len(creds) != 1 {
		t.Fatalf("expected 1 stored credential, got %d (err=%v)", len(creds), err)
	}
	if creds[0].Label != "Work MacBook Touch ID" {
		t.Fatalf("unexpected credential label: %q", creds[0].Label)
	}

	// --- Flow 2: Passwordless Discoverable Passkey Login ---
	loginIdent, _, err := engine.Init(ctx, "flow-passkey", "client-1", "", nil)
	if err != nil {
		t.Fatalf("Init passkey flow failed: %v", err)
	}
	reqOpts, err := provider.BeginDiscoverableLogin(loginIdent.ID)
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin failed: %v", err)
	}
	loginChallenge, _ := reqOpts["challenge"].(string)
	assertion := authDev.makeAssertion(t, loginChallenge)

	loginIdent, remaining, err := engine.Submit(ctx, loginIdent.ID, gauss.StepNameWebAuthn, map[string]any{
		"assertion": assertion,
	})
	if err != nil {
		t.Fatalf("Submit passkey login failed: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining steps after passkey login, got %d", len(remaining))
	}

	resolved, err := engine.ResolveIdentity(ctx, loginIdent.ID)
	if err != nil {
		t.Fatalf("ResolveIdentity failed: %v", err)
	}
	if resolved.Username != "alice" {
		t.Fatalf("expected username 'alice', got %q", resolved.Username)
	}
	hasHWK := false
	for _, a := range resolved.AMR {
		if a == rfc8176.AMRHwk {
			hasHWK = true
		}
	}
	if !hasHWK {
		t.Fatalf("expected AMR to include %q, got %v", rfc8176.AMRHwk, resolved.AMR)
	}

	// Replay attempt must fail because challenge is single-use
	if _, _, err := provider.VerifyAssertion(ctx, loginIdent, assertion); !errors.Is(err, webauthn.ErrChallengeInvalid) {
		t.Fatalf("expected ErrChallengeInvalid on replay, got %v", err)
	}

	// Verify SignCount incremented and LastUsedAt recorded
	uRec, err := store.FindUserBySubject(ctx, "alice")
	if err != nil || len(uRec.Credentials) != 1 {
		t.Fatalf("reload user failed: %v", err)
	}
	if uRec.Credentials[0].SignCount != 1 || uRec.Credentials[0].LastUsedAt == nil {
		t.Fatalf("expected SignCount=1 and LastUsedAt set, got count=%d lastUsed=%v",
			uRec.Credentials[0].SignCount, uRec.Credentials[0].LastUsedAt)
	}

	// Delete credential and verify list is empty
	deleted, err := provider.DeleteCredential(ctx, "alice", creds[0].ID)
	if err != nil || !deleted {
		t.Fatalf("expected DeleteCredential to succeed, deleted=%v err=%v", deleted, err)
	}
	credsAfter, err := provider.ListCredentials(ctx, "alice")
	if err != nil || len(credsAfter) != 0 {
		t.Fatalf("expected 0 credentials after delete, got %d (err=%v)", len(credsAfter), err)
	}
}

func TestResolveRP_RespectsExplicitOriginsAndDefaults(t *testing.T) {
	// Explicit RPOrigins on localhost must NOT inject default dev ports
	rpID, origins := webauthn.ResolveRP(webauthn.Config{
		RPID:      "localhost",
		RPOrigins: []string{"https://localhost:8443/"},
	})
	if rpID != "localhost" {
		t.Fatalf("expected rpID 'localhost', got %q", rpID)
	}
	if len(origins) != 1 || origins[0] != "https://localhost:8443" {
		t.Fatalf("expected only explicit origin ['https://localhost:8443'], got %v", origins)
	}

	// Omitting RPOrigins on localhost populates default dev origins
	_, defaultOrigins := webauthn.ResolveRP(webauthn.Config{
		IssuerURI: "http://localhost:8080",
	})
	if len(defaultOrigins) < 4 {
		t.Fatalf("expected default localhost origins to be populated, got %v", defaultOrigins)
	}

	// Non-localhost domain without explicit RPOrigins defaults to https://<rpID>
	rpID2, origins2 := webauthn.ResolveRP(webauthn.Config{
		RPID: "auth.example.org",
	})
	if rpID2 != "auth.example.org" || len(origins2) != 1 || origins2[0] != "https://auth.example.org" {
		t.Fatalf("unexpected resolved RP: rpID=%q origins=%v", rpID2, origins2)
	}
}

func TestProvider_SecurityAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	store := webauthn.NewMemoryStore()
	store.PutUser(webauthn.UserRecord{
		Subject:     "alice",
		Username:    "alice",
		DisplayName: "Alice",
	})
	store.PutUser(webauthn.UserRecord{
		Subject:     "bob",
		Username:    "bob",
		DisplayName: "Bob",
	})

	provider, err := webauthn.NewProvider(webauthn.Config{
		IssuerURI:      "https://auth.example.com",
		RPDisplayName:  "Gauss Security Test",
		SessionTTL:     50 * time.Millisecond,
		MaxLabelLength: 10,
	}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}

	authDev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")

	// 1. Cross-user registration challenge hijack must fail
	opts, err := provider.BeginRegistration(ctx, "sess-cross", "alice")
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}
	challengeB64, _ := opts["challenge"].(string)
	userMap, _ := opts["user"].(map[string]any)
	userHandleB64, _ := userMap["id"].(string)
	userHandle, _ := base64.RawURLEncoding.DecodeString(userHandleB64)
	att := authDev.makeAttestation(t, challengeB64, userHandle)
	rawAtt, _ := json.Marshal(att)

	if _, err := provider.FinishRegistration(ctx, "sess-cross", "bob", rawAtt, "Hijack"); !errors.Is(err, webauthn.ErrChallengeInvalid) {
		t.Fatalf("expected ErrChallengeInvalid on cross-user finish, got %v", err)
	}

	// 2. VerifyRegistration resolves subject from IdentInfo.Claims["sub"] and truncates long label
	opts2, err := provider.BeginRegistration(ctx, "sess-sub", "alice")
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}
	ch2, _ := opts2["challenge"].(string)
	att2 := authDev.makeAttestation(t, ch2, userHandle)
	identFromClaims := gauss.IdentInfo{
		ID:     "sess-sub",
		Claims: map[string]any{rfc7519.ClaimSub: "alice"},
	}
	if err := provider.VerifyRegistration(ctx, identFromClaims, att2, "  1234567890ABCDEFGHIJ  "); err != nil {
		t.Fatalf("VerifyRegistration with sub claim failed: %v", err)
	}

	creds, err := provider.ListCredentials(ctx, "alice")
	if err != nil || len(creds) != 1 {
		t.Fatalf("expected 1 credential, got %d (err=%v)", len(creds), err)
	}
	if creds[0].Label != "1234567890" {
		t.Fatalf("expected truncated label '1234567890', got %q", creds[0].Label)
	}

	// 3. First login bumps signCount to 1, second login with rolled-back signCount triggers ErrCloneDetected
	loginOpts1, err := provider.BeginDiscoverableLogin("login-1")
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin failed: %v", err)
	}
	chLogin1, _ := loginOpts1["challenge"].(string)
	assertion1 := authDev.makeAssertion(t, chLogin1) // signCount becomes 1
	if _, valid, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "login-1"}, assertion1); err != nil || !valid {
		t.Fatalf("first VerifyAssertion failed: valid=%v err=%v", valid, err)
	}

	// Roll back authenticator signCount to 0 -> next assertion sends signCount=1 (<= stored 1)
	authDev.signCount = 0
	loginOpts2, err := provider.BeginDiscoverableLogin("login-2")
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin failed: %v", err)
	}
	chLogin2, _ := loginOpts2["challenge"].(string)
	assertion2 := authDev.makeAssertion(t, chLogin2)
	if _, _, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "login-2"}, assertion2); !errors.Is(err, webauthn.ErrCloneDetected) {
		t.Fatalf("expected ErrCloneDetected on signCount rollback, got %v", err)
	}

	// 4. Expired challenge must fail with ErrChallengeInvalid
	expOpts, err := provider.BeginDiscoverableLogin("login-exp")
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin failed: %v", err)
	}
	time.Sleep(70 * time.Millisecond)
	chExp, _ := expOpts["challenge"].(string)
	authDev.signCount = 5
	if _, _, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "login-exp"}, authDev.makeAssertion(t, chExp)); !errors.Is(err, webauthn.ErrChallengeInvalid) {
		t.Fatalf("expected ErrChallengeInvalid on expired challenge, got %v", err)
	}

	// 5. MemoryStore.AddCredential clones input and rejects duplicates
	origID := []byte("cred-immutable-id")
	rec := webauthn.CredentialRecord{ID: origID, PublicKey: []byte("pk"), Label: "Desk Key"}
	if err := store.AddCredential(ctx, "bob", rec); err != nil {
		t.Fatalf("AddCredential failed: %v", err)
	}
	// Mutating caller's slice must not mutate stored credential ID
	origID[0] = 'X'
	bobRec, err := store.FindUserBySubject(ctx, "bob")
	if err != nil || len(bobRec.Credentials) != 1 || !strings.HasPrefix(string(bobRec.Credentials[0].ID), "cred-") {
		t.Fatalf("expected stored credential ID to remain immutable, got %q", string(bobRec.Credentials[0].ID))
	}
	if err := store.AddCredential(ctx, "bob", webauthn.CredentialRecord{ID: []byte("cred-immutable-id")}); !errors.Is(err, webauthn.ErrCredentialAlreadyExists) {
		t.Fatalf("expected ErrCredentialAlreadyExists on duplicate credential, got %v", err)
	}
}
