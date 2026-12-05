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
	"sync"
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
	return v.makeAttestationWithFlags(t, challengeB64, userHandle, 0x01|0x04|0x40) // UP | UV | AT
}

func (v *virtualAuthenticator) makeAttestationWithFlags(t *testing.T, challengeB64 string, userHandle []byte, flags byte) map[string]any {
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
	authData = append(authData, flags)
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
	return v.makeAssertionWithOptions(t, challengeB64, v.signCount, 0x01|0x04) // UP | UV
}

func (v *virtualAuthenticator) makeAssertionWithOptions(t *testing.T, challengeB64 string, signCount uint32, flags byte) map[string]any {
	t.Helper()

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
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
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

	// Explicit RPOrigins with IssuerURI must NOT silently trust IssuerURI's origin
	rpIDExplicit, originsExplicit := webauthn.ResolveRP(webauthn.Config{
		IssuerURI: "https://issuer.example.com",
		RPOrigins: []string{"https://login.example.com/"},
	})
	if rpIDExplicit != "issuer.example.com" {
		t.Fatalf("expected rpID derived from IssuerURI 'issuer.example.com', got %q", rpIDExplicit)
	}
	if len(originsExplicit) != 1 || originsExplicit[0] != "https://login.example.com" {
		t.Fatalf("expected ONLY explicit origin ['https://login.example.com'], got %v", originsExplicit)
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

type hookedStore struct {
	*webauthn.MemoryStore
	onUpdateUsage    func(ctx context.Context, subject string, cred webauthn.CredentialRecord) error
	onBeforeFindCred func()
	onBeforeSetUH    func()
}

func (h *hookedStore) FindUserByCredential(ctx context.Context, credentialID, userHandle []byte) (*webauthn.UserRecord, error) {
	if h.onBeforeFindCred != nil {
		h.onBeforeFindCred()
	}
	return h.MemoryStore.FindUserByCredential(ctx, credentialID, userHandle)
}

func (h *hookedStore) SetUserHandle(ctx context.Context, subject string, userHandle []byte) ([]byte, error) {
	if h.onBeforeSetUH != nil {
		h.onBeforeSetUH()
	}
	return h.MemoryStore.SetUserHandle(ctx, subject, userHandle)
}

func (h *hookedStore) UpdateCredentialUsage(ctx context.Context, subject string, cred webauthn.CredentialRecord) error {
	if h.onUpdateUsage != nil {
		return h.onUpdateUsage(ctx, subject, cred)
	}
	return h.MemoryStore.UpdateCredentialUsage(ctx, subject, cred)
}

func TestProvider_PropagatesCredentialUsagePersistenceError(t *testing.T) {
	ctx := context.Background()
	base := webauthn.NewMemoryStore()
	base.PutUser(webauthn.UserRecord{Subject: "alice", Username: "alice"})

	persistErr := errors.New("database write unavailable")
	failWrites := false
	store := &hookedStore{
		MemoryStore: base,
		onUpdateUsage: func(ctx context.Context, subject string, cred webauthn.CredentialRecord) error {
			if failWrites {
				return persistErr
			}
			return base.UpdateCredentialUsage(ctx, subject, cred)
		},
	}

	provider, err := webauthn.NewProvider(webauthn.Config{IssuerURI: "https://auth.example.com"}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}

	authDev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")
	regOpts, _ := provider.BeginRegistration(ctx, "reg-1", "alice")
	chReg, _ := regOpts["challenge"].(string)
	uMap, _ := regOpts["user"].(map[string]any)
	uh, _ := base64.RawURLEncoding.DecodeString(uMap["id"].(string))
	rawAtt, _ := json.Marshal(authDev.makeAttestation(t, chReg, uh))
	if _, err := provider.FinishRegistration(ctx, "reg-1", "alice", rawAtt, "Key"); err != nil {
		t.Fatalf("FinishRegistration failed: %v", err)
	}

	failWrites = true
	loginOpts, _ := provider.BeginDiscoverableLogin("login-fail")
	assertion := authDev.makeAssertion(t, loginOpts["challenge"].(string))
	_, valid, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "login-fail"}, assertion)
	if valid || !errors.Is(err, persistErr) {
		t.Fatalf("expected persistence error %v with valid=false, got valid=%v err=%v", persistErr, valid, err)
	}
}

func TestProvider_PersistsAndRestoresStickyCloneWarning(t *testing.T) {
	ctx := context.Background()
	store := webauthn.NewMemoryStore()
	store.PutUser(webauthn.UserRecord{Subject: "alice", Username: "alice"})

	provider, err := webauthn.NewProvider(webauthn.Config{IssuerURI: "https://auth.example.com"}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}

	authDev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")
	regOpts, _ := provider.BeginRegistration(ctx, "reg-sticky", "alice")
	chReg, _ := regOpts["challenge"].(string)
	uMap, _ := regOpts["user"].(map[string]any)
	uh, _ := base64.RawURLEncoding.DecodeString(uMap["id"].(string))
	rawAtt, _ := json.Marshal(authDev.makeAttestationWithFlags(t, chReg, uh, 0x01|0x04|0x08|0x10|0x40)) // UP|UV|BE|BS|AT
	if _, err := provider.FinishRegistration(ctx, "reg-sticky", "alice", rawAtt, "Synced Key"); err != nil {
		t.Fatalf("FinishRegistration failed: %v", err)
	}

	// 1. First login advances stored SignCount to 2
	opts1, _ := provider.BeginDiscoverableLogin("l1")
	a1 := authDev.makeAssertionWithOptions(t, opts1["challenge"].(string), 2, 0x01|0x04|0x08|0x10) // UP|UV|BE|BS
	if _, valid, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "l1"}, a1); err != nil || !valid {
		t.Fatalf("first login failed: valid=%v err=%v", valid, err)
	}

	// 2. Backed-up login with rolled-back SignCount=1 triggers CloneWarning=true, allowed because BackupState=true
	opts2, _ := provider.BeginDiscoverableLogin("l2")
	a2 := authDev.makeAssertionWithOptions(t, opts2["challenge"].(string), 1, 0x01|0x04|0x08|0x10) // UP|UV|BE|BS
	if _, valid, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "l2"}, a2); err != nil || !valid {
		t.Fatalf("backed-up login with clone warning should succeed, got valid=%v err=%v", valid, err)
	}

	// Verify CloneWarning was persisted in store
	uRec, _ := store.FindUserBySubject(ctx, "alice")
	if !uRec.Credentials[0].CloneWarning {
		t.Fatal("expected CloneWarning=true to be persisted on credential record")
	}

	// 3. Subsequent non-backed-up login (BE=1, BS=0) with an INCREASED counter (10 > 2) must still be rejected
	opts3, _ := provider.BeginDiscoverableLogin("l3")
	a3 := authDev.makeAssertionWithOptions(t, opts3["challenge"].(string), 10, 0x01|0x04|0x08) // UP|UV|BE (BS=0)
	if _, valid, err := provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "l3"}, a3); valid || !errors.Is(err, webauthn.ErrCloneDetected) {
		t.Fatalf("expected ErrCloneDetected from sticky CloneWarning, got valid=%v err=%v", valid, err)
	}
}

func TestProvider_ConcurrentAssertionsWithSameSignCount_RejectsClone(t *testing.T) {
	ctx := context.Background()
	base := webauthn.NewMemoryStore()
	base.PutUser(webauthn.UserRecord{Subject: "alice", Username: "alice"})

	store := &hookedStore{
		MemoryStore: base,
		onBeforeFindCred: func() {
			// Slow down lookup slightly to widen any race window if assertions were not serialized
			time.Sleep(15 * time.Millisecond)
		},
	}

	provider, err := webauthn.NewProvider(webauthn.Config{IssuerURI: "https://auth.example.com"}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}

	authDev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")
	regOpts, _ := provider.BeginRegistration(ctx, "reg-conc", "alice")
	uMap, _ := regOpts["user"].(map[string]any)
	uh, _ := base64.RawURLEncoding.DecodeString(uMap["id"].(string))
	rawAtt, _ := json.Marshal(authDev.makeAttestation(t, regOpts["challenge"].(string), uh))
	if _, err := provider.FinishRegistration(ctx, "reg-conc", "alice", rawAtt, "HW Key"); err != nil {
		t.Fatalf("FinishRegistration failed: %v", err)
	}

	// Two concurrent ceremonies for the same credential both asserting SignCount=1
	optsA, _ := provider.BeginDiscoverableLogin("conc-a")
	optsB, _ := provider.BeginDiscoverableLogin("conc-b")
	assertA := authDev.makeAssertionWithOptions(t, optsA["challenge"].(string), 1, 0x01|0x04)
	assertB := authDev.makeAssertionWithOptions(t, optsB["challenge"].(string), 1, 0x01|0x04)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, _, errs[0] = provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "conc-a"}, assertA)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, _, errs[1] = provider.VerifyAssertion(ctx, gauss.IdentInfo{ID: "conc-b"}, assertB)
	}()
	close(start)
	wg.Wait()

	var okCount, cloneCount int
	for _, e := range errs {
		if e == nil {
			okCount++
		} else if errors.Is(e, webauthn.ErrCloneDetected) {
			cloneCount++
		} else {
			t.Fatalf("unexpected error in concurrent assertion test: %v", e)
		}
	}
	if okCount != 1 || cloneCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 ErrCloneDetected, got ok=%d clone=%d (errs=%v)", okCount, cloneCount, errs)
	}
}

func TestProvider_ConcurrentFirstRegistration_SharesCanonicalUserHandle(t *testing.T) {
	ctx := context.Background()
	base := webauthn.NewMemoryStore()
	base.PutUser(webauthn.UserRecord{Subject: "alice", Username: "alice"})

	// Force both concurrent BeginRegistration calls to observe empty UserHandle before either persists
	var arrived sync.WaitGroup
	arrived.Add(2)
	release := make(chan struct{})
	go func() {
		arrived.Wait()
		close(release)
	}()

	store := &hookedStore{
		MemoryStore: base,
		onBeforeSetUH: func() {
			arrived.Done()
			<-release
		},
	}

	provider, err := webauthn.NewProvider(webauthn.Config{IssuerURI: "https://auth.example.com"}, store)
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}

	opts := make([]map[string]any, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		idx := i
		go func() {
			defer wg.Done()
			opts[idx], errs[idx] = provider.BeginRegistration(ctx, "reg-race-"+string(rune('a'+idx)), "alice")
		}()
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("BeginRegistration %d failed: %v", i, e)
		}
	}

	handleA := opts[0]["user"].(map[string]any)["id"].(string)
	handleB := opts[1]["user"].(map[string]any)["id"].(string)
	if handleA == "" || handleA != handleB {
		t.Fatalf("expected both concurrent ceremonies to receive the same canonical user handle, got %q vs %q", handleA, handleB)
	}

	// Both ceremonies can complete against the canonical handle
	uhBytes, _ := base64.RawURLEncoding.DecodeString(handleA)
	for i := 0; i < 2; i++ {
		dev := newVirtualAuthenticator(t, "auth.example.com", "https://auth.example.com")
		rawAtt, _ := json.Marshal(dev.makeAttestation(t, opts[i]["challenge"].(string), uhBytes))
		if _, err := provider.FinishRegistration(ctx, "reg-race-"+string(rune('a'+i)), "alice", rawAtt, "Device"); err != nil {
			t.Fatalf("FinishRegistration %d failed: %v", i, err)
		}
	}
}
