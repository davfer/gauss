package webauthn

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowa "github.com/go-webauthn/webauthn/webauthn"

	"github.com/davfer/gauss"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7519"
)

const (
	defaultSessionTTL     = 5 * time.Minute
	defaultMaxLabelLength = 64
	defaultRPDisplayName  = "Gauss"
)

var (
	// ErrDisabled is returned when a WebAuthn ceremony is requested while the Provider is disabled.
	ErrDisabled = errors.New("webauthn: provider is not enabled")

	// ErrSessionRequired is returned when an empty session key is provided.
	ErrSessionRequired = errors.New("webauthn: session key is required")

	// ErrChallengeInvalid is returned when a login or registration challenge is missing, expired, or bound to another user.
	ErrChallengeInvalid = errors.New("webauthn: challenge expired or invalid; please try again")

	// ErrCloneDetected is returned when a non-backed-up hardware authenticator reports a SignCount rollback.
	ErrCloneDetected = errors.New("webauthn: authenticator clone warning detected")
)

// Config configures the WebAuthn Relying Party and ceremony lifecycle.
type Config struct {
	// Enabled explicitly turns WebAuthn on or off.
	// When nil, WebAuthn is automatically enabled whenever a valid non-IP RPID can be resolved.
	Enabled *bool

	// IssuerURI is an optional OIDC/OAuth2 issuer URL used to derive RPID and origin when not set explicitly.
	IssuerURI string

	// RPID is the WebAuthn Relying Party ID (must be a valid domain or "localhost", never an IP address).
	RPID string

	// RPDisplayName is the human-friendly Relying Party name presented by browser/OS prompts.
	RPDisplayName string

	// RPOrigins is the explicit allowlist of browser origins permitted to complete ceremonies.
	RPOrigins []string

	// SessionTTL controls how long single-use login/registration challenges remain valid.
	// Defaults to 5 minutes.
	SessionTTL time.Duration

	// MaxLabelLength caps user-supplied passkey display labels. Defaults to 64 runes.
	MaxLabelLength int
}

type loginEntry struct {
	data      gowa.SessionData
	expiresAt time.Time
}

type regEntry struct {
	subject   string
	data      gowa.SessionData
	expiresAt time.Time
}

type credLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Provider manages FIDO2 / WebAuthn passkey login and registration ceremonies
// on top of an arbitrary CredentialStore.
// It directly implements both gauss.WebAuthnVerifier and gauss.WebAuthnRegistrar.
type Provider struct {
	wa             *gowa.WebAuthn
	store          CredentialStore
	enabled        bool
	sessionTTL     time.Duration
	maxLabelLength int
	nowFunc        func() time.Time

	mu            sync.Mutex
	loginSessions map[string]*loginEntry
	regSessions   map[string]*regEntry
	credLocks     map[string]*credLockEntry
}

// Compile-time assertions that Provider satisfies both Gauss WebAuthn interfaces.
var (
	_ gauss.WebAuthnVerifier  = (*Provider)(nil)
	_ gauss.WebAuthnRegistrar = (*Provider)(nil)
)

// NewProvider initializes a WebAuthn Relying Party Provider backed by store.
// If WebAuthn is explicitly disabled or the resolved RPID is empty or a raw IP address
// (which the W3C WebAuthn specification forbids), NewProvider returns a disabled Provider
// (Enabled() == false) without error.
func NewProvider(cfg Config, store CredentialStore) (*Provider, error) {
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	maxLabel := cfg.MaxLabelLength
	if maxLabel <= 0 {
		maxLabel = defaultMaxLabelLength
	}

	p := &Provider{
		store:          store,
		sessionTTL:     ttl,
		maxLabelLength: maxLabel,
		nowFunc:        time.Now,
		loginSessions:  make(map[string]*loginEntry),
		regSessions:    make(map[string]*regEntry),
		credLocks:      make(map[string]*credLockEntry),
	}

	if cfg.Enabled != nil && !*cfg.Enabled {
		return p, nil
	}

	rpID, origins := ResolveRP(cfg)
	if rpID == "" || net.ParseIP(rpID) != nil {
		// Per W3C WebAuthn Level 2, raw IP addresses are not valid RP IDs.
		return p, nil
	}

	rpName := strings.TrimSpace(cfg.RPDisplayName)
	if rpName == "" {
		rpName = defaultRPDisplayName
	}

	wa, err := gowa.New(&gowa.Config{
		RPDisplayName: rpName,
		RPID:          rpID,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: initialize RP (rpId=%q, origins=%v): %w", rpID, origins, err)
	}

	p.wa = wa
	p.enabled = true
	return p, nil
}

// ResolveRP determines the effective RPID and allowed origins from Config.
func ResolveRP(cfg Config) (string, []string) {
	rpID := strings.TrimSpace(cfg.RPID)
	var issuerOrigin string
	if cfg.IssuerURI != "" {
		if u, err := url.Parse(cfg.IssuerURI); err == nil && u.Hostname() != "" {
			if rpID == "" {
				rpID = u.Hostname()
			}
			if u.Scheme != "" && u.Host != "" {
				issuerOrigin = u.Scheme + "://" + u.Host
			}
		}
	}

	seen := make(map[string]struct{})
	var origins []string
	addOrigin := func(o string) {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o == "" {
			return
		}
		if _, exists := seen[o]; !exists {
			seen[o] = struct{}{}
			origins = append(origins, o)
		}
	}

	for _, o := range cfg.RPOrigins {
		addOrigin(o)
	}
	// Only derive origins automatically when no explicit RPOrigins allowlist was configured.
	if len(origins) == 0 {
		if issuerOrigin != "" {
			addOrigin(issuerOrigin)
		}
		if rpID != "" {
			if strings.EqualFold(rpID, "localhost") {
				addOrigin("http://localhost:3000")
				addOrigin("http://localhost:5173")
				addOrigin("http://localhost:8080")
				addOrigin("https://localhost")
			} else if len(origins) == 0 {
				addOrigin("https://" + rpID)
			}
		}
	}

	return rpID, origins
}

// Enabled reports whether the Provider is configured with a valid Relying Party and ready to serve ceremonies.
func (p *Provider) Enabled() bool {
	return p != nil && p.enabled && p.wa != nil
}

// BeginDiscoverableLogin starts a username-less discoverable passkey authentication ceremony
// bound to sessionKey and returns PublicKeyCredentialRequestOptions as a JSON-friendly map.
func (p *Provider) BeginDiscoverableLogin(sessionKey string) (map[string]any, error) {
	if !p.Enabled() {
		return nil, ErrDisabled
	}
	if strings.TrimSpace(sessionKey) == "" {
		return nil, ErrSessionRequired
	}

	assertion, sessionData, err := p.wa.BeginDiscoverableLogin(
		gowa.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin discoverable login: %w", err)
	}

	now := p.nowFunc()
	p.mu.Lock()
	p.pruneExpiredLocked(now)
	p.loginSessions[sessionKey] = &loginEntry{
		data:      *sessionData,
		expiresAt: now.Add(p.sessionTTL),
	}
	p.mu.Unlock()

	return toJSONMap(assertion.Response)
}

// VerifyAssertion implements gauss.WebAuthnVerifier for discoverable passkey login.
func (p *Provider) VerifyAssertion(ctx context.Context, ident gauss.IdentInfo, assertion map[string]any) (string, bool, error) {
	if !p.Enabled() {
		return "", false, ErrDisabled
	}
	if p.store == nil {
		return "", false, errors.New("webauthn: credential store is required")
	}
	if len(assertion) == 0 {
		return "", false, gauss.ErrWebAuthnAssertionRequired
	}

	sessionData, ok := p.consumeLoginSession(ident.ID)
	if !ok {
		return "", false, ErrChallengeInvalid
	}

	rawJSON, err := json.Marshal(assertion)
	if err != nil {
		return "", false, fmt.Errorf("webauthn: marshal assertion payload: %w", err)
	}
	parsedAssertion, err := protocol.ParseCredentialRequestResponseBytes(rawJSON)
	if err != nil {
		return "", false, fmt.Errorf("webauthn: parse assertion: %w", err)
	}

	// Serialize verification and sign-count persistence per credential ID so
	// concurrent assertions cannot observe the same stale counter snapshot.
	unlockCred := p.lockCredential(parsedAssertion.RawID)
	defer unlockCred()

	var matchedUser *UserRecord
	handler := func(rawID, userHandle []byte) (gowa.User, error) {
		u, findErr := p.store.FindUserByCredential(ctx, rawID, userHandle)
		if findErr != nil {
			return nil, findErr
		}
		if u == nil {
			return nil, errors.New("passkey credential not recognized")
		}
		matchedUser = u
		return &userAdapter{user: u}, nil
	}

	_, cred, err := p.wa.ValidatePasskeyLogin(handler, sessionData, parsedAssertion)
	if err != nil {
		return "", false, fmt.Errorf("webauthn: assertion verification failed: %w", err)
	}
	if matchedUser == nil || cred == nil {
		return "", false, gauss.ErrWebAuthnVerificationFailed
	}

	// Reject cloned authenticators when the credential is not a synced/backed-up passkey.
	if cred.Authenticator.CloneWarning && !cred.Flags.BackupState {
		return "", false, ErrCloneDetected
	}

	now := p.nowFunc().UTC()
	subject := effectiveSubject(matchedUser, "")
	if err := p.store.UpdateCredentialUsage(ctx, subject, CredentialRecord{
		ID:             append([]byte(nil), cred.ID...),
		SignCount:      cred.Authenticator.SignCount,
		CloneWarning:   cred.Authenticator.CloneWarning,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		LastUsedAt:     &now,
	}); err != nil {
		return "", false, fmt.Errorf("webauthn: persist credential usage: %w", err)
	}

	username := matchedUser.Username
	if username == "" {
		username = matchedUser.Subject
	}
	return username, true, nil
}

// BeginRegistration starts a discoverable passkey registration ceremony bound to (sessionKey, subject)
// and returns PublicKeyCredentialCreationOptions as a JSON-friendly map.
func (p *Provider) BeginRegistration(ctx context.Context, sessionKey, subject string) (map[string]any, error) {
	if !p.Enabled() {
		return nil, ErrDisabled
	}
	if p.store == nil {
		return nil, errors.New("webauthn: credential store is required")
	}
	if strings.TrimSpace(sessionKey) == "" {
		return nil, ErrSessionRequired
	}

	user, err := p.store.FindUserBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	resolvedSubject := effectiveSubject(user, subject)

	if len(user.UserHandle) == 0 {
		handle := make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return nil, fmt.Errorf("webauthn: generate user handle: %w", err)
		}
		canonical, err := p.store.SetUserHandle(ctx, resolvedSubject, handle)
		if err != nil {
			return nil, fmt.Errorf("webauthn: persist user handle: %w", err)
		}
		if len(canonical) == 0 {
			return nil, errors.New("webauthn: credential store returned empty user handle")
		}
		user.UserHandle = canonical
	}

	waUser := &userAdapter{user: user}
	existingCreds := waUser.WebAuthnCredentials()
	exclusions := make([]protocol.CredentialDescriptor, 0, len(existingCreds))
	for _, c := range existingCreds {
		exclusions = append(exclusions, c.Descriptor())
	}

	requireResident := true
	creation, sessionData, err := p.wa.BeginRegistration(
		waUser,
		gowa.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: &requireResident,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		}),
		gowa.WithExclusions(exclusions),
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin registration: %w", err)
	}

	now := p.nowFunc()
	p.mu.Lock()
	p.pruneExpiredLocked(now)
	p.regSessions[sessionKey] = &regEntry{
		subject:   resolvedSubject,
		data:      *sessionData,
		expiresAt: now.Add(p.sessionTTL),
	}
	p.mu.Unlock()

	return toJSONMap(creation.Response)
}

// FinishRegistration verifies a passkey attestation against the single-use challenge bound to
// (sessionKey, subject), persists the new credential in CredentialStore, and returns its summary.
func (p *Provider) FinishRegistration(
	ctx context.Context,
	sessionKey, subject string,
	rawCredential []byte,
	label string,
) (*CredentialSummary, error) {
	if !p.Enabled() {
		return nil, ErrDisabled
	}
	if p.store == nil {
		return nil, errors.New("webauthn: credential store is required")
	}
	if len(rawCredential) == 0 {
		return nil, errors.New("webauthn: passkey attestation credential is required")
	}

	user, err := p.store.FindUserBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	resolvedSubject := effectiveSubject(user, subject)

	sessionData, ok := p.consumeRegSession(sessionKey, resolvedSubject)
	if !ok {
		return nil, ErrChallengeInvalid
	}

	parsedCreation, err := protocol.ParseCredentialCreationResponseBytes(rawCredential)
	if err != nil {
		return nil, fmt.Errorf("webauthn: parse registration attestation: %w", err)
	}

	cred, err := p.wa.CreateCredential(&userAdapter{user: user}, sessionData, parsedCreation)
	if err != nil {
		return nil, fmt.Errorf("webauthn: passkey attestation verification failed: %w", err)
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}

	rec := CredentialRecord{
		ID:              append([]byte(nil), cred.ID...),
		PublicKey:       append([]byte(nil), cred.PublicKey...),
		AttestationType: cred.AttestationType,
		AAGUID:          append([]byte(nil), cred.Authenticator.AAGUID...),
		SignCount:       cred.Authenticator.SignCount,
		Transports:      transports,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Label:           p.sanitizeLabel(label),
		CreatedAt:       p.nowFunc().UTC(),
	}

	if err := p.store.AddCredential(ctx, resolvedSubject, rec); err != nil {
		return nil, err
	}

	summary := rec.Summary()
	return &summary, nil
}

// VerifyRegistration implements gauss.WebAuthnRegistrar so Provider can be wired directly
// into BasicDecider.WebAuthnRegistrar or gauss.NewWebAuthnPairingStep.
func (p *Provider) VerifyRegistration(ctx context.Context, ident gauss.IdentInfo, credential map[string]any, label string) error {
	subject := strings.TrimSpace(ident.User)
	if subject == "" {
		if sub, ok := ident.Claims[rfc7519.ClaimSub].(string); ok {
			subject = strings.TrimSpace(sub)
		}
	}
	if subject == "" {
		if u, ok := ident.Claims[rfc6749.ParamUsername].(string); ok {
			subject = strings.TrimSpace(u)
		}
	}
	if subject == "" {
		return errors.New("webauthn: authenticated user is required for passkey registration")
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		return fmt.Errorf("webauthn: marshal registration credential: %w", err)
	}
	_, err = p.FinishRegistration(ctx, ident.ID, subject, raw, label)
	return err
}

func effectiveSubject(u *UserRecord, fallback string) string {
	if u != nil {
		if u.Subject != "" {
			return u.Subject
		}
		if u.Username != "" {
			return u.Username
		}
	}
	return fallback
}

// ListCredentials returns safe public summaries of all passkeys enrolled for subject.
func (p *Provider) ListCredentials(ctx context.Context, subject string) ([]CredentialSummary, error) {
	if p.store == nil {
		return []CredentialSummary{}, nil
	}
	user, err := p.store.FindUserBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	if user == nil || len(user.Credentials) == 0 {
		return []CredentialSummary{}, nil
	}
	out := make([]CredentialSummary, 0, len(user.Credentials))
	for _, c := range user.Credentials {
		out = append(out, c.Summary())
	}
	return out, nil
}

// DeleteCredential removes an enrolled passkey by its base64url-encoded credential ID.
func (p *Provider) DeleteCredential(ctx context.Context, subject, encodedCredentialID string) (bool, error) {
	if p.store == nil {
		return false, errors.New("webauthn: credential store is required")
	}
	rawID, err := DecodeCredentialID(strings.TrimSpace(encodedCredentialID))
	if err != nil || len(rawID) == 0 {
		return false, errors.New("webauthn: invalid credential id")
	}
	return p.store.DeleteCredential(ctx, subject, rawID)
}

func (p *Provider) lockCredential(rawID []byte) func() {
	key := string(rawID)
	p.mu.Lock()
	if p.credLocks == nil {
		p.credLocks = make(map[string]*credLockEntry)
	}
	entry, ok := p.credLocks[key]
	if !ok {
		entry = &credLockEntry{}
		p.credLocks[key] = entry
	}
	entry.refs++
	p.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		p.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(p.credLocks, key)
		}
		p.mu.Unlock()
	}
}

func (p *Provider) consumeLoginSession(sessionKey string) (gowa.SessionData, bool) {
	now := p.nowFunc()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneExpiredLocked(now)
	entry, ok := p.loginSessions[sessionKey]
	if !ok {
		return gowa.SessionData{}, false
	}
	delete(p.loginSessions, sessionKey)
	if now.After(entry.expiresAt) {
		return gowa.SessionData{}, false
	}
	return entry.data, true
}

func (p *Provider) consumeRegSession(sessionKey, subject string) (gowa.SessionData, bool) {
	now := p.nowFunc()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneExpiredLocked(now)
	entry, ok := p.regSessions[sessionKey]
	if !ok || entry.subject != subject {
		return gowa.SessionData{}, false
	}
	delete(p.regSessions, sessionKey)
	if now.After(entry.expiresAt) {
		return gowa.SessionData{}, false
	}
	return entry.data, true
}

func (p *Provider) pruneExpiredLocked(now time.Time) {
	for k, v := range p.loginSessions {
		if now.After(v.expiresAt) {
			delete(p.loginSessions, k)
		}
	}
	for k, v := range p.regSessions {
		if now.After(v.expiresAt) {
			delete(p.regSessions, k)
		}
	}
}

func (p *Provider) sanitizeLabel(label string) string {
	cleaned := strings.TrimSpace(label)
	if cleaned == "" {
		return "Passkey"
	}
	runes := []rune(cleaned)
	if len(runes) > p.maxLabelLength {
		cleaned = string(runes[:p.maxLabelLength])
	}
	return cleaned
}

func toJSONMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- go-webauthn User adapter ---

type userAdapter struct {
	user *UserRecord
}

func (u *userAdapter) WebAuthnID() []byte {
	if len(u.user.UserHandle) > 0 {
		return u.user.UserHandle
	}
	if u.user.Subject != "" {
		return []byte(u.user.Subject)
	}
	return []byte(u.user.Username)
}

func (u *userAdapter) WebAuthnName() string {
	if u.user.Username != "" {
		return u.user.Username
	}
	return u.user.Subject
}

func (u *userAdapter) WebAuthnDisplayName() string {
	if u.user.DisplayName != "" {
		return u.user.DisplayName
	}
	return u.WebAuthnName()
}

func (u *userAdapter) WebAuthnCredentials() []gowa.Credential {
	if len(u.user.Credentials) == 0 {
		return nil
	}
	out := make([]gowa.Credential, 0, len(u.user.Credentials))
	for _, c := range u.user.Credentials {
		if len(c.ID) == 0 || len(c.PublicKey) == 0 {
			continue
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
		for _, t := range c.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		attType := c.AttestationType
		if attType == "" {
			attType = "none"
		}
		out = append(out, gowa.Credential{
			ID:              append([]byte(nil), c.ID...),
			PublicKey:       append([]byte(nil), c.PublicKey...),
			AttestationType: attType,
			Transport:       transports,
			Flags: gowa.CredentialFlags{
				UserPresent:    true,
				UserVerified:   true,
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
			},
			Authenticator: gowa.Authenticator{
				AAGUID:       append([]byte(nil), c.AAGUID...),
				SignCount:    c.SignCount,
				CloneWarning: c.CloneWarning,
			},
		})
	}
	return out
}
