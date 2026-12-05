package webauthn

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// ErrUserNotFound indicates the target user does not exist in the CredentialStore.
var ErrUserNotFound = errors.New("webauthn: user not found")

// ErrCredentialAlreadyExists indicates the credential ID is already enrolled for the user.
var ErrCredentialAlreadyExists = errors.New("webauthn: credential already registered")

// CredentialRecord is the storage-agnostic representation of a registered FIDO2 / WebAuthn passkey.
type CredentialRecord struct {
	ID              []byte
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       uint32
	CloneWarning    bool
	Transports      []string
	BackupEligible  bool
	BackupState     bool
	Label           string
	CreatedAt       time.Time
	LastUsedAt      *time.Time
}

// CredentialSummary is the safe public DTO for displaying enrolled passkeys to a user.
type CredentialSummary struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Transports  []string `json:"transports,omitempty"`
	BackupState bool     `json:"backupState"`
	CreatedAt   string   `json:"createdAt,omitempty"`
	LastUsedAt  string   `json:"lastUsedAt,omitempty"`
}

// Summary converts a CredentialRecord into a public CredentialSummary.
func (c CredentialRecord) Summary() CredentialSummary {
	label := c.Label
	if label == "" {
		label = "Passkey"
	}
	s := CredentialSummary{
		ID:          EncodeCredentialID(c.ID),
		Label:       label,
		Transports:  append([]string(nil), c.Transports...),
		BackupState: c.BackupState,
	}
	if !c.CreatedAt.IsZero() {
		s.CreatedAt = c.CreatedAt.UTC().Format(time.RFC3339)
	}
	if c.LastUsedAt != nil && !c.LastUsedAt.IsZero() {
		s.LastUsedAt = c.LastUsedAt.UTC().Format(time.RFC3339)
	}
	return s
}

// UserRecord holds the identity metadata and registered passkeys for a user.
type UserRecord struct {
	Subject     string
	Username    string
	DisplayName string
	UserHandle  []byte
	Credentials []CredentialRecord
}

// Clone returns a deep copy of the CredentialRecord so callers cannot mutate backing slices or pointers.
func (c CredentialRecord) Clone() CredentialRecord {
	cp := c
	cp.ID = append([]byte(nil), c.ID...)
	cp.PublicKey = append([]byte(nil), c.PublicKey...)
	cp.AAGUID = append([]byte(nil), c.AAGUID...)
	cp.Transports = append([]string(nil), c.Transports...)
	if c.LastUsedAt != nil {
		t := *c.LastUsedAt
		cp.LastUsedAt = &t
	}
	return cp
}

// Clone returns a deep copy of the UserRecord so callers cannot mutate backing state.
func (u *UserRecord) Clone() *UserRecord {
	if u == nil {
		return nil
	}
	cp := &UserRecord{
		Subject:     u.Subject,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		UserHandle:  append([]byte(nil), u.UserHandle...),
		Credentials: make([]CredentialRecord, len(u.Credentials)),
	}
	for i, c := range u.Credentials {
		cp.Credentials[i] = c.Clone()
	}
	return cp
}

// CredentialStore decouples the Gauss WebAuthn Provider from any specific database,
// directory service, or Kubernetes API.
type CredentialStore interface {
	// FindUserBySubject looks up a user by subject or username. Returns (nil, ErrUserNotFound) if absent.
	FindUserBySubject(ctx context.Context, subject string) (*UserRecord, error)

	// FindUserByCredential looks up the user owning credentialID (and optionally matching userHandle).
	// Returns (nil, nil) if no matching credential is registered.
	FindUserByCredential(ctx context.Context, credentialID, userHandle []byte) (*UserRecord, error)

	// SetUserHandle atomically persists userHandle for subject only if no user handle
	// is currently set, and returns the canonical stored user handle.
	// If a handle was already initialized concurrently, implementations MUST keep
	// the existing handle and return it without overwriting it.
	SetUserHandle(ctx context.Context, subject string, userHandle []byte) ([]byte, error)

	// AddCredential appends a newly verified passkey credential to the user's record.
	// Implementations SHOULD return ErrCredentialAlreadyExists on duplicate credential IDs.
	AddCredential(ctx context.Context, subject string, cred CredentialRecord) error

	// UpdateCredentialUsage updates SignCount, CloneWarning, BackupEligible, BackupState, and LastUsedAt
	// after a successful assertion verification.
	// Implementations SHOULD enforce atomic monotonic SignCount progression and return ErrCloneDetected
	// if a concurrent update already advanced the counter for a non-backed-up credential.
	UpdateCredentialUsage(ctx context.Context, subject string, cred CredentialRecord) error

	// DeleteCredential removes a credential by raw ID and reports whether one was deleted.
	DeleteCredential(ctx context.Context, subject string, credentialID []byte) (bool, error)
}

// EncodeCredentialID encodes a raw WebAuthn credential ID to unpadded base64url.
func EncodeCredentialID(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

// DecodeCredentialID decodes an unpadded base64url WebAuthn credential ID.
func DecodeCredentialID(encoded string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(encoded)
}

// MemoryStore is a thread-safe in-memory CredentialStore suitable for tests,
// demos, and single-node deployments.
type MemoryStore struct {
	mu    sync.RWMutex
	users map[string]*UserRecord
}

// NewMemoryStore initializes an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users: make(map[string]*UserRecord),
	}
}

// PutUser inserts or replaces a user record in the store.
func (m *MemoryStore) PutUser(u UserRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.Subject == "" {
		u.Subject = u.Username
	}
	if u.Username == "" {
		u.Username = u.Subject
	}
	m.users[u.Subject] = u.Clone()
}

func (m *MemoryStore) FindUserBySubject(_ context.Context, subject string) (*UserRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if u, ok := m.users[subject]; ok {
		return u.Clone(), nil
	}
	for _, u := range m.users {
		if u.Username == subject {
			return u.Clone(), nil
		}
	}
	return nil, ErrUserNotFound
}

func (m *MemoryStore) FindUserByCredential(_ context.Context, credentialID, userHandle []byte) (*UserRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if len(userHandle) > 0 && len(u.UserHandle) > 0 && !bytes.Equal(u.UserHandle, userHandle) {
			continue
		}
		for _, c := range u.Credentials {
			if bytes.Equal(c.ID, credentialID) {
				return u.Clone(), nil
			}
		}
	}
	return nil, nil
}

func (m *MemoryStore) SetUserHandle(_ context.Context, subject string, userHandle []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.lookupLocked(subject)
	if !ok {
		return nil, ErrUserNotFound
	}
	if len(u.UserHandle) == 0 {
		u.UserHandle = append([]byte(nil), userHandle...)
	}
	return append([]byte(nil), u.UserHandle...), nil
}

func (m *MemoryStore) AddCredential(_ context.Context, subject string, cred CredentialRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.lookupLocked(subject)
	if !ok {
		return ErrUserNotFound
	}
	for _, existing := range u.Credentials {
		if bytes.Equal(existing.ID, cred.ID) {
			return ErrCredentialAlreadyExists
		}
	}
	u.Credentials = append(u.Credentials, cred.Clone())
	return nil
}

func (m *MemoryStore) UpdateCredentialUsage(_ context.Context, subject string, cred CredentialRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.lookupLocked(subject)
	if !ok {
		return ErrUserNotFound
	}
	for i := range u.Credentials {
		if bytes.Equal(u.Credentials[i].ID, cred.ID) {
			existing := &u.Credentials[i]
			if (cred.SignCount != 0 || existing.SignCount != 0) && cred.SignCount <= existing.SignCount {
				existing.CloneWarning = true
				if !cred.BackupState {
					return ErrCloneDetected
				}
			} else {
				existing.SignCount = cred.SignCount
			}
			if cred.CloneWarning {
				existing.CloneWarning = true
			}
			existing.BackupEligible = cred.BackupEligible
			existing.BackupState = cred.BackupState
			if cred.LastUsedAt != nil {
				t := *cred.LastUsedAt
				existing.LastUsedAt = &t
			}
			return nil
		}
	}
	return nil
}

func (m *MemoryStore) DeleteCredential(_ context.Context, subject string, credentialID []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.lookupLocked(subject)
	if !ok {
		return false, ErrUserNotFound
	}
	filtered := make([]CredentialRecord, 0, len(u.Credentials))
	deleted := false
	for _, c := range u.Credentials {
		if bytes.Equal(c.ID, credentialID) {
			deleted = true
			continue
		}
		filtered = append(filtered, c)
	}
	if deleted {
		u.Credentials = filtered
	}
	return deleted, nil
}

func (m *MemoryStore) lookupLocked(subject string) (*UserRecord, bool) {
	if u, ok := m.users[subject]; ok {
		return u, true
	}
	for _, u := range m.users {
		if u.Username == subject {
			return u, true
		}
	}
	return nil, false
}
