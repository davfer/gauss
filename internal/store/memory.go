package store

import (
	"context"
	"sync"
	"time"
)

// MemoryStore provides a thread-safe in-memory implementation of SessionStore with TTL support.
type MemoryStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

// NewMemoryStore creates a new in-memory session store.
func NewMemoryStore() *MemoryStore {
	store := &MemoryStore{
		sessions: make(map[string]*Session),
	}
	// Background cleanup of expired sessions
	go store.startCleanup(1 * time.Minute)
	return store
}

// Save persists or updates an authentication session.
func (m *MemoryStore) Save(ctx context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	s.UpdatedAt = now
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.ExpiresAt.IsZero() {
		s.ExpiresAt = now.Add(15 * time.Minute)
	}

	// Store copy
	clone := *s
	m.sessions[s.IdentID] = &clone
	return nil
}

// Get retrieves an active session by identID. Returns ErrSessionNotFound if not present or expired.
func (m *MemoryStore) Get(ctx context.Context, identID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, ok := m.sessions[identID]
	if !ok {
		return nil, ErrSessionNotFound
	}

	if time.Now().After(s.ExpiresAt) {
		return nil, ErrSessionNotFound
	}

	clone := *s
	return &clone, nil
}

// Delete removes a session from memory.
func (m *MemoryStore) Delete(ctx context.Context, identID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.sessions, identID)
	return nil
}

func (m *MemoryStore) startCleanup(interval time.Duration) {
	ticker := time.NewTicker(interval)
	for range ticker.C {
		m.cleanupExpired()
	}
}

func (m *MemoryStore) cleanupExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for id, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, id)
		}
	}
}
