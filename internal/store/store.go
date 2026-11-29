package store

import (
	"context"
	"errors"
	"time"

	"github.com/davfer/gauss"
)

var (
	// ErrSessionNotFound is returned when an authentication session does not exist or has expired.
	ErrSessionNotFound = errors.New("gauss: session not found")
)

// Session represents an in-flight authentication state managed by Gauss.
type Session struct {
	IdentID        string                 `json:"ident_id"`
	FlowID         string                 `json:"flow_id,omitempty"`
	ClientID       string                 `json:"client_id,omitempty"`
	User           string                 `json:"user,omitempty"`
	CurrentProofs  []*gauss.Proof         `json:"current_proofs"`
	RequiredProofs []*gauss.RequiredProof `json:"required_proofs"`
	Client         *gauss.ClientInfo      `json:"client,omitempty"`
	RedirectTo     string                 `json:"redirect_to,omitempty"`
	IsComplete     bool                   `json:"is_complete"`
	CreatedAt      time.Time              `json:"created_at"`
	UpdatedAt      time.Time              `json:"updated_at"`
	ExpiresAt      time.Time              `json:"expires_at"`
}

// SessionStore defines the abstraction for managing authentication session state.
type SessionStore interface {
	Save(ctx context.Context, session *Session) error
	Get(ctx context.Context, identID string) (*Session, error)
	Delete(ctx context.Context, identID string) error
}
