package domain

import (
	"time"
)

// Session represents an authenticated user session in Forrellat IdP.
type Session struct {
	BaseEntity `bson:",inline"`
	SessionID  string    `bson:"session_id" json:"session_id"`
	Subject    string    `bson:"subject" json:"subject"`
	ClientID   string    `bson:"client_id,omitempty" json:"client_id,omitempty"`
	AMR        []string  `bson:"amr,omitempty" json:"amr,omitempty"`
	ACR        string    `bson:"acr,omitempty" json:"acr,omitempty"`
	AuthTime   time.Time `bson:"auth_time" json:"auth_time"`
	ExpiresAt  time.Time `bson:"expires_at" json:"expires_at"`
	CreatedAt  time.Time `bson:"created_at" json:"created_at"`
}
