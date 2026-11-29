package domain

import (
	"time"
)

// User represents an interactive human principal in Forrellat IdP.
type User struct {
	BaseEntity   `bson:",inline"`
	Username     string    `bson:"username" json:"username"`
	Email        string    `bson:"email" json:"email"`
	Name         string    `bson:"name,omitempty" json:"name,omitempty"`
	PasswordHash string    `bson:"password_hash,omitempty" json:"-"`
	Roles        []string  `bson:"roles,omitempty" json:"roles,omitempty"`
	CreatedAt    time.Time `bson:"created_at" json:"created_at"`
	UpdatedAt    time.Time `bson:"updated_at" json:"updated_at"`
}
