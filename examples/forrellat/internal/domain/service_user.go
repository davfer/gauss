package domain

import (
	"time"
)

// ServiceUser represents a non-interactive machine or service principal in Forrellat IdP.
type ServiceUser struct {
	BaseEntity  `bson:",inline"`
	ServiceName string    `bson:"service_name" json:"service_name"`
	Description string    `bson:"description,omitempty" json:"description,omitempty"`
	SecretHash  string    `bson:"secret_hash,omitempty" json:"-"`
	Roles       []string  `bson:"roles,omitempty" json:"roles,omitempty"`
	CreatedAt   time.Time `bson:"created_at" json:"created_at"`
	UpdatedAt   time.Time `bson:"updated_at" json:"updated_at"`
}
