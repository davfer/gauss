package domain

import (
	"time"
)

// Client represents an OAuth 2.0 / OIDC registered client application in Forrellat IdP.
type Client struct {
	BaseEntity        `bson:",inline"`
	ClientID          string    `bson:"client_id" json:"client_id"`
	ClientSecret      string    `bson:"client_secret,omitempty" json:"-"`
	ClientName        string    `bson:"client_name" json:"client_name"`
	RedirectURIs      []string  `bson:"redirect_uris" json:"redirect_uris"`
	AllowedGrantTypes []string  `bson:"allowed_grant_types" json:"allowed_grant_types"`
	AllowedScopes     []string  `bson:"allowed_scopes" json:"allowed_scopes"`
	RequirePKCE       bool      `bson:"require_pkce" json:"require_pkce"`
	CreatedAt         time.Time `bson:"created_at" json:"created_at"`
	UpdatedAt         time.Time `bson:"updated_at" json:"updated_at"`
}
