package repository

import (
	"context"
	"errors"

	crudomongo "github.com/davfer/crudo/mongo/v2"
	"github.com/davfer/go-specification"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/davfer/forrellat/internal/domain"
)

// Repositories holds all Crudo MongoDB repositories for Forrellat.
type Repositories struct {
	Users        *crudomongo.Repository[*domain.User]
	ServiceUsers *crudomongo.Repository[*domain.ServiceUser]
	Clients      *crudomongo.Repository[*domain.Client]
	Sessions     *crudomongo.Repository[*domain.Session]
}

// NewRepositories initializes all Crudo MongoDB repositories on the provided database.
func NewRepositories(db *mongo.Database) *Repositories {
	return &Repositories{
		Users:        crudomongo.NewMongoRepository[*domain.User](db.Collection("users")),
		ServiceUsers: crudomongo.NewMongoRepository[*domain.ServiceUser](db.Collection("service_users")),
		Clients:      crudomongo.NewMongoRepository[*domain.Client](db.Collection("clients")),
		Sessions:     crudomongo.NewMongoRepository[*domain.Session](db.Collection("sessions")),
	}
}

// FindUserByEmail queries an interactive user by email using go-specification Criteria.
func (r *Repositories) FindUserByEmail(ctx context.Context, email string) (*domain.User, error) {
	spec := specification.Attr{
		Name:       "email",
		Value:      email,
		Comparison: specification.ComparisonEq,
	}
	return r.Users.MatchOne(ctx, spec)
}

// FindUserByUsername queries an interactive user by username using go-specification Criteria.
func (r *Repositories) FindUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	spec := specification.Attr{
		Name:       "username",
		Value:      username,
		Comparison: specification.ComparisonEq,
	}
	return r.Users.MatchOne(ctx, spec)
}

// FindClientByID queries an OAuth 2.0 / OIDC client by client_id using go-specification Criteria.
func (r *Repositories) FindClientByID(ctx context.Context, clientID string) (*domain.Client, error) {
	spec := specification.Attr{
		Name:       "client_id",
		Value:      clientID,
		Comparison: specification.ComparisonEq,
	}
	return r.Clients.MatchOne(ctx, spec)
}

// FindSessionByID queries an active authentication session by session_id using go-specification Criteria.
func (r *Repositories) FindSessionByID(ctx context.Context, sessionID string) (*domain.Session, error) {
	spec := specification.Attr{
		Name:       "session_id",
		Value:      sessionID,
		Comparison: specification.ComparisonEq,
	}
	return r.Sessions.MatchOne(ctx, spec)
}

// FindServiceUserByName queries a service user by service_name using go-specification Criteria.
func (r *Repositories) FindServiceUserByName(ctx context.Context, serviceName string) (*domain.ServiceUser, error) {
	spec := specification.Attr{
		Name:       "service_name",
		Value:      serviceName,
		Comparison: specification.ComparisonEq,
	}
	return r.ServiceUsers.MatchOne(ctx, spec)
}

// ErrNotFound is returned when no entity matches the specification.
var ErrNotFound = errors.New("entity not found")
