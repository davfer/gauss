package crudo

import (
	"github.com/davfer/crudo"
	"github.com/davfer/crudo/inmemory"
)

// Store aggregates all Crudo repositories managing authorization entities.
type Store struct {
	Policies crudo.Repository[*PolicyEntity]
	Roles    crudo.Repository[*RoleEntity]
	Groups   crudo.Repository[*GroupEntity]
	Bindings crudo.Repository[*SubjectBindingEntity]
}

// NewInMemoryStore initializes a Store using in-memory Crudo repositories.
func NewInMemoryStore() *Store {
	return &Store{
		Policies: inmemory.NewRepository[*PolicyEntity](nil),
		Roles:    inmemory.NewRepository[*RoleEntity](nil),
		Groups:   inmemory.NewRepository[*GroupEntity](nil),
		Bindings: inmemory.NewRepository[*SubjectBindingEntity](nil),
	}
}

// NewStore initializes a Store with explicit Crudo repositories (e.g. Mongo, SQL, In-Memory).
func NewStore(
	policies crudo.Repository[*PolicyEntity],
	roles crudo.Repository[*RoleEntity],
	groups crudo.Repository[*GroupEntity],
	bindings crudo.Repository[*SubjectBindingEntity],
) *Store {
	return &Store{
		Policies: policies,
		Roles:    roles,
		Groups:   groups,
		Bindings: bindings,
	}
}
