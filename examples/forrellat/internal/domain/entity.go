package domain

import (
	"github.com/davfer/crudo/entity"
)

// BaseEntity implements github.com/davfer/crudo/entity.Entity.
type BaseEntity struct {
	ID         entity.ID `bson:"_id,omitempty" json:"id"`
	ResourceID string    `bson:"resource_id,omitempty" json:"resource_id,omitempty"`
}

func (b *BaseEntity) GetID() entity.ID {
	return b.ID
}

func (b *BaseEntity) SetID(id entity.ID) error {
	b.ID = id
	return nil
}

func (b *BaseEntity) GetResourceID() (string, error) {
	return b.ResourceID, nil
}

func (b *BaseEntity) SetResourceID(resID string) error {
	b.ResourceID = resID
	return nil
}
