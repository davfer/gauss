package crudo

import (
	"github.com/davfer/crudo/entity"
	"github.com/davfer/guripa/engine"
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

// PolicyEntity represents a persisted policy document in Crudo.
type PolicyEntity struct {
	BaseEntity  `bson:",inline"`
	PolicyID    string             `bson:"policy_id" json:"policy_id"`
	Name        string             `bson:"name" json:"name"`
	Description string             `bson:"description,omitempty" json:"description,omitempty"`
	Statements  []engine.Statement `bson:"statements" json:"statements"`
}

// ToPolicyDoc converts PolicyEntity to engine.PolicyDoc.
func (p *PolicyEntity) ToPolicyDoc() engine.PolicyDoc {
	return engine.PolicyDoc{
		PolicyID:    p.PolicyID,
		PolicyName:  p.Name,
		Description: p.Description,
		Statements:  p.Statements,
	}
}

// RoleEntity represents a persisted role with attached policy IDs.
type RoleEntity struct {
	BaseEntity `bson:",inline"`
	RoleID     string   `bson:"role_id" json:"role_id"`
	Name       string   `bson:"name" json:"name"`
	PolicyIDs  []string `bson:"policy_ids" json:"policy_ids"`
}

// GroupEntity represents a persisted group with attached policies and roles.
type GroupEntity struct {
	BaseEntity `bson:",inline"`
	GroupID    string   `bson:"group_id" json:"group_id"`
	Name       string   `bson:"name" json:"name"`
	PolicyIDs  []string `bson:"policy_ids" json:"policy_ids"`
	RoleIDs    []string `bson:"role_ids" json:"role_ids"`
}

// SubjectBindingEntity maps a Subject to direct policies (PBAC), roles (RBAC), and groups.
type SubjectBindingEntity struct {
	BaseEntity      `bson:",inline"`
	SubjectID       string   `bson:"subject_id" json:"subject_id"`
	DirectPolicyIDs []string `bson:"direct_policy_ids" json:"direct_policy_ids"`
	RoleIDs         []string `bson:"role_ids" json:"role_ids"`
	GroupIDs        []string `bson:"group_ids" json:"group_ids"`
}
