package crudo

import (
	"context"

	"github.com/davfer/crudo/entity"
	"github.com/davfer/go-specification"
	"github.com/davfer/guripa/authz"
)

// CrudoPolicyResolver resolves policies for a subject by traversing direct policies (PBAC),
// assigned roles (RBAC), and group memberships stored in a Crudo store.
type CrudoPolicyResolver struct {
	store *Store
}

var _ authz.PolicyResolver = (*CrudoPolicyResolver)(nil)

// NewCrudoPolicyResolver creates a PolicyResolver backed by Crudo repositories.
func NewCrudoPolicyResolver(store *Store) *CrudoPolicyResolver {
	return &CrudoPolicyResolver{
		store: store,
	}
}

// ResolvePolicies discovers all applicable policies for the given subject.
// It combines:
// 1. Direct policies associated with the subject (PBAC).
// 2. Policies inherited via roles directly assigned to the subject (RBAC).
// 3. Policies inherited via groups the subject belongs to (Group PBAC).
// 4. Policies inherited via roles assigned to groups the subject belongs to (Group RBAC).
func (r *CrudoPolicyResolver) ResolvePolicies(ctx context.Context, subject authz.Subject) ([]authz.Policy, error) {
	if subject == nil {
		return nil, nil
	}

	policyIDSet := make(map[string]struct{})
	roleIDSet := make(map[string]struct{})
	groupIDSet := make(map[string]struct{})

	// 1. Ingest runtime claims from Subject interface
	for _, roleID := range subject.Roles() {
		roleIDSet[roleID] = struct{}{}
	}
	for _, groupID := range subject.Groups() {
		groupIDSet[groupID] = struct{}{}
	}

	// 2. Query persistent SubjectBindingEntity if available
	if r.store.Bindings != nil {
		binding, err := r.findBindingBySubjectID(ctx, subject.ID())
		if err == nil && binding != nil {
			for _, pid := range binding.DirectPolicyIDs {
				policyIDSet[pid] = struct{}{}
			}
			for _, rid := range binding.RoleIDs {
				roleIDSet[rid] = struct{}{}
			}
			for _, gid := range binding.GroupIDs {
				groupIDSet[gid] = struct{}{}
			}
		}
	}

	// 3. Resolve Groups: Extract group-level policies and group-level roles
	if r.store.Groups != nil {
		for groupID := range groupIDSet {
			grp, err := r.findGroupByGroupID(ctx, groupID)
			if err != nil || grp == nil {
				continue
			}
			for _, pid := range grp.PolicyIDs {
				policyIDSet[pid] = struct{}{}
			}
			for _, rid := range grp.RoleIDs {
				roleIDSet[rid] = struct{}{}
			}
		}
	}

	// 4. Resolve Roles: Extract role-attached policies
	if r.store.Roles != nil {
		for roleID := range roleIDSet {
			role, err := r.findRoleByRoleID(ctx, roleID)
			if err != nil || role == nil {
				continue
			}
			for _, pid := range role.PolicyIDs {
				policyIDSet[pid] = struct{}{}
			}
		}
	}

	// 5. Fetch all unique Policy documents from Crudo Policies repository
	var resolvedPolicies []authz.Policy
	if r.store.Policies != nil {
		for policyID := range policyIDSet {
			pol, err := r.findPolicyByPolicyID(ctx, policyID)
			if err != nil || pol == nil {
				continue
			}
			resolvedPolicies = append(resolvedPolicies, pol.ToPolicyDoc())
		}
	}

	return resolvedPolicies, nil
}

func (r *CrudoPolicyResolver) findBindingBySubjectID(ctx context.Context, subjectID string) (*SubjectBindingEntity, error) {
	b, err := r.store.Bindings.Read(ctx, entity.NewIDFromString(subjectID))
	if err == nil && b != nil {
		return b, nil
	}
	return r.store.Bindings.MatchOne(ctx, specification.Attr{
		Name:       "subject_id",
		Value:      subjectID,
		Comparison: specification.ComparisonEq,
	})
}

func (r *CrudoPolicyResolver) findGroupByGroupID(ctx context.Context, groupID string) (*GroupEntity, error) {
	g, err := r.store.Groups.Read(ctx, entity.NewIDFromString(groupID))
	if err == nil && g != nil {
		return g, nil
	}
	return r.store.Groups.MatchOne(ctx, specification.Attr{
		Name:       "group_id",
		Value:      groupID,
		Comparison: specification.ComparisonEq,
	})
}

func (r *CrudoPolicyResolver) findRoleByRoleID(ctx context.Context, roleID string) (*RoleEntity, error) {
	role, err := r.store.Roles.Read(ctx, entity.NewIDFromString(roleID))
	if err == nil && role != nil {
		return role, nil
	}
	return r.store.Roles.MatchOne(ctx, specification.Attr{
		Name:       "role_id",
		Value:      roleID,
		Comparison: specification.ComparisonEq,
	})
}

func (r *CrudoPolicyResolver) findPolicyByPolicyID(ctx context.Context, policyID string) (*PolicyEntity, error) {
	p, err := r.store.Policies.Read(ctx, entity.NewIDFromString(policyID))
	if err == nil && p != nil {
		return p, nil
	}
	return r.store.Policies.MatchOne(ctx, specification.Attr{
		Name:       "policy_id",
		Value:      policyID,
		Comparison: specification.ComparisonEq,
	})
}
