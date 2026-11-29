package test

import (
	"context"
	"testing"
	"time"

	"github.com/davfer/crudo/entity"

	"github.com/davfer/guripa/authz"
	crudostore "github.com/davfer/guripa/crudo"
	"github.com/davfer/guripa/engine"
	"github.com/davfer/guripa/resolver"
)

// ============================================================================
// 1. Core Decision Engine Tests (Deny-Overrides & Wildcards)
// ============================================================================

func TestDecisionEngine_BasicAllowAndDeny(t *testing.T) {
	eng := engine.NewDecisionEngine()
	ctx := context.Background()

	policy := engine.PolicyDoc{
		PolicyID:   "pol-user-read",
		PolicyName: "Read User Profile",
		Statements: []engine.Statement{
			{
				Sid:       "AllowReadUser",
				Effect:    authz.EffectAllow,
				Actions:   []string{"auth:Read:User"},
				Resources: []string{"user/profile/*"},
			},
		},
	}

	sub := authz.NewSubject("alice", nil, nil)
	readPerm := authz.NewPermission("auth:Read:User")
	writePerm := authz.NewPermission("auth:Update:User")
	res := authz.NewResource("user/profile/alice", "user")

	// 1. Should Allow auth:Read:User on user/profile/alice
	v, err := eng.Evaluate(ctx, authz.Request{
		Subject:    sub,
		Permission: readPerm,
		Resource:   res,
	}, []authz.Policy{policy})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !v.IsAllowed() {
		t.Fatalf("expected ALLOW, got %v (%s)", v.Effect(), v.Reason())
	}
	if v.MatchedPolicyID() != "pol-user-read" {
		t.Errorf("expected matched policy 'pol-user-read', got %s", v.MatchedPolicyID())
	}

	// 2. Should Default-Deny auth:Update:User
	v, err = eng.Evaluate(ctx, authz.Request{
		Subject:    sub,
		Permission: writePerm,
		Resource:   res,
	}, []authz.Policy{policy})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v.IsAllowed() {
		t.Fatalf("expected DENY, got %v (%s)", v.Effect(), v.Reason())
	}
}

func TestDecisionEngine_ExplicitDenyOverridesAllow(t *testing.T) {
	eng := engine.NewDecisionEngine()
	ctx := context.Background()

	// Policy grants admin on all resources, but explicitly denies deletion of root
	policy := engine.PolicyDoc{
		PolicyID:   "pol-admin-with-safeguard",
		PolicyName: "Admin With Safeguard",
		Statements: []engine.Statement{
			{
				Sid:       "AllowAll",
				Effect:    authz.EffectAllow,
				Actions:   []string{"*"},
				Resources: []string{"*"},
			},
			{
				Sid:       "DenyRootDelete",
				Effect:    authz.EffectDeny,
				Actions:   []string{"*:Delete:*", "auth:Delete:Root"},
				Resources: []string{"root", "user/root"},
			},
		},
	}

	sub := authz.NewSubject("admin-user", nil, nil)

	// 1. Allowed normal delete
	normalRes := authz.NewResource("user/profile/bob", "user")
	delPerm := authz.NewPermission("auth:Delete:User")
	v, _ := eng.Evaluate(ctx, authz.Request{
		Subject:    sub,
		Permission: delPerm,
		Resource:   normalRes,
	}, []authz.Policy{policy})
	if !v.IsAllowed() {
		t.Fatalf("expected normal delete to be ALLOWED, got %v (%s)", v.Effect(), v.Reason())
	}

	// 2. Denied on root deletion due to explicit Deny
	rootRes := authz.NewResource("user/root", "user")
	v, _ = eng.Evaluate(ctx, authz.Request{
		Subject:    sub,
		Permission: delPerm,
		Resource:   rootRes,
	}, []authz.Policy{policy})
	if v.IsAllowed() {
		t.Fatalf("expected root delete to be DENIED by safeguard, got %v", v.Effect())
	}
	if v.Effect() != authz.EffectDeny {
		t.Errorf("expected EffectDeny, got %v", v.Effect())
	}
}

func TestDecisionEngine_WildcardMatching(t *testing.T) {
	eng := engine.NewDecisionEngine()
	ctx := context.Background()

	policy := engine.PolicyDoc{
		PolicyID: "pol-iot-sensors",
		Statements: []engine.Statement{
			{
				Sid:       "AllowSensors",
				Effect:    authz.EffectAllow,
				Actions:   []string{"sensor:*:read"},
				Resources: []string{"hri:home:sensor/*"},
			},
		},
	}

	sub := authz.NewSubject("kiosk-app", nil, nil)
	res := authz.NewResource("hri:home:sensor/living_room_temp", "sensor")
	perm := authz.NewPermission("sensor:temperature:read")

	v, err := eng.Evaluate(ctx, authz.Request{
		Subject:    sub,
		Permission: perm,
		Resource:   res,
	}, []authz.Policy{policy})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !v.IsAllowed() {
		t.Fatalf("expected wildcard to match and ALLOW, got %v (%s)", v.Effect(), v.Reason())
	}
}

// ============================================================================
// 2. Crudo Integration Tests (PBAC, RBAC & Groups)
// ============================================================================

func TestCrudoResolver_PBAC_DirectPolicy(t *testing.T) {
	ctx := context.Background()
	store := crudostore.NewInMemoryStore()
	resolverInstance := crudostore.NewCrudoPolicyResolver(store)
	engineInstance := engine.NewDecisionEngine()
	authorizer := authz.NewAuthorizer(resolverInstance, engineInstance)

	// Seed Policy
	pol := &crudostore.PolicyEntity{
		PolicyID: "pol-alice-profile",
		Name:     "Alice Direct Profile Access",
		Statements: []engine.Statement{
			{
				Sid:       "AliceOwnProfile",
				Effect:    authz.EffectAllow,
				Actions:   []string{"api:Update:User"},
				Resources: []string{"user/alice"},
			},
		},
	}
	pol.SetID(entity.ID("pol-alice-profile"))
	_, _ = store.Policies.Create(ctx, pol)

	// Seed SubjectBinding (Direct PBAC Policy)
	binding := &crudostore.SubjectBindingEntity{
		SubjectID:       "alice",
		DirectPolicyIDs: []string{"pol-alice-profile"},
	}
	binding.SetID(entity.ID("alice"))
	_, _ = store.Bindings.Create(ctx, binding)

	sub := authz.NewSubject("alice", nil, nil)

	// Can update user/alice
	v, err := authorizer.Authorize(ctx, sub, authz.NewPermission("api:Update:User"), authz.NewResource("user/alice", "user"))
	if err != nil || !v.IsAllowed() {
		t.Fatalf("expected ALLOW for own profile, got %v: %v", v, err)
	}

	// Cannot update user/bob
	v, err = authorizer.Authorize(ctx, sub, authz.NewPermission("api:Update:User"), authz.NewResource("user/bob", "user"))
	if err != nil || v.IsAllowed() {
		t.Fatalf("expected DENY for user/bob, got %v", v)
	}
}

func TestCrudoResolver_RBAC_RoleInheritance(t *testing.T) {
	ctx := context.Background()
	store := crudostore.NewInMemoryStore()
	resolverInstance := crudostore.NewCrudoPolicyResolver(store)
	engineInstance := engine.NewDecisionEngine()
	authorizer := authz.NewAuthorizer(resolverInstance, engineInstance)

	// 1. Create Auditor Policy
	auditorPol := &crudostore.PolicyEntity{
		PolicyID: "pol-auditor",
		Name:     "Auditor Read Policy",
		Statements: []engine.Statement{
			{
				Sid:       "AuditAllReads",
				Effect:    authz.EffectAllow,
				Actions:   []string{"*:Read:*", "*:List:*"},
				Resources: []string{"*"},
			},
		},
	}
	auditorPol.SetID(entity.ID("pol-auditor"))
	_, _ = store.Policies.Create(ctx, auditorPol)

	// 2. Create Auditor Role
	auditorRole := &crudostore.RoleEntity{
		RoleID:    "role-auditor",
		Name:      "Security Auditor",
		PolicyIDs: []string{"pol-auditor"},
	}
	auditorRole.SetID(entity.ID("role-auditor"))
	_, _ = store.Roles.Create(ctx, auditorRole)

	// 3. User with runtime role "role-auditor"
	sub := authz.NewSubject("bob", []string{"role-auditor"}, nil)

	// Should be allowed to read database audit logs
	v, err := authorizer.Authorize(ctx, sub, authz.NewPermission("data:Read:AuditLog"), authz.NewResource("database/audit", "db"))
	if err != nil || !v.IsAllowed() {
		t.Fatalf("expected auditor to be ALLOWED to read, got %v (%v)", v, err)
	}

	// Should be denied writing database audit logs
	v, err = authorizer.Authorize(ctx, sub, authz.NewPermission("data:Write:AuditLog"), authz.NewResource("database/audit", "db"))
	if err != nil || v.IsAllowed() {
		t.Fatalf("expected auditor to be DENIED write access, got %v", v)
	}
}

func TestCrudoResolver_GroupHierarchy(t *testing.T) {
	ctx := context.Background()
	store := crudostore.NewInMemoryStore()
	resolverInstance := crudostore.NewCrudoPolicyResolver(store)
	engineInstance := engine.NewDecisionEngine()
	authorizer := authz.NewAuthorizer(resolverInstance, engineInstance)

	// 1. Policy for core services pool
	svcPoolPolicy := &crudostore.PolicyEntity{
		PolicyID: "pol-svc-pool",
		Name:     "Service Pool Access",
		Statements: []engine.Statement{
			{
				Sid:       "AllowServicePoolAccess",
				Effect:    authz.EffectAllow,
				Actions:   []string{"core:*:ServicePool"},
				Resources: []string{"services/pool/*"},
			},
		},
	}
	svcPoolPolicy.SetID(entity.ID("pol-svc-pool"))
	_, _ = store.Policies.Create(ctx, svcPoolPolicy)

	// 2. Group "services" with attached policy
	servicesGroup := &crudostore.GroupEntity{
		GroupID:   "group-services",
		Name:      "Automated Services",
		PolicyIDs: []string{"pol-svc-pool"},
	}
	servicesGroup.SetID(entity.ID("group-services"))
	_, _ = store.Groups.Create(ctx, servicesGroup)

	// 3. Subject belongs to group "group-services"
	svcSub := authz.NewSubject("has-api", nil, []string{"group-services"})

	v, err := authorizer.Authorize(
		ctx,
		svcSub,
		authz.NewPermission("core:Create:ServicePool"),
		authz.NewResource("services/pool/alpha", "service_pool"),
	)
	if err != nil || !v.IsAllowed() {
		t.Fatalf("expected group inheritance to ALLOW ServicePool action, got %v (%v)", v, err)
	}
}

// ============================================================================
// 3. Cached Policy Resolver Tests
// ============================================================================

type countingResolver struct {
	callCount int
	policies  []authz.Policy
}

func (c *countingResolver) ResolvePolicies(ctx context.Context, subject authz.Subject) ([]authz.Policy, error) {
	c.callCount++
	return c.policies, nil
}

func TestCachedPolicyResolver_CachingAndInvalidation(t *testing.T) {
	ctx := context.Background()
	pol := engine.PolicyDoc{
		PolicyID: "pol-test",
		Statements: []engine.Statement{
			{Effect: authz.EffectAllow, Actions: []string{"read"}, Resources: []string{"doc"}},
		},
	}

	baseResolver := &countingResolver{
		policies: []authz.Policy{pol},
	}

	cached := resolver.NewCachedPolicyResolver(baseResolver, 1*time.Minute)
	sub := authz.NewSubject("charlie", nil, nil)

	// First call: Cache miss -> calls base resolver
	p1, err := cached.ResolvePolicies(ctx, sub)
	if err != nil || len(p1) != 1 {
		t.Fatalf("expected 1 policy, got %v", p1)
	}
	if baseResolver.callCount != 1 {
		t.Fatalf("expected 1 underlying call, got %d", baseResolver.callCount)
	}

	// Second and Third call: Cache hit -> does NOT call base resolver
	for i := 0; i < 5; i++ {
		p, err := cached.ResolvePolicies(ctx, sub)
		if err != nil || len(p) != 1 {
			t.Fatalf("iteration %d: expected 1 policy", i)
		}
	}
	if baseResolver.callCount != 1 {
		t.Fatalf("expected still 1 underlying call due to cache hits, got %d", baseResolver.callCount)
	}

	hits, misses := cached.Stats()
	if hits != 5 || misses != 1 {
		t.Errorf("expected 5 hits and 1 miss, got hits=%d, misses=%d", hits, misses)
	}

	// Invalidation
	cached.Invalidate("charlie")

	// Next call triggers re-fetch
	_, _ = cached.ResolvePolicies(ctx, sub)
	if baseResolver.callCount != 2 {
		t.Fatalf("expected underlying call after invalidation to be 2, got %d", baseResolver.callCount)
	}
}
