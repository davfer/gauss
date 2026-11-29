package main

import (
	"context"
	"fmt"
	"time"

	"github.com/davfer/crudo/entity"

	"github.com/davfer/guripa/authz"
	crudostore "github.com/davfer/guripa/crudo"
	"github.com/davfer/guripa/engine"
	"github.com/davfer/guripa/resolver"
)

func main() {
	ctx := context.Background()

	fmt.Println("================================================================")
	fmt.Println("  GURIPA — Modular, Non-Opinionated Authorization Framework   ")
	fmt.Println("================================================================")
	fmt.Println()

	// 1. Initialize Crudo persistence store
	store := crudostore.NewInMemoryStore()

	// 2. Define Policies
	// Policy 1: Admin policy with full access
	adminPolicy := &crudostore.PolicyEntity{
		PolicyID:    "pol-admin",
		Name:        "Administrator Full Access",
		Description: "Unrestricted access across all domains",
		Statements: []engine.Statement{
			{
				Sid:       "AdminWildcard",
				Effect:    authz.EffectAllow,
				Actions:   []string{"*"},
				Resources: []string{"*"},
			},
		},
	}
	adminPolicy.SetID(entity.ID("pol-admin"))
	_, _ = store.Policies.Create(ctx, adminPolicy)

	// Policy 2: User profile self-management (PBAC)
	profilePolicy := &crudostore.PolicyEntity{
		PolicyID:    "pol-self-profile",
		Name:        "Manage Own Profile",
		Description: "Allows user to view and update their own identity profile",
		Statements: []engine.Statement{
			{
				Sid:       "AllowReadOwn",
				Effect:    authz.EffectAllow,
				Actions:   []string{"api:Read:User", "api:Update:User"},
				Resources: []string{"hri:home:auth:*:user/alice"},
			},
		},
	}
	profilePolicy.SetID(entity.ID("pol-self-profile"))
	_, _ = store.Policies.Create(ctx, profilePolicy)

	// Policy 3: Sensor reader policy for IoT devices
	sensorPolicy := &crudostore.PolicyEntity{
		PolicyID:    "pol-iot-sensors",
		Name:        "IoT Sensor Read Access",
		Description: "Read temperature and humidity telemetry",
		Statements: []engine.Statement{
			{
				Sid:       "ReadSensors",
				Effect:    authz.EffectAllow,
				Actions:   []string{"sensor:*:read"},
				Resources: []string{"hri:home:gateway:*:sensor/*"},
			},
		},
	}
	sensorPolicy.SetID(entity.ID("pol-iot-sensors"))
	_, _ = store.Policies.Create(ctx, sensorPolicy)

	// 3. Define Roles (RBAC)
	auditorRole := &crudostore.RoleEntity{
		RoleID:    "role-auditor",
		Name:      "Security Auditor",
		PolicyIDs: []string{"pol-iot-sensors"},
	}
	auditorRole.SetID(entity.ID("role-auditor"))
	_, _ = store.Roles.Create(ctx, auditorRole)

	// 4. Map Subject to Direct Policy (PBAC)
	aliceBinding := &crudostore.SubjectBindingEntity{
		SubjectID:       "alice",
		DirectPolicyIDs: []string{"pol-self-profile"},
		RoleIDs:         []string{"role-auditor"},
	}
	aliceBinding.SetID(entity.ID("alice"))
	_, _ = store.Bindings.Create(ctx, aliceBinding)

	// 5. Build Decision Engine, Policy Resolver, and Cache Decorator
	baseResolver := crudostore.NewCrudoPolicyResolver(store)
	cachedResolver := resolver.NewCachedPolicyResolver(baseResolver, 5*time.Minute)
	decisionEngine := engine.NewDecisionEngine()
	authorizer := authz.NewAuthorizer(cachedResolver, decisionEngine)

	// 6. Test Evaluation
	alice := authz.NewSubject("alice", nil, nil)

	evaluations := []struct {
		desc     string
		perm     string
		resource string
	}{
		{
			desc:     "Alice updates her own profile (PBAC direct policy)",
			perm:     "api:Update:User",
			resource: "hri:home:auth:main:user/alice",
		},
		{
			desc:     "Alice updates Bob's profile (should be DENIED)",
			perm:     "api:Update:User",
			resource: "hri:home:auth:main:user/bob",
		},
		{
			desc:     "Alice reads IoT temperature sensor (inherited via role-auditor RBAC)",
			perm:     "sensor:temperature:read",
			resource: "hri:home:gateway:home1:sensor/temperature_office",
		},
		{
			desc:     "Alice creates a new user (should be DENIED)",
			perm:     "auth:Create:User",
			resource: "hri:home:auth:main:user",
		},
	}

	for i, e := range evaluations {
		perm := authz.NewPermission(e.perm)
		res := authz.NewResource(e.resource, "asset")

		verdict, err := authorizer.Authorize(ctx, alice, perm, res)
		if err != nil {
			fmt.Printf("[%d] ERROR: %v\n", i+1, err)
			continue
		}

		status := "DENY "
		if verdict.IsAllowed() {
			status = "ALLOW"
		}
		fmt.Printf("[%d] %-70s -> [%s] %s\n", i+1, e.desc, status, verdict.Reason())
	}

	hits, misses := cachedResolver.Stats()
	fmt.Printf("\n[Cache Stats] Hits: %d, Misses: %d (Subject policies cached transparently)\n", hits, misses)
	fmt.Println("\nAll authorization checks completed successfully.")
}
