# 🛡️ Guripa — Modular Authorization Framework

`guripa` is a flexible, non-opinionated, interface-driven authorization framework for Go. It bridges **Role-Based Access Control (RBAC)** and **Policy-Based Access Control (PBAC)** with strict architectural separation between **Policy Resolution** (retrieval & caching) and **Decision Evaluation**.

---

## 💡 Key Architectural Concepts

1. **Non-Opinionated Core Interfaces (`authz/`)**:
   - `Principal`: Identifiable actor identity (ID, Type, Attributes).
   - `Subject`: Active security actor requesting access (implements `Principal`, exposes `Roles()` and `Groups()`).
   - `Resource`: Protected target entity (`URI()`, `Type()`, `Properties()`).
   - `Permission`: Verb or operation attempted (`Action()`, `Namespace()`).
   - `Verdict`: Clear outcome (`IsAllowed()`, `Effect()`, `Reason()`, `MatchedPolicyID()`, `Diagnostics()`).
   - `DecisionEngine`: Pure evaluation component computing a `Verdict` from `(Request, Policies)`.
   - `PolicyResolver`: Decoupled engine resolving applicable `[]Policy` for a `Subject`.

2. **Persistence & Caching Decoupling (`resolver/`)**:
   - The persistence mechanism is completely separated from the decision engine.
   - `CachedPolicyResolver` wraps any `PolicyResolver` with a thread-safe TTL in-memory cache, ensuring subsequent checks for the same subject bypass database queries without changing evaluation logic.

3. **Crudo Persistence Backend (`crudo/`)**:
   - Concrete RBAC and PBAC storage layer backed by `github.com/davfer/crudo`.
   - Supports direct policies on subjects (PBAC), policies attached to roles (RBAC), and group inheritance (both group policies and group roles).
   - Runs out-of-the-box with in-memory repositories or MongoDB.

---

## 🚀 Quick Example

```go
package main

import (
	"context"
	"fmt"
	"time"

	"github.com/davfer/guripa/authz"
	crudostore "github.com/davfer/guripa/crudo"
	"github.com/davfer/guripa/engine"
	"github.com/davfer/guripa/resolver"
)

func main() {
	ctx := context.Background()

	// 1. Create Crudo Store & Seed Policy
	store := crudostore.NewInMemoryStore()
	pol := &crudostore.PolicyEntity{
		PolicyID: "pol-sensors",
		Name:     "Sensor Reader",
		Statements: []engine.Statement{
			{
				Sid:       "ReadSensors",
				Effect:    authz.EffectAllow,
				Actions:   []string{"sensor:*:read"},
				Resources: []string{"hri:home:sensor/*"},
			},
		},
	}
	_, _ = store.Policies.Create(ctx, pol)

	// 2. Assign Policy to Role "sensor-auditor"
	role := &crudostore.RoleEntity{
		RoleID:    "role-sensor-auditor",
		Name:      "Sensor Auditor",
		PolicyIDs: []string{"pol-sensors"},
	}
	_, _ = store.Roles.Create(ctx, role)

	// 3. Connect Resolver, Cache, and Decision Engine
	baseResolver := crudostore.NewCrudoPolicyResolver(store)
	cachedResolver := resolver.NewCachedPolicyResolver(baseResolver, 5*time.Minute)
	decisionEngine := engine.NewDecisionEngine()
	authorizer := authz.NewAuthorizer(cachedResolver, decisionEngine)

	// 4. Authorize Access
	subject := authz.NewSubject("alice", []string{"role-sensor-auditor"}, nil)
	perm := authz.NewPermission("sensor:temperature:read")
	resource := authz.NewResource("hri:home:sensor/living_room", "sensor")

	verdict, _ := authorizer.Authorize(ctx, subject, perm, resource)
	if verdict.IsAllowed() {
		fmt.Printf("Access GRANTED: %s\n", verdict.Reason())
	} else {
		fmt.Printf("Access DENIED: %s\n", verdict.Reason())
	}
}
```

---

## 🏃 Running Examples & Tests

Run the example demonstration:
```bash
go run ./cmd/example
```

Run test suite:
```bash
go test -v ./...
```
