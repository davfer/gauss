# AGENTS.md - AI Agent Operating Manual for `guripa`

## Overview & Mission

`guripa` is a pure Go authorization framework designed for zero-coupling, interface-driven access control. It combines Policy-Based Access Control (PBAC) and Role-Based Access Control (RBAC) with clear separation of concerns between policy resolution, caching, and evaluation.

---

## Architectural Principles for AI Agents

1. **Interface-Driven Core (`authz/`)**:
   - `Principal`, `Subject`, `Resource`, `Permission`, `Verdict`, `DecisionEngine`, and `PolicyResolver` MUST remain decoupled interfaces.
   - Do NOT bind domain types directly to a specific string format (e.g. ARN or URI). Keep string format conversions in adapter layers.

2. **Resolution & Decision Separation**:
   - The **PolicyResolver** is responsible only for finding what policies apply to a subject.
   - The **DecisionEngine** is responsible only for evaluating a request against a given set of policies.
   - Caching decorators (like `CachedPolicyResolver`) sit between the resolver and the engine.

3. **Standard Security Evaluation (Deny Overrides)**:
   - Any matching statement with `EffectDeny` overrides all matching `EffectAllow` statements.
   - Absence of matching statements yields default `EffectDeny`.

---

## Package Map

```
examples/guripa/
├── authz/                     # Core interfaces (Subject, Resource, Permission, Verdict, Engine, Resolver)
├── engine/                    # DefaultDecisionEngine, PolicyDoc, Statement & pattern matcher
├── resolver/                  # CachedPolicyResolver (thread-safe TTL caching decorator)
├── crudo/                     # Crudo integration: PolicyEntity, RoleEntity, GroupEntity, SubjectBindingEntity, CrudoPolicyResolver
├── cmd/
│   └── example/main.go        # Runnable demonstration showing PBAC, RBAC, caching, and verdicts
└── test/
    └── authz_test.go          # Comprehensive unit & integration tests
```

---

## Developer Commands

Run all tests:
```bash
go test -v ./...
```

Run example:
```bash
go run ./cmd/example
```
