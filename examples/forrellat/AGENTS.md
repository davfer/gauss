# AGENTS.md - AI Agent Operating Manual for `forrellat`

## Overview & Mission

`forrellat` is a reference OpenID Connect (OIDC) Identity Provider application that integrates `gorfc` protocols and the `gauss` adaptive human-interaction engine into a unified, secure identity system.

---

## Architectural Principles for AI Agents

1. **Dependency Direction (Strict Downward Arrow)**:
   - `forrellat` depends on `gorfc` and `gauss`.
   - Core libraries (`gorfc/*`, `gauss`) MUST NEVER import or reference `forrellat`.
   - All adapters, bridge implementations, and database bindings live inside `forrellat/internal/*`.

2. **Gauss Adapter Pattern**:
   - `internal/frontend/adapter.go` (`GaussAdapter`) translates between Gauss's protocol-agnostic `AuthStep` model and Forrellat's frontend rendering engine (`PageData`, `BffBootstrap`).
   - Authentication proofs submitted to `/login/proof` are evaluated by Gauss. When complete, `GaussAdapter.ResolveIdentity` extracts the authenticated subject and accumulated RFC 8176 AMR factors (`[]string`).

3. **Authorization Code & PKCE Lifecycle**:
   - `internal/service/auth_code.go` (`AuthCodeService`) implements `grant.CodeCreator` and `grant.CodeExchanger`.
   - Codes MUST be cryptographically random, single-use, short-lived, and bound to `client_id`, `redirect_uri`, `subject`, and PKCE `code_challenge`.
   - Verification of `code_verifier` against `code_challenge` MUST use RFC 7636 constant-time evaluation via `rfc7636.VerifyCodeVerifier`.

4. **Zero-API Hydration Contract**:
   - When serving GET `/login`, `internal/frontend/handler.go` prepares a complete `BffBootstrap` payload and injects it as JSON into the server-rendered HTML template.
   - The browser UI immediately hydrates state without requiring an initial roundtrip fetch.

---

## Package Responsibilities

```
examples/forrellat/
├── api/
│   └── portaler/          # OpenAPI 3.0 specification contract for Portaler Admin API
├── cmd/
│   ├── forrellat/
│   │   └── main.go        # OIDC IdP Entry point: Server bootstrapping, OIDC Builder assembly & route wiring
│   └── portaler/
│       └── main.go        # Portaler Admin API server & Vue SPA static host
├── config.yaml            # Runtime configuration: Ports, database URI, session & telemetry
├── internal/
│   ├── config/            # YAML configuration loader
│   ├── database/          # Database connection & schema migrations
│   ├── domain/            # Domain entities: User, Client, Session, AuthCode
│   ├── frontend/          # Web frontend: GaussAdapter, CSRF validation, SSR templates, proof handler
│   ├── manager/           # Kubernetes Process Manager: Graceful shutdown (SIGTERM/SIGINT) & HTTPServer runnable
│   ├── portaler/          # Portaler Admin API handler backed by github.com/davfer/crudo
│   │   └── gen/           # Generated Go types & ServerInterface (oapi-codegen)
│   ├── repository/        # Repositories for users, clients, sessions, and codes
│   ├── service/           # Business logic: ClientStore, UserService, SessionService, AuthCodeService, TokenIssuer
│   └── telemetry/         # OpenTelemetry SDK initialization (Traces, Metrics, Logs with otelslog bridge)
├── test/
│   └── e2e_test.go        # Complete lifecycle test: /authorize -> /login -> Gauss -> code -> /token
└── web/
    ├── forrellat/         # Gauss OIDC login / BFF Vite & Vue 3 frontend
    └── portaler/          # Portaler Admin Panel Vue 3 SPA with openapi-fetch client
```

---

## End-to-End Integration Flow

```
1. Client redirects to /authorize?response_type=code&scope=openid&client_id=...
2. AuthorizeHandler checks user session:
   - If no active session -> invokes HumanInteractionHandler
   - HumanInteractionHandler sets return_to cookie and redirects to /login
3. User visits /login -> Go renders HTML template with bffBootstrap
4. User submits proofs to /login/proof -> Gauss orchestrates steps:
   - Username -> Password -> 2FA -> WebAuthn
5. On completion:
   - Gauss resolves Identity with accumulated AMR
   - SessionService creates persistent session cookie
   - Handler redirects back to return_to (/authorize)
6. /authorize recognizes active session:
   - Calls CodeCreator.CreateCode(...)
   - Redirects to client callback with ?code=...
7. Client posts code and code_verifier to /token:
   - Code is validated & consumed
   - Access token and ID Token issued containing matching AMR claims
```

---

## Developer Commands

Run all tests in `forrellat`:
```bash
go test -v ./...
```

Run only end-to-end integration tests:
```bash
go test -v ./test -run TestE2E_AuthorizationCodeFlow_WithGaussInteraction
```

Run Forrellat OIDC IdP:
```bash
go run ./cmd/forrellat
```

Run Portaler Admin API & UI:
```bash
go run ./cmd/portaler -port 8085
```

Regenerate Portaler OpenAPI code (Go & TypeScript):
```bash
# Go server & types
go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest -config internal/portaler/gen/oapi-codegen.yaml api/portaler/openapi.yaml > internal/portaler/gen/api.gen.go

# Frontend TypeScript types
cd web/portaler && npm run generate:api && npm run build
```
