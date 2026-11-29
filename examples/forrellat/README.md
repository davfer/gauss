# Forrellat IdP 🏰

**Full-Featured Reference Identity Provider (IdP) Built on `gorfc` and `gauss`**

`forrellat` is an end-to-end, production-ready reference implementation of an OpenID Connect (OIDC) and OAuth 2.0 Identity Provider. It demonstrates how to cleanly combine:
- **`gorfc`**: Core RFC standards (`rfc6749`, `rfc7517`, `rfc7519`, `rfc7636`, `rfc8176`, `oidc`, `oauth`).
- **`gauss`**: Adaptive multi-step human interaction, credential verification, and AMR factor accumulation.
- **Hybrid Frontend Engine**: Server-Side Rendered (SSR) Go templates with zero-API hydration alongside a modern TypeScript/Vite frontend.

---

## 🏛️ Architecture Overview

```
+-------------------------------------------------------------------------+
|                              Forrellat                                  |
+-------------------------------------------------------------------------+
|                                                                         |
|  HTTP Endpoints:                                                        |
|   ├── /.well-known/openid-configuration  (OIDC Discovery 1.0)           |
|   ├── /.well-known/jwks.json             (RFC 7517 Public Key Set)      |
|   ├── /authorize                         (RFC 6749 Authorization)       |
|   ├── /token                             (RFC 6749 / RFC 7636 Token)    |
|   ├── /userinfo                          (OIDC Core 1.0 UserInfo)       |
|   ├── /healthz, /readyz                  (Kubernetes Liveness & Readiness)
|   └── /login, /login/proof               (Gauss Human Interaction UI)   |
|                                                                         |
|  Components:                                                            |
|   ├── internal/frontend   <-- GaussAdapter & SSR zero-API hydration     |
|   ├── internal/service    <-- AuthCodeService, ClientStore, UserService |
|   ├── internal/domain     <-- User, Session, Client models              |
|   ├── internal/database   <-- MongoDB persistence                       |
|   └── internal/telemetry  <-- OpenTelemetry Traces, Metrics & Slog Logs |
+-------------------------------------------------------------------------+
```

---

## 🚀 Key Features

1. **RFC 6749 & RFC 7636 (PKCE)**:
   - Complete Authorization Code flow (`response_type=code`).
   - S256 PKCE code challenge verification (`grant.VerifyCodeVerifier`).

2. **Gauss Integration & Adaptive Login**:
   - Dynamic step progression: Username -> Password -> 2FA (TOTP) -> WebAuthn.
   - Preserves and propagates RFC 8176 AMR claims (`pwd`, `mfa`, `otp`, `user`, `hwk`) into session records and ID tokens.

3. **Hybrid Frontend Architecture**:
   - **Go Embedded SSR**: The Go server renders the login page and injects `bffBootstrap` configuration directly into the HTML document, eliminating roundtrip API calls during initial hydration.
   - **Modern Client**: Built with TypeScript and Vite in `web/`.

4. **Pure OIDC Specification Fidelity**:
   - Fully standards-compliant JWKS rotation and public key publishing.
   - Complete OIDC Discovery metadata matching RFC 8414 and OpenID Connect Discovery 1.0.

5. **Full OpenTelemetry Observability**:
   - **Traces**: Distributed tracing for all incoming requests with `otelhttp` middleware (filtering out `/healthz` and `/readyz`).
   - **Metrics**: Standard HTTP server metrics plus custom identity instruments (`forrellat.auth.login.attempts`, `forrellat.token.issued`, `forrellat.session.active`).
   - **Logs**: Structured logging via Go `log/slog` with `otelslog` bridge automatically injecting trace ID and span ID correlation into log events.
   - **Flexible Exporters**: Supports OTLP over gRPC (`localhost:4317`), stdout, or none.

---

## 🏃 Running Services

### 1. Run Forrellat (OIDC Identity Provider)

```bash
cd examples/forrellat
go run ./cmd/forrellat
```

The IdP server starts on `http://localhost:8080`:
- Discovery: `http://localhost:8080/.well-known/openid-configuration`
- JWKS: `http://localhost:8080/.well-known/jwks.json`
- Authorize: `http://localhost:8080/authorize`
- Token: `http://localhost:8080/token`
- UserInfo: `http://localhost:8080/userinfo`
- Login: `http://localhost:8080/login`

### 2. Run Portaler (Admin Panel & Crudo Management API)

```bash
cd examples/forrellat
go run ./cmd/portaler -port 8085
```

The Portaler administrative service starts on `http://localhost:8085`:
- Admin Web UI: `http://localhost:8085/`
- OpenAPI Contract: `api/portaler/openapi.yaml`
- API Endpoints: `http://localhost:8085/api/v1/stats`, `/users`, `/clients`, `/service-users`, `/sessions`

### 2. Run Tests

Execute the comprehensive unit and end-to-end integration tests:

```bash
cd examples/forrellat
go test -v ./...
```
