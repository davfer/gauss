# AGENTS.md - AI Agent Operating Manual for `gauss`

## Overview & Mission

`gauss` is a pure Go, zero-dependency authentication engine and adaptive state machine. It orchestrates multi-step human interaction login flows for OpenID Connect and OAuth 2.0 Identity Providers.

The core mission of `gauss` is to decouple **interactive credential presentation and collection** from backend protocols, authorization server logic, and specific frontend frameworks.

---

## Core Principles & Mental Model

1. **Strict IdP Decoupling**:
   - `gauss` MUST NOT import or depend on specific IdP implementations, application databases, or example packages (such as `examples/forrellat`).
   - Consumers integrate with `gauss` either in-process via Go interfaces (`AuthStep`, `LoginSystem`, `gauss.New`) or out-of-process via gRPC (`gauss.ExternalProviderServer`).

2. **Step Atomicity & Open-Closed Principle**:
   - Every authentication step (`AuthStep`) is an independent, isolated unit that:
     - Declares its prerequisite dependencies (`RequiredSteps()`).
     - Declares any mandatory follow-up steps (`MandatoryNextSteps()`).
     - Evaluates input safely and updates its status (`Status()`).
     - Declares expected submission transport mechanism (`Channel()`, e.g. `api`, `http_post`, `websocket`).
     - Emits successful claims (`SuccessfulClaims()`).
   - Adding a new authentication factor (e.g. Magic Links, Biometrics, Recovery Codes) MUST be done by creating a new `AuthStep` implementation or registering via `BasicDecider.RegisterCustomStep`.

3. **RFC 8176 AMR Fidelity via `gorfc`**:
   - Steps that verify authentication factors MUST output authoritative IANA-registered Authentication Method Reference (AMR) values from `github.com/davfer/gorfc/rfc8176` (`rfc8176.AMRPwd`, `rfc8176.AMRMfa`, `rfc8176.AMROtp`, `rfc8176.AMRUser`, `rfc8176.AMRHwk`) under the `rfc7519.ClaimAmr` (`"amr"`) claim key.
   - AMR claims MUST ALWAYS be arrays of strings (`[]string`).
   - `IdentInfo.AddClaim(rfc7519.ClaimAmr, ...)` MUST merge factors without duplicates and preserve previously satisfied factors across the authentication journey.

4. **Thread-Safe Session Lifecycle**:
   - The `Gauss` orchestrator guards internal session state using `sync.RWMutex`.
   - Never mutate `IdentInfo` in place; use immutable copy methods (`AddClaim`, `AddCompletedStep`).

---

## Package Layout & Architecture

```
gauss/
├── frontend.go       # Core domain types: AuthStep, AuthStepStatus, IdentInfo, Identity, LoginSystem
├── gauss.go          # Gauss orchestrator: Init, Resume, Submit, ResolveIdentity session management
├── decider.go        # BasicDecider: 4-phase adaptive progression engine & custom step registry
├── steps_base.go     # BaseStep: Embeddable foundation for custom AuthStep implementations
├── step_username.go  # StepNameUsername: Identifier collection & normalization
├── step_password.go  # StepNamePassword: Password verification with rfc8176.AMRPwd
├── step_twofa.go     # StepName2FA: TOTP/OTP verification with rfc8176.AMRMfa & rfc8176.AMROtp
├── step_webauthn.go  # StepNameWebAuthn: FIDO2/Passkey authentication (WebAuthnVerifier) & pairing (WebAuthnRegistrar)
├── webauthn/         # Storage-agnostic FIDO2/Passkey Provider (go-webauthn) + CredentialStore interface & MemoryStore
├── proto.go          # Re-exports of gRPC / Protocol Buffer message types
├── external.proto    # Authoritative protobuf definition for cross-service authentication
└── api/proto/        # protoc-generated Go bindings for external gRPC transport
```

---

## Guidelines for Adding a New Step

1. **Step Definition**:
   - Create `step_<name>.go`.
   - Embed `BaseStep` for state management, status tracking, and claim emission.
   - Implement `Submit(ctx context.Context, ident IdentInfo, input map[string]any) error`.
   - On success, call `s.SetStatus(FulfilledStatus())` and emit AMR using `gorfc/rfc7519` and `gorfc/rfc8176` constants:
     ```go
     s.SetClaim(rfc7519.ClaimAmr, []string{rfc8176.AMR<Value>})
     ```

2. **Decider Integration**:
   - In `decider.go`, define step progression rules or register dynamically via `RegisterCustomStep`.

3. **Testing**:
   - Add unit tests in `step_<name>_test.go` or `gauss_test.go` verifying:
     - Missing / invalid input handling.
     - Prerequisite enforcement.
     - Successful claim & AMR emission.

---

## Developer Commands

Run all tests in the `gauss` module:
```bash
go test -v -race -count=1 ./...
```
