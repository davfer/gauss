<div align="center">
  <h1>Gauss 📐</h1>

  <h3>Adaptive Identity & Human-Interaction Authentication Engine for Go</h3>

  <p>
    <a href="https://github.com/davfer/gauss/actions/workflows/ci.yml"><img src="https://github.com/davfer/gauss/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/davfer/gauss/actions/workflows/release.yml"><img src="https://github.com/davfer/gauss/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
    <a href="https://github.com/davfer/gauss/releases"><img src="https://img.shields.io/github/v/release/davfer/gauss" alt="GitHub Release" /></a>
    <a href="https://pkg.go.dev/github.com/davfer/gauss"><img src="https://pkg.go.dev/badge/github.com/davfer/gauss.svg" alt="Go Reference" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
    <a href="https://github.com/semantic-release/semantic-release"><img src="https://img.shields.io/badge/semantic--release-angular-e10079?logo=semantic-release" alt="semantic-release: angular" /></a>
  </p>
</div>

`gauss` is a lightweight, extensible, spec-compliant authentication state machine and orchestration engine for Go. It orchestrates multi-step human-interaction login flows for modern **OpenID Connect (OIDC)** and **OAuth 2.0 Identity Providers (IdP)**.

Designed to strictly decouple **interactive credential collection and verification** from backend authorization protocols, database implementations, and frontend frameworks.

> [!NOTE]
> **AI-Assisted Development Disclaimer**: This repository was developed with the assistance of AI coding agents under human architectural direction, review, and strict specification rules (see [`AGENTS.md`](./AGENTS.md)). While all implementations are thoroughly tested, please conduct appropriate security reviews before deploying in production environments.

---

## 🚀 Key Features

- **Strict IdP & Protocol Decoupling**: Decouples *what credentials to collect* from *how they are evaluated* and *which challenge step to present next*.
- **4-Phase Adaptive Decision Engine**: Built-in `BasicDecider` supporting identifier discovery (`login_hint` aware), primary credential verification, conditional MFA/2FA enforcement, and optional post-authentication passkey enrollment.
- **RFC 8176 AMR Fidelity via `gorfc`**: Automatic, lossless accumulation of IANA-registered Authentication Method Reference (`rfc7519.ClaimAmr`) values (`rfc8176.AMRPwd`, `rfc8176.AMRMfa`, `rfc8176.AMROtp`, `rfc8176.AMRUser`, `rfc8176.AMRHwk`, etc.) powered by [`github.com/davfer/gorfc`](https://github.com/davfer/gorfc).
- **Open-Closed Step Extensibility**: Plug in custom verifiers (`UserLookup`, `PasswordVerifier`, `TwoFAVerifier`, `WebAuthnVerifier`) or register entirely new authentication factors (e.g., Magic Links, Biometrics, Recovery Codes) via `RegisterCustomStep`.
- **Multi-Channel Frontend Transport Hints**: Each step declares its expected submission transport (`api`, `http_post`, `form_post`, `websocket`) so SSR and SPA frontends know how to render and submit challenges.
- **In-Process & Out-of-Process Ready**: Embed directly in Go applications via the thread-safe `Gauss` orchestrator or expose across microservices via gRPC (`ExternalProvider`) and REST/JSON bridges.

---

## 🏛️ Architecture & Core Abstractions

```
                  +-----------------------------------+
                  |           Gauss Engine            |
                  +-----------------------------------+
                                    |
      Init() / Submit()             | Evaluate Policy
                                    v
                            +---------------+
                            | LoginSystem   |
                            |  (Decider)    |
                            +---------------+
                               /    |    \
                              /     |     \
                             v      v      v
                     [Username] [Password] [2FA/MFA] [WebAuthn]
                             \      |      /
                              v     v     v
                         Accumulate Claims & AMR
                                    |
                                    v
                            Resolved Identity
```

| Abstraction | Type | Responsibility |
|---|---|---|
| **`Gauss`** | Struct | Thread-safe session orchestrator managing the full challenge lifecycle (`Init` -> `Resume` -> `Submit` -> `ResolveIdentity`). |
| **`LoginSystem`** | Interface | Decision engine (`Decide`) evaluating completed steps and determining the next required `[]AuthStep` challenges. |
| **`BasicDecider`** | Struct | Default 4-phase adaptive progression engine with pluggable verifiers, dynamic policies, and custom step registry. |
| **`AuthStep`** | Interface | Modular, atomic authentication unit declaring prerequisites, transport channel, status lifecycle, and verified claims. |
| **`AuthStepStatus`** | Interface | Step execution state (`pending`, `fulfilled`, `failed`, `skipped`) and associated validation error. |
| **`IdentInfo`** | Struct | Immutable session state and accumulated claim store (`CompletedSteps`, `Claims`, `User`, deduplicated `amr`). |
| **`Identity`** | Struct | Final authenticated principal (`Subject`, `Username`, `Claims`, `AMR`, `ACR`) resolved upon flow completion. |

---

## 📋 Built-In Authentication Steps & RFC 8176 AMR Matrix

| Step | Name Constant | Accepted Input Keys | Emitted Claims | RFC 8176 `amr` Values (`gorfc/rfc8176`) |
|---|---|---|---|---|
| **Username** | `StepNameUsername` (`"Username"`) | `username`, `user`, `identifier` | `username: <string>` | — *(Identification only)* |
| **Password** | `StepNamePassword` (`"Password"`) | `password`, `pass` | `pwd_verified: true` | `[rfc8176.AMRPwd]` (`["pwd"]`) |
| **2FA / TOTP** | `StepName2FA` (`"2FA"`) | `code`, `otp`, `totp` | `2fa_verified: true` | `[rfc8176.AMRMfa, rfc8176.AMROtp]` (`["mfa", "otp"]`) |
| **WebAuthn** *(Auth)* | `StepNameWebAuthn` (`"WebAuthn"`) | `assertion`, `passkey`, `credential` | `webauthn_verified: true` | `[rfc8176.AMRUser, rfc8176.AMRHwk]` (`["user", "hwk"]`) |
| **WebAuthn** *(Pairing)* | `StepNameWebAuthn` (`"WebAuthn"`) | `assertion`, `passkey`, `credential`, `registration`, `skip: true` *(if optional)* | `webauthn_paired: true` | — *(Post-auth enrollment)* |

---

## 📦 Package Architecture

```
gauss/
├── frontend.go       # Core domain types: AuthStep, AuthStepStatus, IdentInfo, Identity, LoginSystem
├── gauss.go          # Gauss orchestrator: Init, Resume, Submit, ResolveIdentity session management
├── decider.go        # BasicDecider: 4-phase adaptive progression engine & custom step registry
├── steps_base.go     # BaseStep: Embeddable thread-safe foundation for AuthStep implementations
├── step_username.go  # StepNameUsername: Identifier collection, normalization & UserLookup
├── step_password.go  # StepNamePassword: Password verification with rfc8176.AMRPwd
├── step_twofa.go     # StepName2FA: TOTP/OTP verification with rfc8176.AMRMfa & rfc8176.AMROtp
├── step_webauthn.go  # StepNameWebAuthn: FIDO2/Passkey authentication (WebAuthnVerifier) & pairing (WebAuthnRegistrar)
├── webauthn/         # Storage-agnostic FIDO2/Passkey Provider (go-webauthn) + CredentialStore interface & MemoryStore
├── proto.go          # Re-exports of gRPC / Protocol Buffer message types
├── external.proto    # Authoritative protobuf definition for cross-service authentication
├── api/proto/        # protoc-generated Go & gRPC bindings for ExternalProvider
├── internal/         # Reference session store, engine & HTTP/gRPC ExternalProvider handler bridge
└── examples/         # Reference IdP & authorization integrations (e.g., Forrellat)
```

---

## 💡 Code Examples

### 1. Adaptive Multi-Step Authentication Lifecycle

```go
package main

import (
	"context"
	"fmt"

	"github.com/davfer/gauss"
)

func main() {
	ctx := context.Background()

	// 1. Initialize Gauss with BasicDecider
	decider := gauss.NewBasicDecider()
	g := gauss.New(decider)

	// 2. Start authentication flow
	ident, steps, _ := g.Init(ctx, "flow_1", "client_console", "", nil)
	fmt.Printf("Started session %s, initial step: %s\n", ident.ID, steps[0].Name())

	// 3. Submit Username
	ident, steps, _ = g.Submit(ctx, ident.ID, gauss.StepNameUsername, map[string]any{
		"username": "alice@example.com",
	})

	// 4. Submit Password
	ident, steps, _ = g.Submit(ctx, ident.ID, gauss.StepNamePassword, map[string]any{
		"password": "correct_password",
	})

	// 5. Flow complete: Resolve final authenticated Identity
	identity, _ := g.ResolveIdentity(ctx, ident.ID)
	fmt.Printf("Authenticated: %s, AMR: %v\n", identity.Subject, identity.AMR)
	// Output: Authenticated: alice@example.com, AMR: [pwd]
}
```

### 2. Configuring Verifiers & Conditional 2FA / MFA Policy

```go
package main

import (
	"context"
	"fmt"

	"github.com/davfer/gauss"
)

func main() {
	ctx := context.Background()
	decider := gauss.NewBasicDecider()

	// Plug in custom domain verifiers
	decider.PasswordVerifier = gauss.PasswordVerifierFunc(func(ctx context.Context, user, pass string) (bool, error) {
		return user == "alice" && pass == "s3cret", nil
	})
	decider.TwoFAVerifier = gauss.TwoFAVerifierFunc(func(ctx context.Context, user, code string) (bool, error) {
		return code == "123456", nil
	})

	// Enforce 2FA for all logins
	decider.Policy.Requires2FA = func(ctx context.Context, ident gauss.IdentInfo) bool {
		return true
	}

	g := gauss.New(decider)
	ident, _, _ := g.Init(ctx, "flow_mfa", "client_app", "alice", nil) // Pre-seeded login_hint skips Username step

	// Submit Password -> transitions automatically to 2FA
	_, _, _ = g.Submit(ctx, ident.ID, gauss.StepNamePassword, map[string]any{"password": "s3cret"})

	// Submit 2FA -> accumulates AMR ["pwd", "mfa", "otp"]
	_, _, _ = g.Submit(ctx, ident.ID, gauss.StepName2FA, map[string]any{"code": "123456"})

	identity, _ := g.ResolveIdentity(ctx, ident.ID)
	fmt.Printf("Subject: %s, AMR: %v\n", identity.Subject, identity.AMR)
	// Output: Subject: alice, AMR: [pwd mfa otp]
}
```

### 3. Extending Gauss with Custom Authentication Steps

Embed `gauss.BaseStep` and register a progression handler via `RegisterCustomStep` without modifying Gauss core:

```go
package main

import (
	"context"
	"errors"

	"github.com/davfer/gauss"
	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc8176"
)

const StepNameMagicLink = "MagicLink"

type MagicLinkStep struct {
	gauss.BaseStep
}

func NewMagicLinkStep() *MagicLinkStep {
	return &MagicLinkStep{
		BaseStep: gauss.NewBaseStep(StepNameMagicLink, []string{gauss.StepNameUsername}, nil),
	}
}

func (s *MagicLinkStep) Submit(ctx context.Context, ident gauss.IdentInfo, input map[string]any) error {
	token, _ := input["token"].(string)
	if token == "" {
		err := errors.New("magic link token required")
		s.SetStatus(gauss.FailedStatus(err))
		return err
	}
	s.SetClaim("magic_link_verified", true)
	s.SetClaim(rfc7519.ClaimAmr, []string{rfc8176.AMROtp})
	s.SetStatus(gauss.FulfilledStatus())
	return nil
}
```

Register with `BasicDecider`:

```go
decider.RegisterCustomStep(StepNameMagicLink, func(ctx context.Context, step gauss.AuthStep, ident gauss.IdentInfo) ([]gauss.AuthStep, error) {
	// Return next required steps, or nil when authentication is complete
	return nil, nil
})
```

---

## ⚙️ Development & Testing

Run all unit tests with race detection:

```bash
go test -v -race ./...
```

Verify package compilation:

```bash
go build -v ./...
```

---

## 🤝 Contributing

Contributions are welcome! Feel free to open an issue or submit a Pull Request. When adding new authentication steps or capabilities, please follow the core design principles in [`AGENTS.md`](./AGENTS.md):

- **Strict IdP Decoupling**: Keep `gauss` independent of specific database drivers, web frameworks, or downstream application logic.
- **Step Atomicity**: Embed `BaseStep`, declare required prerequisite steps, set explicit `AuthStepStatus` transitions, and emit IANA-registered RFC 8176 `amr` constants (`[]string`).
- **Thread-Safe Immutability**: Use `IdentInfo.AddClaim` and `IdentInfo.AddCompletedStep` to preserve immutable session state transitions and add unit tests for all new steps.

---

## 📄 License

This project is licensed under the [MIT License](./LICENSE).
