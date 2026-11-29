# Forrellat — Full-Stack TypeScript BFF & Vue SSR Identity Provider

This package is a full-stack **TypeScript Backend-For-Frontend (BFF) and Vue 3 Server-Side Rendered (SSR)** Login Provider for `gorfc` and the **GAUSS Identity Provider engine**.

Built strictly following Vue's official SSR & BFF architecture:
- **TypeScript Node.js BFF (`server/`)**: Express-powered BFF handling anti-CSRF token verification, `HttpOnly; SameSite=Lax; Secure` cookie session management, dynamic SSR markup injection via `@vue/server-renderer`, and the GAUSS Identity Provider client adapter.
- **Vue 3 SSR Frontend (`src/`)**: Composition API (`<script setup lang="ts">`), TanStack Query (`@tanstack/vue-query`), and Tailwind CSS v4.
- **Uniform Proof Protocol**: Single unified API contract (`POST /login/proof`) with polymorphic step components (`UsernameStep`, `PasswordStep`, `MfaTotpStep`, `PasskeyStep`).
- **External Federation & HRD**: Home Realm Discovery routing enterprise users (e.g. `@corp.com`) directly to upstream SAML/OIDC federations.
- **Pluggable GAUSS Engine**: Configured via environment variables (`GAUSS_PROVIDER_URL`) to communicate with the external Go `gauss` Identity Provider.

---

## Directory Structure

```
examples/forrellat/
├── index.html                   # SSR template with <meta name="csrf-token"> and <!--ssr-outlet-->
├── package.json                 # Unified Node.js BFF + Vue SSR scripts and dependencies
├── tsconfig.json                # Root TypeScript project references
├── tsconfig.app.json            # Client/Vue TypeScript config
├── tsconfig.node.json           # Node.js server TypeScript config
├── vite.config.ts               # Vite configuration for client & SSR bundles
├── server/
│   ├── index.ts                 # Server entry point (listens on PORT)
│   ├── server.ts                # Express setup, Vite SSR middleware, and SSR HTML injection
│   ├── config.ts                # Environment settings (GAUSS_PROVIDER_URL, PORT, secrets)
│   ├── gaussClient.ts           # Gauss Identity Provider adapter (configurable via env)
│   └── routes/
│       └── proof.ts             # POST /login/proof endpoint handler
└── src/
    ├── entry-client.ts          # Client hydration entry point (createSSRApp)
    ├── entry-server.ts          # Server-side renderer using @vue/server-renderer
    ├── style.css                # Tailwind CSS v4 styling & dark theme
    ├── App.vue                  # Dynamic proof orchestrator
    ├── types/auth.ts            # Data contracts (Proof, RequiredProof, AuthError)
    ├── api/authClient.ts        # Protected fetch client (CSRF header & HttpOnly credentials)
    ├── security/bffContext.ts   # SSR bootstrap parsing & anti-CSRF token resolver
    ├── composables/useAuthFlow.ts # Decoupled TanStack Query proof lifecycle composable
    └── components/
        ├── ClientBadge.vue      # Requesting client metadata banner
        ├── UsernameStep.vue     # Standalone username entry & enterprise federation
        ├── PasswordStep.vue     # Standalone password entry with avatar
        ├── MfaTotpStep.vue      # Dynamic MFA OTP step with custom length & inputType
        ├── PasskeyStep.vue      # WebAuthn biometric simulation
        ├── UserPassStep.vue     # Combined username + password fallback
        └── SuccessRedirectStep.vue # Flow completion and redirect banner
```

---

## Configuration & Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | Port where the Node.js BFF listens |
| `NODE_ENV` | `development` | Application environment (`development` or `production`) |
| `GAUSS_PROVIDER_URL` | `http://127.0.0.1:8080` | URL of the external GAUSS Identity Provider engine |
| `GAUSS_API_KEY` | `""` | Optional Bearer token for authenticating against GAUSS |
| `COOKIE_SECRET` | `forrellat_dev_secret_key_8849` | Secret for signing session cookies |

---

## Getting Started

### 1. Install Dependencies
```bash
npm install
```

### 2. Start Full-Stack Dev Server (with SSR & HMR)
```bash
npm run dev
```
Open `http://localhost:3000/` in your browser.
- In development, Vite runs in middleware mode inside Express, giving instantaneous Hot Module Replacement (HMR) and live SSR re-rendering.
- The BFF automatically injects anti-CSRF tokens and preloads initial `required_proofs: [{ type: "username" }]` via SSR.

### 3. Production Build & Start
```bash
npm run build
npm start
```
Compiles:
1. `dist/client`: Static client assets with hydration bundle.
2. `dist/server`: Compiled SSR render function (`entry-server.js`).
