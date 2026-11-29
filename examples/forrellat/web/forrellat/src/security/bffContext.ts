import type { ClientInfo, RequiredProof } from '@/types/auth'

/**
 * Server-rendered bootstrap data matching the POST /login/proof API response
 * plus CSRF tokens and client metadata injected by the Go/Node BFF template engine.
 */
export interface BffBootstrapData {
  csrfToken?: string
  flowId?: string
  identId?: string
  client?: ClientInfo
  required_proofs?: RequiredProof[]
  initialRequiredProofs?: RequiredProof[]
  redirect_to?: string
  [key: string]: any
}

let cachedBootstrap: BffBootstrapData | null = null
let serverBootstrap: BffBootstrapData | null = null

/**
 * Sets the SSR bootstrap context on the Node.js server during renderToString.
 */
export function setServerBootstrap(data: BffBootstrapData | null) {
  serverBootstrap = data
}

/**
 * Parses and returns the initial SSR / BFF bootstrap data.
 * - On Node.js server: reads serverBootstrap.
 * - In browser: parses non-executable <script id="__BFF_BOOTSTRAP__" type="application/json">.
 */
export function getBffBootstrap(): BffBootstrapData | null {
  if (typeof document === 'undefined') {
    return serverBootstrap
  }

  if (cachedBootstrap) return cachedBootstrap

  const scriptTag = document.getElementById('__BFF_BOOTSTRAP__')
  if (scriptTag && scriptTag.textContent) {
    const raw = scriptTag.textContent.trim()
    // Verify it is not an un-rendered template placeholder like "{{ .BffBootstrapJSON }}"
    if (raw && !raw.startsWith('{{')) {
      try {
        cachedBootstrap = JSON.parse(raw)
        return cachedBootstrap
      } catch {
        // Ignore JSON parse errors from unparsed templates
      }
    }
  }

  return null
}

/**
 * Returns pre-seeded required_proofs from the server-rendered response (e.g. required_proofs of username).
 */
export function getInitialRequiredProofs(): RequiredProof[] {
  const bootstrap = getBffBootstrap()
  if (!bootstrap) return []
  return bootstrap.required_proofs || bootstrap.initialRequiredProofs || []
}

/**
 * Resolves the active CSRF token injected by the BFF.
 */
export function getCsrfToken(): string {
  if (typeof document !== 'undefined') {
    const metaTag = document.querySelector('meta[name="csrf-token"]') as HTMLMetaElement | null
    if (metaTag && metaTag.content && !metaTag.content.startsWith('{{')) {
      return metaTag.content
    }
  }

  const bootstrap = getBffBootstrap()
  if (bootstrap?.csrfToken && !bootstrap.csrfToken.startsWith('{{')) {
    return bootstrap.csrfToken
  }

  // Development environment fallback
  return 'dev_csrf_mock_token_98765'
}

/**
 * Returns the header name used for CSRF token submission (defaults to X-CSRF-Token).
 */
export function getCsrfHeaderName(): string {
  if (typeof document !== 'undefined') {
    const metaTag = document.querySelector('meta[name="csrf-header"]') as HTMLMetaElement | null
    if (metaTag && metaTag.content && !metaTag.content.startsWith('{{')) {
      return metaTag.content
    }
  }
  return 'X-CSRF-Token'
}

/**
 * Indicates whether the initial required_proofs were pre-seeded via SSR by the BFF.
 */
export function isServerHydrated(): boolean {
  return getInitialRequiredProofs().length > 0
}
