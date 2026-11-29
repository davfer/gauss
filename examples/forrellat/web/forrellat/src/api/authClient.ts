import type { LoginProofPayload, LoginProofResponse } from '@/types/auth'
import { getCsrfHeaderName, getCsrfToken } from '@/security/bffContext'

const LOGIN_PROOF_ENDPOINT = '/api/proof'

/**
 * Unified API method calling POST /api/proof with strict BFF security:
 * 1. credentials: 'same-origin' to transport HttpOnly, Secure, SameSite cookies.
 * 2. Anti-CSRF token header (X-CSRF-Token) hydrated from SSR meta/bootstrap data.
 * 3. X-Requested-With header to defend against simple cross-origin POSTs.
 */
export async function postLoginProof(
  payload: LoginProofPayload | FormData
): Promise<LoginProofResponse> {
  const isMultipart = typeof FormData !== 'undefined' && payload instanceof FormData

  const headers: Record<string, string> = {
    [getCsrfHeaderName()]: getCsrfToken(),
    'X-Requested-With': 'XMLHttpRequest',
  }

  if (!isMultipart) {
    headers['Content-Type'] = 'application/json'
  }

  const response = await fetch(LOGIN_PROOF_ENDPOINT, {
    method: 'POST',
    credentials: 'same-origin', // Mandatory for HttpOnly session cookie transport
    headers,
    body: isMultipart ? payload : JSON.stringify(payload),
  })

  const data = await response.json()
  if (!response.ok) {
    const err = data.error || data
    if (typeof err === 'object' && err !== null) {
      throw err
    }
    throw new Error(data.message || `Authentication error (${response.status})`)
  }

  return data
}
