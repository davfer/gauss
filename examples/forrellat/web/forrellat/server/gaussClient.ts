import { config } from './config'
import type { LoginProofPayload, LoginProofResponse } from '../src/types/auth'
import {
  verifyProofPayload,
  createProofPayload,
  verifyInitRequest,
  createInitRequest,
  verifyResumeRequest,
  createResumeRequest,
  createAuthResult,
  toJsonObject,
} from './proto'

export interface InitOptions {
  flowId?: string
  clientId?: string
  loginHint?: string
  prompt?: string
  parameters?: Record<string, string>
}

/**
 * GaussClient connects this TypeScript BFF to the external GAUSS Identity Provider engine
 * (corresponding to gauss.ExternalProvider in gauss/external.proto & gauss/frontend.go).
 * Validates requests and responses against the authoritative protobuf message definitions.
 */
export class GaussClient {
  private providerUrl: string
  private apiKey: string

  constructor() {
    this.providerUrl = config.gauss.providerUrl
    this.apiKey = config.gauss.apiKey
  }

  /**
   * Initializes a new authentication flow when forrellat is accessed and no flow/identId is present.
   * Corresponds to: rpc Init(InitRequest) returns (AuthResult).
   */
  async init(options: InitOptions = {}): Promise<LoginProofResponse> {
    const protoReq = {
      flowId: options.flowId || '',
      clientId: options.clientId || '',
      loginHint: options.loginHint || '',
      prompt: options.prompt || '',
      parameters: options.parameters || {},
    }

    const validationErr = verifyInitRequest(protoReq)
    if (validationErr) {
      console.warn(`[GaussClient] InitRequest validation warning: ${validationErr}`)
    }

    if (process.env.GAUSS_PROVIDER_URL) {
      try {
        const res = await fetch(`${this.providerUrl}/v1/init`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
          },
          body: JSON.stringify(protoReq),
          signal: AbortSignal.timeout(config.gauss.timeoutMs),
        })

        if (res.ok) {
          const rawResult = await res.json()
          return this.formatProtoResult(rawResult)
        }
      } catch {
        console.warn(
          `[GaussClient] External Gauss provider at ${this.providerUrl} unreachable, using local init engine.`
        )
      }
    }

    // Embedded local simulation for Init
    const identId = `ident_${Date.now()}`
    const newProofId = () => `pfg_${Math.random().toString(36).slice(2, 11)}`

    return this.formatProtoResult({
      identId,
      requiredProofs: [{ proofId: newProofId(), type: 'username' }],
      client: {
        clientId: options.clientId || 'client_cloud_console',
        clientName: 'Forrellat Identity Hub (Protobuf Init)',
        logoUrl:
          'https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60',
        policyUri: 'https://example.com/privacy',
        tosUri: 'https://example.com/terms',
        verified: true,
      },
    })
  }

  /**
   * Resumes an existing in-flight authentication session.
   * Corresponds to: rpc Resume(ResumeRequest) returns (AuthResult).
   */
  async resume(identId: string): Promise<LoginProofResponse> {
    const protoReq = { identId }
    const validationErr = verifyResumeRequest(protoReq)
    if (validationErr) {
      console.warn(`[GaussClient] ResumeRequest validation warning: ${validationErr}`)
    }

    if (process.env.GAUSS_PROVIDER_URL) {
      try {
        const res = await fetch(`${this.providerUrl}/v1/resume`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
          },
          body: JSON.stringify(protoReq),
          signal: AbortSignal.timeout(config.gauss.timeoutMs),
        })

        if (res.ok) {
          const rawResult = await res.json()
          return this.formatProtoResult(rawResult)
        }
      } catch {
        console.warn(
          `[GaussClient] External Gauss provider at ${this.providerUrl} unreachable, using local resume engine.`
        )
      }
    }

    // Local simulation fallback
    return this.authenticate({ identId, proofs: [] })
  }

  /**
   * Submit proofs to the GAUSS Identity Provider engine.
   * Corresponds to: rpc Authenticate(ProofPayload) returns (AuthResult).
   */
  async authenticate(payload: LoginProofPayload): Promise<LoginProofResponse> {
    // 1. Protobuf Validation on incoming ProofPayload
    const protoPayload = {
      identId: payload.identId || '',
      proofs: (payload.proofs || []).map((p) => ({
        proofId: p.proofId || '',
        type: p.type || '',
        user: p.user || '',
        pass: p.pass || '',
        metadata: {},
      })),
    }

    const validationErr = verifyProofPayload(protoPayload)
    if (validationErr) {
      console.warn(`[GaussClient] ProofPayload validation warning: ${validationErr}`)
    }

    // 2. Dispatch to external GAUSS engine if configured
    if (process.env.GAUSS_PROVIDER_URL) {
      try {
        const res = await fetch(`${this.providerUrl}/v1/authenticate`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
          },
          body: JSON.stringify(protoPayload),
          signal: AbortSignal.timeout(config.gauss.timeoutMs),
        })

        if (res.ok) {
          const rawResult = await res.json()
          return this.formatProtoResult(rawResult)
        }
      } catch {
        console.warn(
          `[GaussClient] External Gauss provider at ${this.providerUrl} unreachable, using local proof engine.`
        )
      }
    }

    // 3. Embedded Gauss evaluation logic conforming to AuthResult proto
    return this.simulateGaussAuth(payload)
  }

  /**
   * Formats and validates a raw response object using the gauss.AuthResult protobuf schema.
   */
  private formatProtoResult(raw: any): LoginProofResponse {
    const requiredProofs = (raw.required_proofs || raw.requiredProofs || []).map((rp: any) => ({
      proofId: rp.proofId || rp.proof_id || '',
      type: rp.type || '',
      user: rp.user || '',
      description: rp.description || '',
      options: rp.options || {},
    }))

    const authResultMsg = createAuthResult({
      identId: raw.identId || raw.ident_id || '',
      requiredProofs,
      redirectTo: raw.redirect_to || raw.redirectTo || '',
      client: raw.client
        ? {
            clientId: raw.client.clientId || raw.client.client_id || '',
            clientName: raw.client.clientName || raw.client.client_name || '',
            logoUrl: raw.client.logoUrl || raw.client.logo_url || '',
            policyUri: raw.client.policyUri || raw.client.policy_uri || '',
            tosUri: raw.client.tosUri || raw.client.tos_uri || '',
            verified: Boolean(raw.client.verified),
          }
        : undefined,
      error: raw.error
        ? {
            code: raw.error.code || '',
            message: raw.error.message || '',
            details: raw.error.details || {},
          }
        : undefined,
      isComplete: !requiredProofs.length,
    })

    const obj = toJsonObject(authResultMsg)
    return {
      identId: obj.identId,
      required_proofs: requiredProofs,
      redirect_to: obj.redirectTo || undefined,
      error: obj.error,
    }
  }

  /**
   * Embedded local Gauss proof evaluation logic.
   */
  private simulateGaussAuth(payload: LoginProofPayload): LoginProofResponse {
    const identId = payload.identId || `ident_${Date.now()}`
    const proofs = payload.proofs || []
    const newProofId = () => `pfg_${Math.random().toString(36).slice(2, 11)}`

    // Initial flow start: request username
    if (proofs.length === 0) {
      return this.formatProtoResult({
        identId,
        requiredProofs: [{ proofId: newProofId(), type: 'username' }],
        client: {
          clientId: 'client_cloud_console',
          clientName: 'Forrellat Identity Hub (Protobuf-Driven)',
          logoUrl:
            'https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60',
          policyUri: 'https://example.com/privacy',
          tosUri: 'https://example.com/terms',
          verified: true,
        },
      })
    }

    const usernameProof = proofs.find((p) => p.type === 'username' || p.type === 'identifier')
    const passwordProof = proofs.find((p) => p.type === 'password')
    const userpassProof = proofs.find((p) => p.type === 'userpass')
    const mfaProof = proofs.find((p) => p.type === 'mfa')
    const passkeyProof = proofs.find((p) => p.type === 'passkey')

    // 1. MFA proof
    if (mfaProof) {
      const code = mfaProof.user || (mfaProof as any).code
      if (code !== '123456' && code !== '000000') {
        const error = new Error('Invalid verification code. Enter 123456.') as any
        error.code = 'INVALID_MFA'
        error.status = 400
        throw error
      }
      return this.formatProtoResult({
        identId,
        requiredProofs: [],
        redirectTo: 'https://example.com/oauth/callback?code=rfc_code_mfa_success',
      })
    }

    // 2. Passkey proof
    if (passkeyProof) {
      return this.formatProtoResult({
        identId,
        requiredProofs: [],
        redirectTo: 'https://example.com/oauth/callback?code=rfc_code_passkey_success',
      })
    }

    // 3. Username proof (Home Realm Discovery / Routing / Federation)
    if (usernameProof) {
      const username = (usernameProof.user || '').toLowerCase().trim()
      if (!username) {
        const error = new Error('Username or email cannot be empty.') as any
        error.code = 'EMPTY_USERNAME'
        error.status = 400
        throw error
      }

      // External federation: corp.com / federated users redirect to external IdP
      if (username.endsWith('@corp.com') || username.includes('federated')) {
        return this.formatProtoResult({
          identId,
          requiredProofs: [],
          redirectTo: `https://idp.corp.com/saml/sso?SAMLRequest=mock_authn_request&RelayState=${identId}`,
        })
      }

      if (username.includes('passkey')) {
        return this.formatProtoResult({
          identId,
          requiredProofs: [{ proofId: newProofId(), type: 'passkey', user: username }],
        })
      }

      // Request password for local user
      return this.formatProtoResult({
        identId,
        requiredProofs: [{ proofId: newProofId(), type: 'password', user: username }],
      })
    }

    // 4. Password proof
    if (passwordProof) {
      const password = passwordProof.pass || ''
      const username = (passwordProof.user || '').toLowerCase()

      if (!password || password.length < 4) {
        const error = new Error('Invalid password (minimum 4 characters).') as any
        error.code = 'INVALID_CREDENTIALS'
        error.status = 400
        throw error
      }

      if (!username.includes('nomfa')) {
        return this.formatProtoResult({
          identId,
          requiredProofs: [
            {
              proofId: newProofId(),
              type: 'mfa',
              options: { length: '6', inputType: 'numeric' },
            },
          ],
        })
      }

      return this.formatProtoResult({
        identId,
        requiredProofs: [],
        redirectTo: 'https://example.com/oauth/callback?code=rfc_code_direct',
      })
    }

    // 5. UserPass legacy combined proof
    if (userpassProof) {
      const username = (userpassProof.user || '').toLowerCase()
      const password = userpassProof.pass || ''

      if (!password) {
        return this.formatProtoResult({
          identId,
          requiredProofs: [{ proofId: newProofId(), type: 'password', user: username }],
        })
      }

      return this.formatProtoResult({
        identId,
        requiredProofs: [],
        redirectTo: 'https://example.com/oauth/callback?code=rfc_code_userpass_success',
      })
    }

    const error = new Error('Unrecognized proof type.') as any
    error.code = 'UNKNOWN_PROOF'
    error.status = 400
    throw error
  }
}

export const gaussClient = new GaussClient()
