/**
 * Reference: gauss (Identity UI & frontend integration abstractions).
 * Models the decoupled, event-driven POST /login/proof contracts where components
 * share a uniform signature: (props: ProofStepProps<TOptions>) -> emits('proof', Proof).
 */

export interface BaseProof {
  proofId?: string
  type: string
  [key: string]: any
}

export interface UserPassProof extends BaseProof {
  type: 'userpass'
  user: string
  pass?: string
}

export interface UsernameProof extends BaseProof {
  type: 'username' | 'identifier'
  user: string
}

export interface PasswordProof extends BaseProof {
  type: 'password'
  user: string
  pass: string
}

export interface MfaProof extends BaseProof {
  type: 'mfa'
  user: string // TOTP or verification code (e.g. "123456")
}

export interface PasskeyProof extends BaseProof {
  type: 'passkey'
  user?: string
  assertion?: any
}

export type Proof =
  | UserPassProof
  | UsernameProof
  | PasswordProof
  | MfaProof
  | PasskeyProof
  | BaseProof

/**
 * Open-ended options dictionary for proof requirements.
 * Individual proof components can define their own typed options (via inheritance or composition)
 * and provide their own default fallback values.
 */
export interface ProofOptions {
  [key: string]: any
}

/**
 * Common standardized error interface across the auth engine.
 */
export interface AuthError {
  code?: string
  message: string
  details?: Record<string, any>
  [key: string]: any
}

export interface RequiredProof {
  proofId: string // GUID tracking this proof requirement from the BFF
  type: 'username' | 'password' | 'userpass' | 'mfa' | 'passkey' | string
  user?: string
  description?: string
  options?: ProofOptions
  channel?: 'api' | 'http_post' | 'form_post' | 'websocket' | string
  [key: string]: any
}

export interface LoginProofPayload {
  identId?: string
  proofs: Proof[]
}

export interface LoginProofResponse {
  identId: string
  required_proofs: RequiredProof[]
  redirect_to?: string
  error?: AuthError | string
  message?: string
}

/**
 * Standard uniform input arguments for any proof-gathering component.
 * Supports typed TOptions extending ProofOptions, defaulting to generic ProofOptions.
 */
export interface ProofStepProps<TOptions extends ProofOptions = ProofOptions> {
  proofId: string
  requiredProof: RequiredProof
  options?: TOptions
  isPending: boolean
  error?: AuthError | string | null
}

export interface ClientInfo {
  clientId: string
  clientName: string
  logoUrl?: string
  policyUri?: string
  tosUri?: string
  verified: boolean
}
