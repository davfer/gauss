import path from 'node:path'
import { fileURLToPath } from 'node:url'
import fs from 'node:fs'
import protobuf from 'protobufjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

// Locate authoritative gauss/external.proto
const protoCandidates = [
  path.resolve(__dirname, '../../../../gauss/external.proto'),
  path.resolve(process.cwd(), '../../gauss/external.proto'),
  path.resolve(process.cwd(), 'gauss/external.proto'),
]

let protoPath = protoCandidates.find((p) => fs.existsSync(p))
if (!protoPath) {
  protoPath = protoCandidates[0]
}

// Load root schema synchronously at service startup
export const root = protobuf.loadSync(protoPath)

// Service and message type lookups
export const ExternalProviderService = root.lookupService('gauss.ExternalProvider')
export const InitRequestType = root.lookupType('gauss.InitRequest')
export const ResumeRequestType = root.lookupType('gauss.ResumeRequest')
export const CancelRequestType = root.lookupType('gauss.CancelRequest')
export const CancelResultType = root.lookupType('gauss.CancelResult')
export const ProofPayloadType = root.lookupType('gauss.ProofPayload')
export const AuthResultType = root.lookupType('gauss.AuthResult')
export const RequiredProofType = root.lookupType('gauss.RequiredProof')
export const ProofType = root.lookupType('gauss.Proof')
export const ClientInfoType = root.lookupType('gauss.ClientInfo')
export const AuthErrorType = root.lookupType('gauss.AuthError')

export function verifyInitRequest(req: any): string | null {
  return InitRequestType.verify(req)
}

export function createInitRequest(req: any) {
  const errMsg = verifyInitRequest(req)
  if (errMsg) {
    throw new Error(`Protobuf validation error for InitRequest: ${errMsg}`)
  }
  return InitRequestType.create(req)
}

export function verifyResumeRequest(req: any): string | null {
  return ResumeRequestType.verify(req)
}

export function createResumeRequest(req: any) {
  const errMsg = verifyResumeRequest(req)
  if (errMsg) {
    throw new Error(`Protobuf validation error for ResumeRequest: ${errMsg}`)
  }
  return ResumeRequestType.create(req)
}

export function verifyProofPayload(payload: any): string | null {
  return ProofPayloadType.verify(payload)
}

export function createProofPayload(payload: any) {
  const errMsg = verifyProofPayload(payload)
  if (errMsg) {
    throw new Error(`Protobuf validation error for ProofPayload: ${errMsg}`)
  }
  return ProofPayloadType.create(payload)
}

export function verifyAuthResult(result: any): string | null {
  return AuthResultType.verify(result)
}

export function createAuthResult(result: any) {
  const errMsg = verifyAuthResult(result)
  if (errMsg) {
    throw new Error(`Protobuf validation error for AuthResult: ${errMsg}`)
  }
  return AuthResultType.create(result)
}

export function toJsonObject(message: protobuf.Message | any): any {
  if (message && typeof message.$type?.toObject === 'function') {
    return message.$type.toObject(message, {
      defaults: true,
      arrays: true,
      objects: true,
      oneofs: true,
    })
  }
  return message
}
