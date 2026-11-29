package gauss

import (
	proto "github.com/davfer/gauss/api/proto"
)

// Re-export protoc-generated message types and service interfaces for backwards compatibility
// and seamless integration with external gRPC and HTTP adapters.
type InitRequest = proto.InitRequest
type ResumeRequest = proto.ResumeRequest
type CancelRequest = proto.CancelRequest
type CancelResult = proto.CancelResult
type Proof = proto.Proof
type RequiredProof = proto.RequiredProof
type ClientInfo = proto.ClientInfo
type AuthError = proto.AuthError
type ProofPayload = proto.ProofPayload
type AuthResult = proto.AuthResult

type ExternalProviderServer = proto.ExternalProviderServer
type ExternalProviderClient = proto.ExternalProviderClient
type UnimplementedExternalProviderServer = proto.UnimplementedExternalProviderServer
