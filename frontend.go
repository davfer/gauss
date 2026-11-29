package gauss

import (
	"context"
	"fmt"

	"github.com/davfer/gorfc/rfc7519"
)

// GAUSS: Generic Authentication Simple Service
//
// We have:
// "Gauss" holds and provides the whole system to initiate auth processes, validate each step and resolve them.
// "IdentInfo" as the packet that holds all the info in an authentication process.
// "Identity" is the minimal and extensible info we can extract from the interactive auth process.
// "LoginSystem" will hold that part of "Gauss" to handle the init, resume, end, of the auth processes
//
// Thoughts:
// I want to define a modular and pluggable system of steps, with a simple implementation like:
// The implementation I need:
// - username
// - password
// - 2fa
// - webauthn
// And the decider have an algo like:
// 1st Username, FIDO, WebAuthn
// 2nd if username proofed -> provide user possible authentications (password, social, otp)
// 3rd once user is checked, now see if they have additional needed steps (2fa, etc.)
// 4th, now we can prompt steps for the user if they want to pair a webauthn
//
// Every Step has some required steps to be performed before (apart from the StepDecider which can or not take into account these valuable info)

// StepState represents the lifecycle status of an authentication step.
type StepState string

const (
	StepStatePending   StepState = "pending"
	StepStateFulfilled StepState = "fulfilled"
	StepStateFailed    StepState = "failed"
	StepStateSkipped   StepState = "skipped"
)

// AuthStepStatus describes the execution result and state of an authentication step.
type AuthStepStatus interface {
	fmt.Stringer
	State() StepState
	IsFulfilled() bool
	IsError() error
}

// SimpleStepStatus is a standard implementation of AuthStepStatus.
type SimpleStepStatus struct {
	CurrentState StepState
	Err          error
}

func (s SimpleStepStatus) String() string {
	if s.Err != nil {
		return fmt.Sprintf("%s: %v", s.CurrentState, s.Err)
	}
	return string(s.CurrentState)
}

func (s SimpleStepStatus) State() StepState {
	if s.CurrentState == "" {
		return StepStatePending
	}
	return s.CurrentState
}

func (s SimpleStepStatus) IsFulfilled() bool {
	return s.CurrentState == StepStateFulfilled
}

func (s SimpleStepStatus) IsError() error {
	return s.Err
}

// Status helpers
func PendingStatus() SimpleStepStatus   { return SimpleStepStatus{CurrentState: StepStatePending} }
func FulfilledStatus() SimpleStepStatus { return SimpleStepStatus{CurrentState: StepStateFulfilled} }
func FailedStatus(err error) SimpleStepStatus {
	return SimpleStepStatus{CurrentState: StepStateFailed, Err: err}
}
func SkippedStatus() SimpleStepStatus { return SimpleStepStatus{CurrentState: StepStateSkipped} }

// SubmissionChannel defines the communication transport or submission mechanism
// expected by an authentication step (e.g. standard API call, full-page POST, WebSocket).
type SubmissionChannel = string

const (
	// ChannelAPI represents an asynchronous REST / JSON API call (default).
	ChannelAPI SubmissionChannel = "api"
	// ChannelHTTPPost represents a full-page HTTP POST / form submission.
	ChannelHTTPPost SubmissionChannel = "http_post"
	// ChannelFormPost is an alias for ChannelHTTPPost.
	ChannelFormPost SubmissionChannel = "form_post"
	// ChannelWebSocket represents interactive bidirectional communication over WebSockets.
	ChannelWebSocket SubmissionChannel = "websocket"
)

// AuthStep represents an abstracted authentication step in Gauss.
type AuthStep interface {
	Name() string
	RequiredSteps() []string
	MandatoryNextSteps() []string
	SuccessfulClaims() map[string]any
	Submit(ctx context.Context, ident IdentInfo, input map[string]any) error
	Status() AuthStepStatus
	Channel() string
}

// IdentInfo stores session identification and accumulated claims throughout the authentication process.
type IdentInfo struct {
	ID             string            `json:"id"`
	ClientID       string            `json:"client_id,omitempty"`
	FlowID         string            `json:"flow_id,omitempty"`
	User           string            `json:"user,omitempty"`
	Claims         map[string]any    `json:"claims,omitempty"`
	CompletedSteps []string          `json:"completed_steps,omitempty"`
	Parameters     map[string]string `json:"parameters,omitempty"`
	Metadata       map[string]any    `json:"metadata,omitempty"`
}

// HasCompleted checks whether a step has already been fulfilled in this authentication process.
func (info IdentInfo) HasCompleted(stepName string) bool {
	for _, s := range info.CompletedSteps {
		if s == stepName {
			return true
		}
	}
	return false
}

// AddClaim returns a copy of IdentInfo with the specified claim set.
// If the claim key is "amr", it merges the authentication method references as an array
// of strings without duplicates, preserving existing verification methods across multi-step flows.
func (info IdentInfo) AddClaim(key string, value any) IdentInfo {
	newClaims := make(map[string]any, len(info.Claims)+1)
	for k, v := range info.Claims {
		newClaims[k] = v
	}
	if key == rfc7519.ClaimAmr {
		newClaims[key] = mergeAMR(info.Claims[rfc7519.ClaimAmr], value)
	} else {
		newClaims[key] = value
	}
	info.Claims = newClaims
	return info
}

func extractAMR(val any) []string {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case []string:
		return v
	case []any:
		var res []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				res = append(res, s)
			}
		}
		return res
	case string:
		if v != "" {
			return []string{v}
		}
	}
	return nil
}

func mergeAMR(existing, incoming any) []string {
	existingList := extractAMR(existing)
	incomingList := extractAMR(incoming)
	if len(existingList) == 0 {
		return incomingList
	}
	if len(incomingList) == 0 {
		return existingList
	}

	seen := make(map[string]bool, len(existingList)+len(incomingList))
	var result []string
	for _, item := range existingList {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	for _, item := range incomingList {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// AddCompletedStep returns a copy of IdentInfo with the specified step recorded as completed.
func (info IdentInfo) AddCompletedStep(stepName string) IdentInfo {
	if !info.HasCompleted(stepName) {
		steps := make([]string, len(info.CompletedSteps), len(info.CompletedSteps)+1)
		copy(steps, info.CompletedSteps)
		info.CompletedSteps = append(steps, stepName)
	}
	return info
}

// Identity represents the minimal and extensible authenticated principal resolved by Gauss.
type Identity struct {
	Subject  string         `json:"sub"`
	Username string         `json:"username,omitempty"`
	Claims   map[string]any `json:"claims,omitempty"`
	AMR      []string       `json:"amr,omitempty"`
	ACR      string         `json:"acr,omitempty"`
}

// LoginSystem handles the decision of what steps to present next in the authentication flow.
type LoginSystem interface {
	Decide(context.Context, AuthStep, IdentInfo) ([]AuthStep, error)
}
