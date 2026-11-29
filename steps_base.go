package gauss

import (
	"sync"
)

// BaseStep provides standard shared fields and methods for all AuthStep implementations.
type BaseStep struct {
	mu            sync.RWMutex
	StepName      string
	Required      []string
	MandatoryNext []string
	Claims        map[string]any
	CurrentStatus AuthStepStatus
	StepChannel   string
}

// NewBaseStep constructs a BaseStep with the given name, initial pending status, and default API channel.
func NewBaseStep(name string, required []string, mandatoryNext []string) BaseStep {
	return BaseStep{
		StepName:      name,
		Required:      required,
		MandatoryNext: mandatoryNext,
		Claims:        make(map[string]any),
		CurrentStatus: PendingStatus(),
		StepChannel:   ChannelAPI,
	}
}

func (b *BaseStep) Name() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.StepName
}

func (b *BaseStep) RequiredSteps() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	res := make([]string, len(b.Required))
	copy(res, b.Required)
	return res
}

func (b *BaseStep) MandatoryNextSteps() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	res := make([]string, len(b.MandatoryNext))
	copy(res, b.MandatoryNext)
	return res
}

func (b *BaseStep) SuccessfulClaims() map[string]any {
	b.mu.RLock()
	defer b.mu.RUnlock()
	res := make(map[string]any, len(b.Claims))
	for k, v := range b.Claims {
		res[k] = v
	}
	return res
}

func (b *BaseStep) Status() AuthStepStatus {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.CurrentStatus == nil {
		return PendingStatus()
	}
	return b.CurrentStatus
}

func (b *BaseStep) SetStatus(status AuthStepStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.CurrentStatus = status
}

func (b *BaseStep) SetClaim(key string, val any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Claims == nil {
		b.Claims = make(map[string]any)
	}
	b.Claims[key] = val
}

// Channel returns the submission channel (e.g. "api", "http_post", "websocket").
// Defaults to ChannelAPI ("api") if unset.
func (b *BaseStep) Channel() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.StepChannel == "" {
		return ChannelAPI
	}
	return b.StepChannel
}

// SetChannel configures the submission mechanism expected by this step.
func (b *BaseStep) SetChannel(channel string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.StepChannel = channel
}

// WithChannel fluently configures the submission channel and returns the BaseStep pointer.
func (b *BaseStep) WithChannel(channel string) *BaseStep {
	b.SetChannel(channel)
	return b
}

