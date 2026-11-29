package config

import "time"

// Config represents the runtime configuration for the Gauss engine.
type Config struct {
	SessionTTL      time.Duration
	DefaultClientID string
}

// DefaultConfig provides sensible defaults for the Gauss engine.
func DefaultConfig() *Config {
	return &Config{
		SessionTTL:      time.Hour,
		DefaultClientID: "client_cloud_console",
	}
}

// Load loads default configuration.
func Load() *Config {
	return DefaultConfig()
}
