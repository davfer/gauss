package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Config represents the application configuration for Forrellat IdP.
type Config struct {
	Server    ServerConfig    `mapstructure:"server"`
	Database  DatabaseConfig  `mapstructure:"database"`
	Auth      AuthConfig      `mapstructure:"auth"`
	Telemetry TelemetryConfig `mapstructure:"telemetry"`
}

// ServerConfig contains HTTP server options.
type ServerConfig struct {
	Port      int    `mapstructure:"port"`
	IssuerURI string `mapstructure:"issuer_uri"`
}

// DatabaseConfig contains MongoDB connection options.
type DatabaseConfig struct {
	URI            string `mapstructure:"uri"`
	Name           string `mapstructure:"name"`
	TimeoutSeconds int    `mapstructure:"timeout_seconds"`
}

// AuthConfig contains authentication and session options.
type AuthConfig struct {
	SessionLifetimeMinutes int `mapstructure:"session_lifetime_minutes"`
}

// TelemetryConfig contains OpenTelemetry options.
type TelemetryConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	ServiceName string `mapstructure:"service_name"`
	Exporter    string `mapstructure:"exporter"` // "stdout", "otlp", "none"
	Endpoint    string `mapstructure:"endpoint"` // e.g. "localhost:4317"
	Insecure    bool   `mapstructure:"insecure"`
}

// Load reads configuration using Viper from config.yaml, environment variables, or defaults.
func Load(configPath string) (*Config, error) {
	v := viper.New()

	// Default settings
	v.SetDefault("server.port", 8080)
	v.SetDefault("server.issuer_uri", "http://localhost:8080")
	v.SetDefault("database.uri", "mongodb://localhost:27017")
	v.SetDefault("database.name", "forrellat_db")
	v.SetDefault("database.timeout_seconds", 10)
	v.SetDefault("auth.session_lifetime_minutes", 1440)
	v.SetDefault("telemetry.enabled", true)
	v.SetDefault("telemetry.service_name", "forrellat-idp")
	v.SetDefault("telemetry.exporter", "none")
	v.SetDefault("telemetry.endpoint", "localhost:4317")
	v.SetDefault("telemetry.insecure", true)

	// Environment variable overrides (e.g. FORRELLAT_DATABASE_URI)
	v.SetEnvPrefix("FORRELLAT")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	// Config file settings
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath(".")
		v.AddConfigPath("./config")
		v.AddConfigPath("..")
	}

	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			// Only error if file exists but couldn't be parsed
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal configuration: %w", err)
	}

	return &cfg, nil
}
