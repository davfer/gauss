package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var (
	meter            = Meter("github.com/davfer/forrellat/auth")
	loginsCounter    metric.Int64Counter
	tokenCounter     metric.Int64Counter
	sessionsCounter  metric.Int64UpDownCounter
)

func init() {
	var err error
	loginsCounter, err = meter.Int64Counter(
		"forrellat.auth.login.attempts",
		metric.WithDescription("Total number of human authentication attempts"),
		metric.WithUnit("{attempt}"),
	)
	if err != nil {
		loginsCounter = nil
	}

	tokenCounter, err = meter.Int64Counter(
		"forrellat.token.issued",
		metric.WithDescription("Total number of OAuth 2.0 / OIDC tokens issued"),
		metric.WithUnit("{token}"),
	)
	if err != nil {
		tokenCounter = nil
	}

	sessionsCounter, err = meter.Int64UpDownCounter(
		"forrellat.session.active",
		metric.WithDescription("Number of active authenticated sessions"),
		metric.WithUnit("{session}"),
	)
	if err != nil {
		sessionsCounter = nil
	}
}

// RecordLoginAttempt records a login attempt metric with success status and method.
func RecordLoginAttempt(ctx context.Context, success bool, step string) {
	if loginsCounter == nil {
		return
	}
	status := "success"
	if !success {
		status = "failure"
	}
	loginsCounter.Add(ctx, 1, metric.WithAttributes(
		attribute.String("status", status),
		attribute.String("step", step),
	))
}

// RecordTokenIssued records an issued token metric with client ID and grant type.
func RecordTokenIssued(ctx context.Context, clientID, grantType string) {
	if tokenCounter == nil {
		return
	}
	tokenCounter.Add(ctx, 1, metric.WithAttributes(
		attribute.String("client_id", clientID),
		attribute.String("grant_type", grantType),
	))
}

// UpdateActiveSessions adjusts the active sessions gauge.
func UpdateActiveSessions(ctx context.Context, delta int64) {
	if sessionsCounter == nil {
		return
	}
	sessionsCounter.Add(ctx, delta)
}
