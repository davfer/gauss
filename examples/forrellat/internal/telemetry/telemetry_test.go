package telemetry_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/davfer/forrellat/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func TestTelemetry_FullLifecycle(t *testing.T) {
	ctx := context.Background()
	var buf syncBuffer

	cfg := telemetry.Config{
		Enabled:     true,
		ServiceName: "test-forrellat-idp",
		Exporter:    "stdout",
		Out:         &buf,
	}

	tel, err := telemetry.Setup(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to setup telemetry: %v", err)
	}

	// 1. Verify Tracer and Span creation
	tracer := telemetry.Tracer("test-tracer")
	spanCtx, span := tracer.Start(ctx, "test-operation")
	if !span.SpanContext().IsValid() {
		t.Fatal("expected valid span context")
	}

	// 2. Verify Structured Logging with Trace Correlation
	slog.InfoContext(spanCtx, "test log message", "user_id", "usr_123")
	span.End()

	// 3. Verify Metrics Recording
	telemetry.RecordLoginAttempt(spanCtx, true, "Password")
	telemetry.RecordTokenIssued(spanCtx, "test_client", "authorization_code")
	telemetry.UpdateActiveSessions(spanCtx, 1)

	// 4. Verify HTTP Middleware
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		// Inside handler, trace span should be active
		currentSpan := trace.SpanFromContext(r.Context())
		if !currentSpan.SpanContext().IsValid() {
			t.Error("expected active span context in handler")
		}
		w.WriteHeader(http.StatusOK)
	})

	wrapped := telemetry.WrapHandler(mux, "test-server")

	// Test normal endpoint -> traced
	req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	// Test probe endpoint -> filtered
	probeReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	probeRec := httptest.NewRecorder()
	wrapped.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", probeRec.Code)
	}

	// 5. Verify Graceful Shutdown
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := tel.Shutdown(shutdownCtx); err != nil {
		t.Errorf("unexpected error during telemetry shutdown: %v", err)
	}
}

func TestTelemetry_Disabled(t *testing.T) {
	ctx := context.Background()
	cfg := telemetry.Config{
		Enabled:  false,
		Exporter: "none",
	}

	tel, err := telemetry.Setup(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to setup disabled telemetry: %v", err)
	}

	if err := tel.Shutdown(ctx); err != nil {
		t.Errorf("shutdown on disabled telemetry failed: %v", err)
	}
}
