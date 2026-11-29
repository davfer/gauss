package telemetry

import (
	"fmt"
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// WrapHandler wraps an http.Handler with OpenTelemetry tracing and metrics.
// High-frequency probe endpoints (/healthz, /readyz) are automatically filtered out.
func WrapHandler(handler http.Handler, operationName string) http.Handler {
	if operationName == "" {
		operationName = "forrellat-http-server"
	}

	filter := func(r *http.Request) bool {
		// Suppress tracing for high-frequency Kubernetes health/readiness checks
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return false
		}
		return true
	}

	spanNameFormatter := func(operation string, r *http.Request) string {
		return fmt.Sprintf("HTTP %s %s", r.Method, r.URL.Path)
	}

	return otelhttp.NewHandler(
		handler,
		operationName,
		otelhttp.WithFilter(filter),
		otelhttp.WithSpanNameFormatter(spanNameFormatter),
	)
}
