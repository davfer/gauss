package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutlog"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

// Config defines telemetry initialization parameters.
type Config struct {
	Enabled     bool
	ServiceName string
	Exporter    string // "stdout", "otlp", "none"
	Endpoint    string // e.g., "localhost:4317"
	Insecure    bool
	Out         io.Writer // For stdout exporter in tests (defaults to os.Stdout)
}

// Telemetry manages the lifecycle of TracerProvider, MeterProvider, and LoggerProvider.
type Telemetry struct {
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
	loggerProvider *sdklog.LoggerProvider
	cfg            Config
}

// Setup initializes the OpenTelemetry SDK (Traces, Metrics, Logs with Slog Bridge).
func Setup(ctx context.Context, cfg Config) (*Telemetry, error) {
	if cfg.ServiceName == "" {
		cfg.ServiceName = "forrellat-idp"
	}
	if cfg.Exporter == "" {
		cfg.Exporter = "none"
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}

	res, err := resource.Merge(
		resource.Default(),
		resource.NewSchemaless(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceVersion("1.0.0"),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create otel resource: %w", err)
	}

	t := &Telemetry{cfg: cfg}

	// 1. TextMap Propagator for traceparent propagation
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	if !cfg.Enabled || cfg.Exporter == "none" {
		// Set standard JSON slog handler as default
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})))
		return t, nil
	}

	exporterType := strings.ToLower(cfg.Exporter)

	// 2. Setup Tracing
	var traceExporter sdktrace.SpanExporter
	switch exporterType {
	case "otlp":
		opts := []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(cfg.Endpoint)}
		if cfg.Insecure {
			opts = append(opts, otlptracegrpc.WithInsecure())
		}
		exp, err := otlptracegrpc.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize OTLP trace exporter: %w", err)
		}
		traceExporter = exp
	case "stdout":
		exp, err := stdouttrace.New(stdouttrace.WithWriter(cfg.Out))
		if err != nil {
			return nil, fmt.Errorf("failed to initialize stdout trace exporter: %w", err)
		}
		traceExporter = exp
	}

	if traceExporter != nil {
		t.tracerProvider = sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(traceExporter),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(t.tracerProvider)
	}

	// 3. Setup Metrics
	var metricExporter sdkmetric.Exporter
	switch exporterType {
	case "otlp":
		opts := []otlpmetricgrpc.Option{otlpmetricgrpc.WithEndpoint(cfg.Endpoint)}
		if cfg.Insecure {
			opts = append(opts, otlpmetricgrpc.WithInsecure())
		}
		exp, err := otlpmetricgrpc.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize OTLP metric exporter: %w", err)
		}
		metricExporter = exp
	case "stdout":
		exp, err := stdoutmetric.New(stdoutmetric.WithEncoder(nil))
		if err != nil {
			return nil, fmt.Errorf("failed to initialize stdout metric exporter: %w", err)
		}
		metricExporter = exp
	}

	if metricExporter != nil {
		t.meterProvider = sdkmetric.NewMeterProvider(
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExporter, sdkmetric.WithInterval(15*time.Second))),
			sdkmetric.WithResource(res),
		)
		otel.SetMeterProvider(t.meterProvider)
	}

	// 4. Setup Logs with Slog Bridge
	var logExporter sdklog.Exporter
	switch exporterType {
	case "otlp":
		opts := []otlploggrpc.Option{otlploggrpc.WithEndpoint(cfg.Endpoint)}
		if cfg.Insecure {
			opts = append(opts, otlploggrpc.WithInsecure())
		}
		exp, err := otlploggrpc.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize OTLP log exporter: %w", err)
		}
		logExporter = exp
	case "stdout":
		exp, err := stdoutlog.New(stdoutlog.WithWriter(cfg.Out))
		if err != nil {
			return nil, fmt.Errorf("failed to initialize stdout log exporter: %w", err)
		}
		logExporter = exp
	}

	if logExporter != nil {
		t.loggerProvider = sdklog.NewLoggerProvider(
			sdklog.WithProcessor(sdklog.NewBatchProcessor(logExporter)),
			sdklog.WithResource(res),
		)
		global.SetLoggerProvider(t.loggerProvider)

		// Install otelslog bridge as standard logger
		slogHandler := otelslog.NewHandler(
			cfg.ServiceName,
			otelslog.WithLoggerProvider(t.loggerProvider),
		)
		slog.SetDefault(slog.New(slogHandler))
	} else {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	}

	return t, nil
}

// Tracer returns an OpenTelemetry Tracer from the configured provider.
func Tracer(name string) trace.Tracer {
	return otel.Tracer(name)
}

// Meter returns an OpenTelemetry Meter from the configured provider.
func Meter(name string) metric.Meter {
	return otel.Meter(name)
}

// Shutdown flushes and closes all active telemetry providers within the given context.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	var wg sync.WaitGroup

	if t.tracerProvider != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := t.tracerProvider.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("error shutting down tracer provider: %w", err))
			}
		}()
	}

	if t.meterProvider != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := t.meterProvider.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("error shutting down meter provider: %w", err))
			}
		}()
	}

	if t.loggerProvider != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := t.loggerProvider.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("error shutting down logger provider: %w", err))
			}
		}()
	}

	wg.Wait()
	return errors.Join(errs...)
}

// AsShutdownRunnable adapts Telemetry.Shutdown into a runnable function matching manager.RunnableFunc.
func (t *Telemetry) AsShutdownRunnable(timeout time.Duration) func(ctx context.Context) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return func(ctx context.Context) error {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return t.Shutdown(shutdownCtx)
	}
}
