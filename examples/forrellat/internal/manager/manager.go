package manager

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// Runnable defines a process managed by Manager that starts with a context
// and gracefully terminates when the context is cancelled.
type Runnable interface {
	Start(ctx context.Context) error
}

// RunnableFunc allows a standard function to satisfy the Runnable interface.
type RunnableFunc func(ctx context.Context) error

func (f RunnableFunc) Start(ctx context.Context) error {
	return f(ctx)
}

// Manager coordinates the lifecycle of multiple concurrent processes (HTTP servers,
// background workers, database cleanups), providing unified startup and graceful termination
// aligned with Kubernetes Pod lifecycle requirements (handling SIGTERM/SIGINT).
type Manager struct {
	runnables       []Runnable
	shutdownTimeout time.Duration
}

// New creates a new process Manager with a designated shutdown grace period.
func New(shutdownTimeout time.Duration) *Manager {
	if shutdownTimeout <= 0 {
		shutdownTimeout = 15 * time.Second
	}
	return &Manager{
		runnables:       make([]Runnable, 0),
		shutdownTimeout: shutdownTimeout,
	}
}

// Add registers one or more Runnables to be managed.
func (m *Manager) Add(runnables ...Runnable) {
	m.runnables = append(m.runnables, runnables...)
}

// Start launches all registered processes concurrently and blocks until the provided
// context is cancelled or a runnable encounters an unrecoverable error. Upon cancellation,
// it initiates graceful shutdown across all runnables.
func (m *Manager) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	errCh := make(chan error, len(m.runnables)+1)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for _, runnable := range m.runnables {
		r := runnable
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Start(runCtx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[Manager] Process error: %v", err)
				select {
				case errCh <- err:
				default:
				}
				cancel() // Trigger shutdown of other runnables
			}
		}()
	}

	// Wait for context cancellation or runnable failure
	select {
	case <-runCtx.Done():
		log.Println("[Manager] Shutdown signal received. Initiating graceful shutdown...")
	case err := <-errCh:
		log.Printf("[Manager] Critical process failure: %v. Initiating shutdown...", err)
		return err
	}

	// Wait for all runnables to complete within graceful shutdown timeout
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		log.Println("[Manager] All processes stopped cleanly.")
		return nil
	case <-time.After(m.shutdownTimeout):
		return fmt.Errorf("manager: graceful shutdown timeout of %v exceeded", m.shutdownTimeout)
	}
}

// HTTPServer adapts a standard *http.Server into a Runnable with graceful shutdown.
type HTTPServer struct {
	server          *http.Server
	shutdownTimeout time.Duration
}

// NewHTTPServer creates an HTTPServer runnable.
func NewHTTPServer(server *http.Server, shutdownTimeout time.Duration) *HTTPServer {
	if shutdownTimeout <= 0 {
		shutdownTimeout = 10 * time.Second
	}
	return &HTTPServer{
		server:          server,
		shutdownTimeout: shutdownTimeout,
	}
}

// Start starts the HTTP listener and gracefully drains connections when ctx is cancelled.
func (h *HTTPServer) Start(ctx context.Context) error {
	serverErrCh := make(chan error, 1)

	go func() {
		log.Printf("[HTTPServer] Listening on %s...", h.server.Addr)
		if err := h.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrCh <- err
		}
		close(serverErrCh)
	}()

	select {
	case err := <-serverErrCh:
		return err
	case <-ctx.Done():
		log.Println("[HTTPServer] Stopping HTTP listener...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), h.shutdownTimeout)
		defer cancel()
		return h.server.Shutdown(shutdownCtx)
	}
}
