package manager_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/davfer/forrellat/internal/manager"
)

func TestManager_GracefulShutdown(t *testing.T) {
	mgr := manager.New(2 * time.Second)

	started := make(chan struct{})
	stopped := make(chan struct{})

	mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil
	}))

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Start(ctx)
	}()

	select {
	case <-started:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for runnable to start")
	}

	// Trigger graceful cancellation
	cancel()

	select {
	case <-stopped:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for runnable to stop")
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil error on clean shutdown, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for Manager.Start to return")
	}
}

func TestManager_RunnableErrorPropagation(t *testing.T) {
	mgr := manager.New(2 * time.Second)

	expectedErr := errors.New("simulated fatal worker error")

	mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		return expectedErr
	}))

	ctx := context.Background()
	err := mgr.Start(ctx)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected error %v, got %v", expectedErr, err)
	}
}

func TestManager_HTTPServerLifecycle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:    "127.0.0.1:0", // random available port
		Handler: mux,
	}

	mgr := manager.New(2 * time.Second)
	mgr.Add(manager.NewHTTPServer(srv, 1*time.Second))

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Start(ctx)
	}()

	// Wait briefly for server to bind and listen
	time.Sleep(100 * time.Millisecond)

	// Cancel context to trigger shutdown
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean HTTP shutdown, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTP server graceful shutdown")
	}
}
