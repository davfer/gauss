package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/davfer/crudo/inmemory"

	"github.com/davfer/forrellat/internal/config"
	"github.com/davfer/forrellat/internal/database"
	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/manager"
	"github.com/davfer/forrellat/internal/portaler"
	"github.com/davfer/forrellat/internal/portaler/gen"
	"github.com/davfer/forrellat/internal/repository"
	portalerweb "github.com/davfer/forrellat/web/portaler"
)

func main() {
	portFlag := flag.Int("port", 8085, "HTTP listen port for Portaler Admin API & UI")
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// 1. Try loading configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Warn("[Portaler] Configuration file not found or invalid, using defaults", "error", err)
		cfg = &config.Config{
			Server: config.ServerConfig{Port: *portFlag, IssuerURI: "http://localhost:8080"},
			Database: config.DatabaseConfig{
				URI:            "mongodb://localhost:27017",
				Name:           "forrellat_db",
				TimeoutSeconds: 2,
			},
		}
	} else if *portFlag == 8085 && cfg.Server.Port == 8080 {
		// If running beside default 8080 IdP, keep 8085
	} else if *portFlag != 8085 {
		cfg.Server.Port = *portFlag
	}

	listenAddr := fmt.Sprintf(":%d", *portFlag)

	// 2. Initialize Repositories (MongoDB with in-memory fallback for local dev/testing)
	var repos portaler.Repositories

	dbCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Database.TimeoutSeconds)*time.Second)
	mongoDB, err := database.Connect(dbCtx, cfg.Database.URI, cfg.Database.Name, time.Duration(cfg.Database.TimeoutSeconds)*time.Second)
	cancel()

	if err != nil {
		slog.Warn("[Portaler] MongoDB not accessible, falling back to in-memory repositories for local dev", "error", err)
		usersRepo := inmemory.NewRepository[*domain.User](nil)
		clientsRepo := inmemory.NewRepository[*domain.Client](nil)
		serviceUsersRepo := inmemory.NewRepository[*domain.ServiceUser](nil)
		sessionsRepo := inmemory.NewRepository[*domain.Session](nil)

		// Seed initial sample data for immediate evaluation
		now := time.Now().UTC()
		_, _ = usersRepo.Create(ctx, &domain.User{
			Username:  "admin",
			Email:     "admin@example.com",
			Name:      "Administrator",
			CreatedAt: now,
			UpdatedAt: now,
		})
		_, _ = clientsRepo.Create(ctx, &domain.Client{
			ClientID:          "portal-spa",
			ClientName:        "Portaler Admin Dashboard",
			RedirectURIs:      []string{"http://localhost:8085/callback"},
			AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
			AllowedScopes:     []string{"openid", "profile", "email"},
			RequirePKCE:       true,
			CreatedAt:         now,
			UpdatedAt:         now,
		})

		repos = portaler.Repositories{
			Users:        usersRepo,
			Clients:      clientsRepo,
			ServiceUsers: serviceUsersRepo,
			Sessions:     sessionsRepo,
		}
	} else {
		slog.Info("[Portaler] Connected to MongoDB", "database", cfg.Database.Name)
		mongoRepos := repository.NewRepositories(mongoDB.Database)
		repos = portaler.Repositories{
			Users:        mongoRepos.Users,
			Clients:      mongoRepos.Clients,
			ServiceUsers: mongoRepos.ServiceUsers,
			Sessions:     mongoRepos.Sessions,
		}
	}

	// 3. Initialize Portaler Admin Handler
	portalerHandler := portaler.NewHandler(repos)

	// 4. Setup HTTP Router & OpenAPI Handler
	mainMux := http.NewServeMux()

	// Register OpenAPI endpoints under /api/v1
	gen.HandlerWithOptions(portalerHandler, gen.StdHTTPServerOptions{
		BaseURL:    "/api/v1",
		BaseRouter: mainMux,
	})

	// Health and readiness probes
	mainMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mainMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})

	// 5. Mount embedded SPA frontend
	subFS, err := fs.Sub(portalerweb.DistFS, "dist")
	if err != nil {
		log.Fatalf("[Portaler] Failed to load embedded web assets: %v", err)
	}

	fileServer := http.FileServer(http.FS(subFS))
	mainMux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		// Do not intercept API or probe routes
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			http.NotFound(w, r)
			return
		}

		// Try to serve static file if it exists
		f, openErr := subFS.Open(strings.TrimPrefix(r.URL.Path, "/"))
		if openErr == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}

		// SPA Fallback: serve index.html
		indexFile, openErr := subFS.Open("index.html")
		if openErr != nil {
			http.Error(w, "index.html not found", http.StatusNotFound)
			return
		}
		defer indexFile.Close()
		stat, _ := indexFile.Stat()
		http.ServeContent(w, r, "index.html", stat.ModTime(), indexFile.(interface {
			Read(p []byte) (n int, err error)
			Seek(offset int64, whence int) (int64, error)
		}))
	})

	// 6. Build HTTP Server
	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           mainMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	mgr := manager.New(10 * time.Second)
	mgr.Add(manager.NewHTTPServer(httpServer, 5*time.Second))

	fmt.Printf("[Portaler] Admin Panel Server starting on %s\n", listenAddr)
	fmt.Printf("  - OpenAPI API Base: http://localhost:%d/api/v1\n", *portFlag)
	fmt.Printf("  - Admin Web UI:    http://localhost:%d/\n", *portFlag)
	fmt.Println("  - Endpoints:       /api/v1/stats, /api/v1/users, /api/v1/clients, /api/v1/service-users, /api/v1/sessions")

	if err := mgr.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("[Portaler] Process manager exited with error", "error", err)
		os.Exit(1)
	}

	slog.Info("[Portaler] Clean shutdown complete.")
}
