package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/davfer/gauss"
	oauthAuthz "github.com/davfer/gorfc/oauth/authorize"
	"github.com/davfer/gorfc/oauth/grant"
	oauthToken "github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/oidc"
	"github.com/davfer/gorfc/rfc6749"

	"github.com/davfer/forrellat/internal/config"
	"github.com/davfer/forrellat/internal/database"
	"github.com/davfer/forrellat/internal/frontend"
	"github.com/davfer/forrellat/internal/manager"
	"github.com/davfer/forrellat/internal/repository"
	"github.com/davfer/forrellat/internal/service"
	"github.com/davfer/forrellat/internal/telemetry"
)

// Forrellat will use GAUSS for the control of the login providing an 
// opinionated implementation of an Identity Provider for our pet Projects.
// 
// We expect one MongoDB holding users (interactive & service), clients, etc. Then an OIDC 
// server to handle the IdP authn, and GAUSS for the frontend interaction with an external login provider in /web.
func main() {
	// 1. Listen for Kubernetes / OS termination signals (SIGTERM from K8s, SIGINT from Ctrl+C)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// 2. Load config file using viper
	cfg, err := config.Load("config.yaml")
	if err != nil {
		log.Fatalf("[Forrellat] Fatal: failed to load configuration: %v", err)
	}

	// 3. Initialize OpenTelemetry SDK (Traces, Metrics, Logs with Slog Bridge)
	otelConfig := telemetry.Config{
		Enabled:     cfg.Telemetry.Enabled,
		ServiceName: cfg.Telemetry.ServiceName,
		Exporter:    cfg.Telemetry.Exporter,
		Endpoint:    cfg.Telemetry.Endpoint,
		Insecure:    cfg.Telemetry.Insecure,
	}
	tel, err := telemetry.Setup(ctx, otelConfig)
	if err != nil {
		slog.Error("Failed to initialize OpenTelemetry", "error", err)
	} else {
		slog.Info("OpenTelemetry initialized",
			"service", cfg.Telemetry.ServiceName,
			"exporter", cfg.Telemetry.Exporter,
			"enabled", cfg.Telemetry.Enabled,
		)
	}

	// 4. Connect to MongoDB repository backend
	mongoDB, err := database.Connect(
		ctx,
		cfg.Database.URI,
		cfg.Database.Name,
		time.Duration(cfg.Database.TimeoutSeconds)*time.Second,
	)
	if err != nil {
		slog.Error("[Forrellat] Exiting due to MongoDB connection failure", "error", err)
		os.Exit(1)
	}
	defer func() {
		slog.Info("[Forrellat] Disconnecting from database...")
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mongoDB.Client.Disconnect(disconnectCtx)
	}()
	repos := repository.NewRepositories(mongoDB.Database)

	// 3. Load Services
	clientService := service.NewClientService(repos)
	jwksKeyService, err := service.NewJWKSKeyService()
	if err != nil {
		log.Fatalf("[Forrellat] Fatal: failed to initialize JWKS key service: %v", err)
	}
	userService := service.NewUserService(repos)
	sessionLifetime := time.Duration(cfg.Auth.SessionLifetimeMinutes) * time.Minute
	sessionService := service.NewSessionService(repos, sessionLifetime)
	tokenIssuer := service.NewTokenIssuer(cfg.Server.IssuerURI, jwksKeyService, 1*time.Hour)

	// Prepare GAUSS Identity Step Decider Engine
	gaussEngine := gauss.New(nil) // Modular 4-phase step decider
	gaussAdapter := frontend.NewGaussAdapter(gaussEngine, nil)

	// Prepare Frontend Handler (Zero-API SSR & Hydration powered by Gauss)
	frontendHandler, err := frontend.NewHandler(frontend.Config{
		SessionCookieName: "forrellat_ident",
		Secure:            false,
		LoginPath:         "/login",
	}, gaussAdapter, nil)
	if err != nil {
		log.Fatalf("[Forrellat] Fatal: failed to initialize frontend handler: %v", err)
	}
	// Connect session creation upon successful Gauss authentication
	frontendHandler.SetSessionCreator(sessionService)

	// Authorization Code & Token Grants
	authCodeService := service.NewAuthCodeService(10 * time.Minute)
	authorizationCodeGrant := grant.NewAuthorizationCodeGrant(authCodeService, tokenIssuer)

	oauthTokenService := oauthToken.NewTokenService(nil)
	oauthTokenService.RegisterGrantHandler(
		rfc6749.GrantTypeClientCredentials,
		grant.NewClientCredentialsGrant(tokenIssuer),
	)
	oauthTokenService.RegisterGrantHandler(
		rfc6749.GrantTypeAuthorizationCode,
		authorizationCodeGrant,
	)

	// Human Interaction Handler: Redirects unauthenticated users from /authorize to Gauss /login
	interactionHandler := oauthAuthz.HumanInteractionHandlerFunc(func(w http.ResponseWriter, r *http.Request, req rfc6749.AuthorizationRequest) {
		returnTo := r.URL.RequestURI()
		loginURL := fmt.Sprintf("/login?return_to=%s&client_id=%s", url.QueryEscape(returnTo), url.QueryEscape(req.ClientID))
		http.Redirect(w, r, loginURL, http.StatusFound)
	})

	oidcBuilder := oidc.NewBuilder().
		SetIssuer(cfg.Server.IssuerURI).
		SetClientStore(clientService).
		SetIdentityProvider(sessionService).
		SetUserInfoProvider(userService).
		SetTokenValidator(sessionService).
		SetIDTokenIssuer(tokenIssuer).
		SetJWKSProvider(jwksKeyService).
		SetTokenService(oauthTokenService, clientService).
		SetCodeCreator(authCodeService).
		SetHumanInteractionHandler(interactionHandler)

	oidcProvider, err := oidcBuilder.Build()
	if err != nil {
		log.Fatalf("[Forrellat] Fatal: failed to build OIDC provider: %v", err)
	}

	oidcServer := oidc.NewServer(oidcProvider)

	// Build unified HTTP multiplexer serving OIDC and UI
	mainMux := http.NewServeMux()
	mainMux.Handle(oidc.DiscoveryPath, oidcServer)
	mainMux.Handle(oidc.AuthorizePath, oidcServer)
	mainMux.Handle(oidc.TokenPath, oidcServer)
	mainMux.Handle(oidc.UserInfoPath, oidcServer)
	mainMux.Handle(oidc.JWKSPath, oidcServer)
	mainMux.Handle("/login", frontendHandler)
	mainMux.Handle("/login/", frontendHandler)
	mainMux.Handle("/api/proof", frontendHandler)
	mainMux.Handle("/login/proof", frontendHandler)
	mainMux.Handle("/assets/", frontendHandler)
	mainMux.Handle("/favicon.svg", frontendHandler)
	mainMux.Handle("/icons.svg", frontendHandler)
	// 5. Kubernetes Health & Readiness Probes
	mainMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mainMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := mongoDB.Client.Ping(pingCtx, nil); err != nil {
			http.Error(w, fmt.Sprintf("database unavailable: %v", err), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})

	// 6. Wrap unified multiplexer with OpenTelemetry HTTP middleware (traces, metrics)
	wrappedHandler := telemetry.WrapHandler(mainMux, "forrellat-http-server")

	// 7. Build HTTP Server with standard cloud timeouts
	addr := fmt.Sprintf(":%d", cfg.Server.Port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           wrappedHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// 8. Initialize Process Manager with Kubernetes graceful shutdown
	mgr := manager.New(15 * time.Second)
	mgr.Add(manager.NewHTTPServer(httpServer, 10*time.Second))

	// Register OpenTelemetry graceful buffer flush on termination
	if tel != nil {
		mgr.Add(manager.RunnableFunc(tel.AsShutdownRunnable(5 * time.Second)))
	}

	// Background worker: periodic session/auth code maintenance
	mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				slog.Info("[Worker] Background cleanup worker stopped.")
				return nil
			case <-ticker.C:
				// Periodic maintenance tasks
			}
		}
	}))

	fmt.Println("[Forrellat] Prepared OIDC Server (via gorfc/oidc builder):")
	fmt.Printf("  - Issuer: %s\n", oidcProvider.Metadata().Issuer)
	fmt.Printf("  - Authorization Endpoint: %s\n", oidcProvider.Metadata().AuthorizationEndpoint)
	fmt.Printf("  - Token Endpoint: %s\n", oidcProvider.Metadata().TokenEndpoint)
	fmt.Printf("  - UserInfo Endpoint: %s\n", oidcProvider.Metadata().UserinfoEndpoint)
	fmt.Printf("  - JWKS URI: %s\n", oidcProvider.Metadata().JwksURI)
	fmt.Println("  - Supported Response Types:", strings.Join(oidcProvider.Metadata().ResponseTypesSupported, ", "))
	fmt.Println("  - Supported Scopes:", strings.Join(oidcProvider.Metadata().ScopesSupported, ", "))
	fmt.Println("  - Supported Grants: client_credentials, authorization_code")
	fmt.Println("[Forrellat] Prepared Embedded Hybrid Frontend:")
	fmt.Println("  - Login Endpoints: /login, /login/proof, /api/proof")
	fmt.Println("  - Assets: /assets/*, /favicon.svg, /icons.svg")
	fmt.Println("  - Status: Zero-API Hydration enabled, wired to Gauss & OIDC Interaction")
	fmt.Println("[Forrellat] Kubernetes Probes:")
	fmt.Println("  - Liveness:  /healthz")
	fmt.Println("  - Readiness: /readyz")
	fmt.Println("[Forrellat] Telemetry:")
	fmt.Printf("  - Observability: OpenTelemetry (Traces, Metrics, Logs)\n")
	fmt.Printf("  - Exporter:      %s\n", cfg.Telemetry.Exporter)

	// 9. Start Manager (blocks until SIGTERM/SIGINT is received, then gracefully drains)
	if err := mgr.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("[Forrellat] Process manager exited with error", "error", err)
		os.Exit(1)
	}

	slog.Info("[Forrellat] Graceful shutdown completed cleanly. Exiting.")
}