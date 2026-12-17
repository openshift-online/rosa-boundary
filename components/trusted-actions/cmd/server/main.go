package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	ocmconfig "github.com/openshift-online/ocm-cli/pkg/config"
	sdk "github.com/openshift-online/ocm-sdk-go"
	"github.com/openshift-online/ocm-sdk-go/authentication"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/openshift-online/rosa-trusted-actions/internal/audit"
	"github.com/openshift-online/rosa-trusted-actions/internal/auth"
	"github.com/openshift-online/rosa-trusted-actions/internal/authorization"
	"github.com/openshift-online/rosa-trusted-actions/internal/awsapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
	"github.com/openshift-online/rosa-trusted-actions/internal/catalog"
	"github.com/openshift-online/rosa-trusted-actions/internal/config"
	"github.com/openshift-online/rosa-trusted-actions/internal/executor"
	"github.com/openshift-online/rosa-trusted-actions/internal/handlers"
	"github.com/openshift-online/rosa-trusted-actions/internal/metrics"
	"github.com/openshift-online/rosa-trusted-actions/internal/middleware"
	"github.com/openshift-online/rosa-trusted-actions/internal/ocm"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
	"github.com/openshift-online/rosa-trusted-actions/internal/worker"
)

var (
	version   = "dev"
	buildDate = "unknown"
	gitCommit = "unknown"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":     "healthy",
		"version":    version,
		"build_date": buildDate,
		"git_commit": gitCommit,
	})
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "rosa-trusted-actions-server",
		Short:         "ROSA Trusted Actions Server",
		Long:          "HTTP server for the ROSA Trusted Actions API",
		RunE:          runServer,
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	// Add server flags
	cmd.Flags().String("config-file", "", "path to the config file (YAML format)")
	cmd.Flags().String("listen-addr", ":8080", "listen address")
	cmd.Flags().String("log-level", "info", "log level (debug, info, warn, error)")
	cmd.Flags().Bool("log-json", false, "enable JSON logging")

	cmd.AddCommand(newBootstrapCmd())

	return cmd
}

func runServer(cmd *cobra.Command, args []string) error {
	// Get CLI flag values
	configFilePath, _ := cmd.Flags().GetString("config-file")

	// Load configuration from environment
	cfg, err := config.Load(configFilePath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	// Override with CLI flags
	if cmd.Flags().Changed("listen-addr") {
		listenAddr, _ := cmd.Flags().GetString("listen-addr")
		cfg.ListenAddr = listenAddr
	}
	if cmd.Flags().Changed("log-level") {
		logLevel, _ := cmd.Flags().GetString("log-level")
		cfg.LogLevel = logLevel
	}
	if cmd.Flags().Changed("log-json") {
		logJSON, _ := cmd.Flags().GetBool("log-json")
		cfg.LogJSON = logJSON
	}

	// Setup logging
	logger := setupLogging(cfg)

	// CloudWatch metrics are written to stdout in Embedded Metric Format and
	// extracted from the container's log stream. Emission is queued in-process,
	// so request handlers never wait on stdout. Closed at shutdown, after
	// everything that emits has stopped.
	emfLogger, err := metrics.NewEMFLogger(logger, metrics.EMFNamespace, cfg.MetricsEnvironment)
	if err != nil {
		return fmt.Errorf("create EMF metrics logger: %w", err)
	}

	// Initialize database. NewWithIAM gives the IAM-token path (no URL, no
	// password — ROSA_TA_DB_HOST et al.) precedence over the legacy
	// DATABASE_URL schemes during the expand phase.
	dataStore, err := store.NewWithIAM(cmd.Context(), cfg.DatabaseURL, store.IAMDBConfig{
		Host:        cfg.DBHost,
		Port:        cfg.DBPort,
		DBName:      cfg.DBName,
		User:        cfg.DBUser,
		Region:      cfg.AWSRegion,
		SSLMode:     cfg.DBSSLMode,
		SSLRootCert: cfg.DBSSLRootCert,
	}, store.PostgresConfig{
		MaxOpenConns:    cfg.DBMaxOpenConns,
		MaxIdleConns:    cfg.DBMaxIdleConns,
		ConnMaxLifetime: cfg.DBConnMaxLifetime,
	}, logger)
	if err != nil {
		logger.WithError(err).Fatal("Failed to initialize database")
	}
	defer func() {
		if err := dataStore.Close(); err != nil {
			logger.WithError(err).Error("Failed to close database")
		}
	}()

	// Setup auth middleware
	var authnMiddleware auth.JWTMiddleware
	var authzMiddleware auth.AuthorizationMiddleware

	// Declared out here because the execution pipeline below needs it too: the
	// backplane AWS provider resolves each request's cluster through OCM and
	// hands the same connection to backplane-cli's credential flow. It stays
	// nil when auth is disabled, which is also when that provider is not used.
	var ocmClient *ocm.Client
	var defaultOcmConfig *ocmconfig.Config // Only set when cfg.AuthPolicy == config.OcmConfigAuthPolicy, otherwise nil

	switch cfg.AuthPolicy {
	case config.EnabledAuthPolicy:
		fallthrough
	case config.OcmConfigAuthPolicy:
		authnMiddleware = auth.NewAuthMiddleware(logger)

		if len(cfg.Roles) == 0 {
			logger.Fatal("No roles configured — set the 'roles' key in the config file when auth is enabled")
		}
		for i, r := range cfg.Roles {
			if r.ID == "" || r.AMSResource == "" {
				logger.Fatalf("Role entry %d has empty id or amsResource", i)
			}
		}

		authnMiddleware = auth.NewAuthMiddleware(logger)

		appendIfNotEmpty := func(l []string, s string) []string {
			if s != "" {
				l = append(l, s)
			}
			return l
		}

		if cfg.AuthPolicy == config.EnabledAuthPolicy {
			ocmClient, err = ocm.NewClient(ocm.Config{
				BaseURL:      cfg.OCMBaseURL,
				ClientID:     cfg.OCMClientID,
				ClientSecret: cfg.OCMClientSecret,
				Tokens:       appendIfNotEmpty([]string{}, cfg.OCMToken),
				Scopes:       cfg.OCMScopes,
			})
		} else {
			defaultOcmConfig, err = ocmconfig.Load()
			if err == nil {
				ocmClient, err = ocm.NewClient(ocm.Config{
					BaseURL:      defaultOcmConfig.URL,
					ClientID:     defaultOcmConfig.ClientID,
					ClientSecret: defaultOcmConfig.ClientSecret,
					Tokens: appendIfNotEmpty(appendIfNotEmpty([]string{},
						defaultOcmConfig.AccessToken),
						defaultOcmConfig.RefreshToken,
					),
					Scopes: cfg.OCMScopes,
				})
			}
		}
		if err != nil {
			logger.WithError(err).Fatal("Failed to create OCM client")
		}
		defer func() {
			if err := ocmClient.Close(); err != nil {
				logger.WithError(err).Error("Failed to close OCM connection")
			}
		}()

		authzMiddleware = auth.NewRoleAuthzMiddleware(cfg.Roles, ocmClient.Authorization, logger)
	case config.DisabledAuthPolicy:
		logger.Warn("Auth disabled — using mock identity 'dev-user' with SREP role. Do not use in production.")
		authnMiddleware = auth.NewMockAuthMiddleware()
		authzMiddleware = auth.NewMockAuthzMiddleware(logger)

		// Safety guard: mock auth + real backplane is a dangerous misconfiguration.
		// An unauthenticated request would receive the hardcoded SREP role and reach
		// production cluster infrastructure via the backplane provider. Require an
		// explicit kubeconfig so the real backplane is never reached without auth.
		if cfg.Kubeconfig == "" {
			logger.Fatal("ROSA_TA_AUTH=disabled requires ROSA_TA_KUBECONFIG to be set; " +
				"running mock auth against the real backplane is not permitted")
		}

		// The same hazard by another route: the AWS SDK's default credential
		// chain picks up whatever ambient credentials the host or pod has, so
		// an unauthenticated request could read a real AWS account. Require an
		// endpoint override, which forces AWS traffic at a local emulator.
		if cfg.AWSEndpointURL == "" {
			logger.Fatal("ROSA_TA_AUTH=disabled requires ROSA_TA_AWS_ENDPOINT_URL to be set; " +
				"running mock auth against real AWS is not permitted")
		}
	default:
		logger.WithField("ROSA_TA_AUTH", cfg.AuthPolicy).Fatal("Unknown auth policy")
	}

	// -------------------------------------------------------------------------
	// Execution pipeline — authorization, audit, and cluster access used to
	// actually run a claimed action. Mirrors cmd/action-cli/main.go.
	//
	// audit.NewStoreLogger persists each executor audit record (per-action
	// authorization decision and outcome) to the execution_audit table AND emits
	// the structured "audit record" log line, so the record is both durable in
	// the database and still delivered to the CloudWatch -> Firehose -> S3 audit
	// trail. This is the per-action trail, distinct from the request-level
	// AuditEntry rows written by middleware.NewAuditLogger (GET /audit); both now
	// persist to the same store. Making execution fail-closed on an audit-write
	// failure is tracked separately (ROSAENG-78370 / T6).
	// -------------------------------------------------------------------------
	actionAuthorizer := authorization.New(logger, cfg.AllowedNamespaces, cfg.AllowedSecrets)
	actionAuditor := audit.NewStoreLogger(dataStore, logger)

	var bp backplane.ClientProvider
	if cfg.Kubeconfig != "" {
		bp = backplane.NewKubeconfigProvider(logger, cfg.Kubeconfig)
	} else {
		if u, err := url.Parse(cfg.BackplaneURL); err != nil || u.Scheme != "https" {
			logger.Fatalf("ROSA_TA_BACKPLANE_URL must use HTTPS: %s", cfg.BackplaneURL)
		}
		bpConnBuilder := sdk.NewConnectionBuilder()
		if len(cfg.OCMScopes) > 0 {
			bpConnBuilder = bpConnBuilder.Scopes(cfg.OCMScopes...)
		}

		switch cfg.AuthPolicy {
		case config.EnabledAuthPolicy:
			bpConnBuilder = bpConnBuilder.URL(cfg.OCMBaseURL).
				Client(cfg.BackplaneClientID, cfg.BackplaneClientSecret)
		case config.OcmConfigAuthPolicy:
			bpConnBuilder = bpConnBuilder.URL(defaultOcmConfig.URL).
				TokenURL(defaultOcmConfig.TokenURL).
				Client(defaultOcmConfig.ClientID, defaultOcmConfig.ClientSecret)
			if defaultOcmConfig.AccessToken != "" {
				bpConnBuilder = bpConnBuilder.Tokens(defaultOcmConfig.AccessToken)
			}
			if defaultOcmConfig.RefreshToken != "" {
				bpConnBuilder = bpConnBuilder.Tokens(defaultOcmConfig.RefreshToken)
			}
		case config.DisabledAuthPolicy:
			// Not reachable because ROSA_TA_AUTH=disabled requires ROSA_TA_KUBECONFIG to be set.
		}

		bpConn, err := bpConnBuilder.BuildContext(cmd.Context())
		if err != nil {
			logger.WithError(err).Fatal("Failed to create backplane OCM connection")
		}
		defer func() {
			if err := bpConn.Close(); err != nil {
				logger.WithError(err).Error("Failed to close backplane OCM connection")
			}
		}()
		bp, err = backplane.NewBackplaneProvider(logger, cfg.BackplaneURL, cfg.BackplaneProxyURL, func(ctx context.Context) (string, error) {
			accessToken, _, err := bpConn.TokensContext(ctx)
			return accessToken, err
		})
		if err != nil {
			logger.WithError(err).Fatal("Failed to create backplane provider")
		}
	}

	awsAuthorizer := authorization.NewAWS(logger, authorization.AWSPolicy{
		AllowedOperations: cfg.AWSAllowedOperations,
	})
	if len(cfg.AWSAllowedOperations) > 0 {
		// Logged because it is the one AWS policy decision that widens what the
		// server can do to a customer's infrastructure. A deployment that has
		// enabled writes should be able to see that it has, from the startup
		// log, without reading its own configuration back.
		logger.WithField("operations", cfg.AWSAllowedOperations).
			Warn("AWS write operations are enabled")
	}

	// The static AWS provider (selected below by the endpoint override)
	// returns the same region for every cluster, so a cluster-region
	// allowlist judged through it would decide every cluster alike — a
	// verdict about the emulator, not about the real clusters the backplane
	// still reaches when no kubeconfig is set.
	if len(cfg.AllowedClusterRegions) > 0 && cfg.AWSEndpointURL != "" && cfg.Kubeconfig == "" {
		logger.Fatal("ROSA_TA_ALLOWED_CLUSTER_REGIONS with ROSA_TA_AWS_ENDPOINT_URL requires " +
			"ROSA_TA_KUBECONFIG to be set; otherwise the allowlist can't tell clusters apart")
	}

	// Two ways to reach AWS, chosen the same way the Kubernetes path chooses
	// between a kubeconfig and the real backplane. An endpoint override can
	// only mean a local emulator, so it selects the single-account static
	// provider; anything else gets the backplane provider, which resolves each
	// request's cluster to that cluster's own AWS account.
	var awsProvider awsapi.ClientProvider
	if cfg.AWSEndpointURL != "" {
		logger.WithField("endpoint", cfg.AWSEndpointURL).
			Warn("Using the static AWS provider against an endpoint override — every cluster resolves to one account. Do not use in production.")
		awsProvider = awsapi.NewStaticProvider(logger, awsapi.StaticConfig{
			Region:          cfg.AWSRegion,
			AccessKeyID:     cfg.AWSAccessKeyID,
			SecretAccessKey: cfg.AWSSecretAccessKey,
			SessionToken:    cfg.AWSSessionToken,
			EndpointURL:     cfg.AWSEndpointURL,
		})
	} else {
		// Without OCM there is no cluster to resolve and no token to start the
		// assume-role chain from, so this cannot be built.
		//
		// Unreachable as the guards above stand: reaching here means no
		// endpoint override, and the disabled-auth branch already refuses
		// that, so auth is enabled and ocmClient was set. It is kept because
		// that invariant spans two distant branches — relaxing either one
		// would otherwise turn this into a nil dereference on the first AWS
		// request rather than a clear failure at startup.
		if ocmClient == nil {
			logger.Fatal("AWS access needs either ROSA_TA_AWS_ENDPOINT_URL (a local emulator) " +
				"or an OCM client, which requires ROSA_TA_AUTH to be enabled")
		}
		// Checked once here so a connection the credential flow could never use
		// stops the server at startup rather than failing every AWS request
		// once it is already serving. The result is deliberately discarded:
		// what the provider gets is the accessor, not this connection, so that
		// each credential fetch picks up a refreshed token instead of holding
		// the one that happened to exist at boot.
		if _, err := ocmClient.Connection(); err != nil {
			logger.WithError(err).Fatal("Failed to get the OCM connection required for AWS credentials")
		}

		awsProvider = awsapi.NewCloudCredentialsProvider(logger, awsapi.CloudCredentialsConfig{
			URL:              cfg.BackplaneURL,
			AssumeInitialARN: cfg.BackplaneAssumeInitialARN,
			ProxyURL:         cfg.BackplaneProxyURL,
			AWSProxyURL:      cfg.AWSProxyURL,
		}, ocmClient.Clusters, ocmClient.Connection)
	}

	if len(cfg.AllowedClusterRegions) > 0 {
		// Logged because an unset allowlist and a set one are the same server
		// from the outside until a request is denied. Which clusters a
		// deployment has been confined to should be readable from its startup
		// log, the same way enabled AWS writes are.
		logger.WithField("regions", cfg.AllowedClusterRegions).
			Info("Actions are confined to clusters in these regions")
	}

	// One scope per execution domain; the executor dispatches each action to
	// the scope that claims it. Every registered action must be claimed by one
	// of these — see TestScopes_CoverEveryRegisteredAction.
	//
	// awsProvider doubles as the cluster-region resolver the allowlist is
	// judged with (executor.ClusterRegionResolver): it already has a
	// DefaultRegion method, the same cache-backed OCM lookup AWS actions use
	// for their own region resolution, so the check costs no extra OCM call.
	actionCatalog := catalog.New()
	actionExecutor := executor.New(logger, actionAuditor, cfg.AllowedClusterRegions, awsProvider,
		executor.NewKubeScope(actionAuthorizer, bp, actionCatalog),
		executor.NewAWSScope(awsAuthorizer, awsProvider),
	)

	// -------------------------------------------------------------------------
	// Worker pool — dequeues pending executions and runs them in the
	// background, off the HTTP request path.
	// -------------------------------------------------------------------------
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	workerPool := worker.New(dataStore, logger, worker.NewExecutorRunner(logger, actionExecutor, cfg.WorkerExecutionTimeout), cfg.WorkerConcurrency, cfg.WorkerPollInterval)
	workerPool.Start(workerCtx)

	// Execution counts are read from the database in the background and
	// emitted as EMF metrics, off the request path.
	executionMetrics := metrics.NewExecutionQueueMetricRunner(dataStore, emfLogger, logger, metrics.DefaultExecutionMetricsPollInterval)
	executionMetrics.Start(workerCtx)

	// Create handler implementation
	apiHandler := handlers.NewAPIHandler(logger, actionCatalog, dataStore, workerPool)

	// -------------------------------------------------------------------------
	// Handler and router
	// -------------------------------------------------------------------------
	actionAuthz := auth.NewActionAuthzMiddleware(apiHandler.ActionCatalog, logger)

	router := chi.NewRouter()

	// Global middleware
	router.Use(middleware.NewLogger(logger))
	router.Use(middleware.RequestID)
	router.Use(middleware.Recoverer(logger))
	router.Use(chimiddleware.RealIP)
	router.Use(chimiddleware.Timeout(60 * time.Second))

	// CORS configuration
	router.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-Amz-Date", "X-Amz-Security-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Health check endpoint (no auth required)
	router.Get("/health", healthHandler)

	// API routes — authn and authz applied as chi middleware so the entire
	// sub-tree is protected. HandlerWithOptions registers directly on r via
	// BaseRouter to avoid an infinite routing loop from r.Mount("/", r).
	//
	router.Route("/api/v0/trusted-actions", func(r chi.Router) {
		r.Use(authnMiddleware.AuthenticateAccountJWT)
		r.Use(middleware.NewAuditLogger(dataStore, logger))
		// Ahead of both authorization middlewares, so denied requests and the
		// time spent authorizing are counted as well.
		r.Use(metrics.ActionMiddleware(emfLogger, func(name string) bool {
			_, ok := apiHandler.ActionCatalog.GetAction(name)
			return ok
		}))
		r.Use(authzMiddleware.AuthorizeAPI)
		openapi.HandlerWithOptions(apiHandler, openapi.ChiServerOptions{
			BaseRouter: r,
			Middlewares: []openapi.MiddlewareFunc{
				actionAuthz.CheckActionAccess,
			},
		})
	})

	// -------------------------------------------------------------------------
	// JWKS wrapper — only applied when real auth is enabled.
	// The OCM SDK handler validates JWT signatures against the JWKS endpoint and
	// stores the verified token in context; auth.Middleware then extracts claims.
	// Skipping this in mock mode avoids a network call and a Fatal at startup.
	// -------------------------------------------------------------------------
	var mainHandler http.Handler = router

	if cfg.AuthPolicy != config.DisabledAuthPolicy {
		authnLogger, err := sdk.NewStdLoggerBuilder().
			Debug(logger.Level >= logrus.DebugLevel).
			Build()
		if err != nil {
			logger.WithError(err).Fatal("Failed to create OCM authentication logger")
		}

		builder := authentication.NewHandler().
			Logger(authnLogger).
			KeysURL(cfg.JWKCertURL).
			Public("^/health$").
			Next(mainHandler)

		if cfg.JWKCertFile != "" {
			builder = builder.KeysFile(cfg.JWKCertFile)
		}

		mainHandler, err = builder.Build()
		if err != nil {
			logger.WithError(err).Fatal("Failed to build OCM authentication handler")
		}
	}

	// -------------------------------------------------------------------------
	// HTTP server
	// -------------------------------------------------------------------------
	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: mainHandler,
		// Security settings
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 1 << 20, // 1 MB
	}

	go func() {
		logger.WithField("addr", cfg.ListenAddr).Info("Starting server")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.WithError(err).Fatal("Failed to start server")
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("Shutting down server...")

	cancelWorkers()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Drains queued metrics within whatever remains of the shutdown budget.
	closeMetrics := func() {
		if err := emfLogger.Close(ctx); err != nil {
			logger.WithError(err).Warn("EMF metrics were not fully written before the shutdown deadline")
		}
	}

	if err := srv.Shutdown(ctx); err != nil {
		logger.WithError(err).Error("Server forced to shutdown")
		closeMetrics()
		return err
	}

	workersDone := make(chan struct{})
	go func() {
		workerPool.Wait()
		executionMetrics.Wait()
		close(workersDone)
	}()
	select {
	case <-workersDone:
	case <-ctx.Done():
		logger.Warn("Timed out waiting for worker pool and metrics runner to stop")
	}

	closeMetrics()

	logger.Info("Server stopped")
	return nil
}

func setupLogging(cfg *config.Config) *logrus.Logger {
	logger := logrus.New()

	// Set log level
	level, err := logrus.ParseLevel(cfg.LogLevel)
	if err != nil {
		level = logrus.InfoLevel
	}
	logger.SetLevel(level)

	// Set JSON format if requested
	if cfg.LogJSON {
		logger.SetFormatter(&logrus.JSONFormatter{
			TimestampFormat: time.RFC3339,
		})
	} else {
		logger.SetFormatter(&logrus.TextFormatter{
			FullTimestamp:   true,
			TimestampFormat: time.RFC3339,
		})
	}

	return logger
}
