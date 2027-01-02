package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/spf13/cobra"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/notification"
	"github.com/tyemirov/tauth/internal/oauthserver"
	"github.com/tyemirov/tauth/internal/tenants"
	"go.uber.org/zap"
)

var serveHTTP = func(server *http.Server) error {
	return server.ListenAndServe()
}

var buildGoogleTokenValidator = func(ctx context.Context) (authkit.GoogleTokenValidator, error) {
	return authkit.NewGoogleTokenValidator(ctx)
}

var buildClientMetadataResolver = func(policy appconfig.ClientMetadataPolicy) oauthserver.MetadataClientResolver {
	return oauthserver.NewClientMetadataResolver(policy)
}

var executeRootCommand = func() error {
	return newRootCommand().Execute()
}

var exitProcess = os.Exit

func main() {
	if err := executeRootCommand(); err != nil {
		exitProcess(1)
	}
}

func newRootCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:     "tauth",
		Short:   "Auth service with Google Sign-In verification, JWT sessions, and rotating refresh tokens",
		PreRunE: prepareServerConfig,
		RunE:    runServer,
	}

	rootCmd.PersistentFlags().String("config", "config.yaml", "Path to application config file (overridden by TAUTH_CONFIG_FILE env)")
	rootCmd.AddCommand(newPreflightCommand())
	rootCmd.AddCommand(newDoctorCommand())
	rootCmd.AddCommand(newValidateServiceConfigCommand())
	rootCmd.AddCommand(newConsoleBootstrapCommand())
	rootCmd.AddCommand(newConsoleGoogleClientReplaceCommand())
	rootCmd.AddCommand(newTenantKeyReplaceCommand())

	return rootCmd
}

const (
	sessionCookieName   = "app_session"
	refreshCookieName   = "app_refresh"
	defaultTenantID     = "default"
	defaultAppJWTIssuer = appconfig.DefaultJWTIssuer
	defaultCookieDomain = ""
	tenantHeaderName    = "X-TAuth-Tenant"
	healthEndpointPath  = "/healthz"

	configCodeMissingConfigFile       = appconfig.ErrorCodeMissingConfigFile
	configCodeInvalidConfigFile       = appconfig.ErrorCodeInvalidConfigFile
	configCodeInvalidCORSOrigin       = appconfig.ErrorCodeInvalidCORSOrigin
	configCodeCORSOriginNotAllowed    = appconfig.ErrorCodeCORSOriginNotAllowed
	configCodeUninitializedServerConf = "config.uninitialized_server_config"
	configCodeGoogleValidatorInit     = "config.google_validator_init"
)

type contextKey string

const appConfigContextKey contextKey = "appConfig"

func prepareServerConfig(command *cobra.Command, arguments []string) error {
	configPath, err := resolveConfigPath(command)
	if err != nil {
		return err
	}
	appConfig, loadErr := appconfig.LoadConfig(configPath)
	if loadErr != nil {
		return loadErr
	}
	existingContext := command.Context()
	if existingContext == nil {
		existingContext = context.Background()
	}
	command.SetContext(context.WithValue(existingContext, appConfigContextKey, appConfig))
	return nil
}

func resolveConfigPath(command *cobra.Command) (string, error) {
	configPath, err := readConfigFlag(command)
	if err != nil {
		return "", err
	}
	if envPath := strings.TrimSpace(os.Getenv("TAUTH_CONFIG_FILE")); envPath != "" {
		configPath = envPath
	}
	return configPath, nil
}

func readConfigFlag(command *cobra.Command) (string, error) {
	if command.Flags().Lookup("config") != nil {
		return command.Flags().GetString("config")
	}
	if command.PersistentFlags().Lookup("config") != nil {
		return command.PersistentFlags().GetString("config")
	}
	if command.InheritedFlags().Lookup("config") != nil {
		return command.InheritedFlags().GetString("config")
	}
	return "", fmt.Errorf("%s: config flag not defined", configCodeMissingConfigFile)
}

func configError(code, message string) error {
	return fmt.Errorf("%s: %s", code, message)
}

var lookupManagementTXT = net.DefaultResolver.LookupTXT

func runServer(command *cobra.Command, arguments []string) error {
	logger, loggerErr := zap.NewProduction()
	if loggerErr != nil {
		return loggerErr
	}
	defer func() { _ = logger.Sync() }()

	commandContext := command.Context()
	if commandContext == nil {
		commandContext = context.Background()
	}
	shutdownContext, stopShutdownContext := signal.NotifyContext(commandContext, syscall.SIGINT, syscall.SIGTERM)
	defer stopShutdownContext()

	contextValue := commandContext.Value(appConfigContextKey)
	appConfig, ok := contextValue.(*appconfig.ApplicationConfig)
	if !ok || appConfig == nil {
		return configError(configCodeUninitializedServerConf, "server configuration not prepared; PreRunE must execute before RunE")
	}

	listenAddr := appConfig.Server.ListenAddr
	databaseURL := strings.TrimSpace(appConfig.Server.DatabaseURL)

	if err := databasemigration.Migrate(shutdownContext, databaseURL); err != nil {
		return err
	}
	managementStore, err := controlplane.Open(shutdownContext, databaseURL, appConfig.Server.TenantEncryptionKey)
	if err != nil {
		return err
	}
	defer managementStore.Close()
	consoleTenant, err := managementStore.Console(shutdownContext)
	if err != nil {
		return err
	}
	tenantConfig, loadErr := managementStore.RuntimeTenants(shutdownContext)
	if loadErr != nil {
		return loadErr
	}

	var userStore authkit.UserStore
	var refreshStore authkit.RefreshTokenStore
	var passwordCredentialStore authkit.PasswordCredentialStore

	persistentStore, storeErr := authkit.NewDatabaseRefreshTokenStore(shutdownContext, databaseURL)
	if storeErr != nil {
		return storeErr
	}
	refreshStore = persistentStore
	logger.Info("using persistent refresh token store", zap.String("driver", persistentStore.Driver()))
	persistentUserStore, userStoreErr := authkit.NewDatabaseUserStore(shutdownContext, databaseURL)
	if userStoreErr != nil {
		return userStoreErr
	}
	userStore = persistentUserStore
	passwordCredentialStore = persistentUserStore
	logger.Info("using persistent user store", zap.String("driver", persistentUserStore.Driver()))

	if oauthConfigErr := appconfig.ValidateOAuthActivation(appConfig.OAuthServer(), tenantConfig); oauthConfigErr != nil {
		return oauthConfigErr
	}
	if corsErr := appconfig.ValidateCORSAllowlist(appConfig.Server, tenantConfig); corsErr != nil {
		return corsErr
	}
	persistentNonceStore, nonceStoreErr := authkit.NewDatabaseNonceStore(shutdownContext, databaseURL, 5*time.Minute)
	if nonceStoreErr != nil {
		return nonceStoreErr
	}
	persistentOAuthStore, oauthStoreErr := oauthserver.NewDatabaseStore(shutdownContext, databaseURL)
	if oauthStoreErr != nil {
		return oauthStoreErr
	}
	githubTransactions, storeErr := authkit.NewDatabaseGitHubTransactionStore(shutdownContext, databaseURL)
	if storeErr != nil {
		return storeErr
	}
	cleanupTicker := time.NewTicker(transientCleanupInterval)
	stopCleanup, cleanupErr := startTransientCleanup(shutdownContext, []namedTransientStore{
		{"accounts", persistentUserStore},
		{"nonces", persistentNonceStore},
		{"application_refresh", persistentStore},
		{"github_transactions", githubTransactions},
		{"oauth", persistentOAuthStore},
	}, time.Now, cleanupTicker.C, func(err error) {
		logger.Error("transient record cleanup failed", zap.Error(err))
	})
	if cleanupErr != nil {
		cleanupTicker.Stop()
		return cleanupErr
	}
	defer func() {
		stopCleanup()
		cleanupTicker.Stop()
	}()
	if passwordSeedErr := seedPasswordUsers(shutdownContext, tenantConfig, userStore, passwordCredentialStore); passwordSeedErr != nil {
		return passwordSeedErr
	}
	persistentUserStore.SetProviderGrantCipher(managementStore)
	appleRevoker := authkit.NewAppleAccountRevoker(persistentUserStore, func(ctx context.Context, id string) (authkit.AppleOAuthConfig, error) {
		config, err := managementStore.RuntimeTenants(ctx)
		if err != nil {
			return authkit.AppleOAuthConfig{}, err
		}
		tenant, ok := config.TenantByID(tenants.TenantID(id))
		if !ok {
			return authkit.AppleOAuthConfig{}, fmt.Errorf("account.erasure.tenant_not_active")
		}
		return authkit.AppleOAuthConfigFromSettings(tenant.AppleOAuth()), nil
	}, nil)
	erasures, erasureErr := authkit.NewAccountErasureCoordinator(persistentUserStore, userStore, refreshStore, persistentOAuthStore, appleRevoker)
	if erasureErr != nil {
		return erasureErr
	}
	if err := erasures.Resume(shutdownContext); err != nil {
		logger.Error("account erasure recovery blocked", zap.Error(err))
	}
	go erasures.Run(shutdownContext, func(err error) { logger.Error("account erasure recovery blocked", zap.Error(err)) })
	if err := authkit.ResumeAccountDisablements(shutdownContext, persistentUserStore, refreshStore, persistentOAuthStore, time.Now().UTC().Unix()); err != nil {
		return err
	}
	if err := managementStore.ResumeSuspensions(shutdownContext); err != nil {
		return err
	}

	validator, validatorErr := buildGoogleTokenValidator(shutdownContext)
	if validatorErr != nil {
		return fmt.Errorf("%s: %w", configCodeGoogleValidatorInit, validatorErr)
	}
	authkit.ProvideGoogleTokenValidator(validator)
	defer authkit.ProvideGoogleTokenValidator(nil)

	clock := authkit.NewSystemClock()
	authkit.ProvideClock(clock)
	defer authkit.ProvideClock(nil)

	authkit.ProvideLogger(logger)
	defer authkit.ProvideLogger(nil)

	metricsRecorder := authkit.NewCounterMetrics()
	authkit.ProvideMetrics(metricsRecorder)
	defer authkit.ProvideMetrics(nil)

	publisher := &runtimePublisher{}
	deps := &runtimeDependencies{serviceContext: shutdownContext, config: appConfig, logger: logger, users: persistentUserStore, refresh: refreshStore, passwords: passwordCredentialStore, nonce: persistentNonceStore, oauth: persistentOAuthStore, github: githubTransactions, provider: appleRevoker, store: managementStore, console: consoleTenant}
	builder := func(ctx context.Context, config tenants.Config) (controlplane.PreparedRuntime, error) {
		snapshot, err := deps.build(ctx, config)
		if err != nil {
			return nil, err
		}
		return &preparedSnapshot{publisher: publisher, snapshot: snapshot}, nil
	}
	deps.management = controlplane.NewManagement(managementStore, builder, lookupManagementTXT, controlplane.NewIntegration(validator, persistentUserStore, controlplane.NewSetupChecker(persistentNonceStore, managementSetupNetwork())), managementNow)
	deps.management.SetEmailKeySetupURL(appConfig.EmailDelivery.KeySetupURL)
	if invitations, ok := passwordCredentialStore.(authkit.PasswordInvitationStore); ok {
		mailLogger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		deps.management.SetInvitations(invitations, func(ctx context.Context, delivery tenants.FileEmailDelivery, request authkit.EmailChallengeRequest, tenantName string) (authkit.PasswordInvitationDeliveryStatus, string) {
			return notification.SendPasswordInvitation(ctx, mailLogger, pinguinTenantConfig(request.TenantID, delivery.APIKey, appConfig.EmailDelivery), request, tenantName)
		})
		deps.management.SetInvitationStatusLookup(func(ctx context.Context, delivery tenants.FileEmailDelivery, tenantID, notificationID string) authkit.PasswordInvitationDeliveryStatus {
			return notification.PasswordInvitationStatus(ctx, mailLogger, pinguinTenantConfig(tenantID, delivery.APIKey, appConfig.EmailDelivery), notificationID)
		})
	}
	initial, err := builder(shutdownContext, tenantConfig)
	if err != nil {
		return err
	}
	initial.Publish()
	defer publisher.Close()

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           publisher,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownOnce := sync.Once{}
	shutdownServer := func() {
		shutdownOnce.Do(func() {
			graceCtx, graceCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer graceCancel()
			if err := server.Shutdown(graceCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("server shutdown error", zap.Error(err))
			}
		})
	}

	go func() {
		<-shutdownContext.Done()
		shutdownServer()
	}()

	logger.Info("listening", zap.String("addr", listenAddr))
	if err := serveHTTP(server); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen error: %w", err)
	}
	shutdownServer()
	return nil
}

// buildPinguinTenantConfigs sends every tenant's email through the operator's Pingwin service
// with the tenant's own API key.
func buildPinguinTenantConfigs(tenantConfig tenants.Config, service appconfig.EmailDeliverySettings) []notification.PinguinTenantConfig {
	configuredTenants := tenantConfig.Tenants()
	pinguinConfigs := make([]notification.PinguinTenantConfig, 0, len(configuredTenants))
	for _, tenant := range configuredTenants {
		emailDelivery := tenant.AccountManagement().EmailDelivery()
		if !emailDelivery.Enabled() {
			continue
		}
		pinguinConfigs = append(pinguinConfigs, pinguinTenantConfig(string(tenant.ID()), emailDelivery.APIKey(), service))
	}
	return pinguinConfigs
}

func pinguinTenantConfig(tenantID, apiKey string, service appconfig.EmailDeliverySettings) notification.PinguinTenantConfig {
	return notification.PinguinTenantConfig{
		TenantID:                 tenantID,
		ServerAddress:            service.ServerAddress,
		APIKey:                   apiKey,
		ConnectionTimeoutSeconds: service.ConnectionTimeoutSeconds,
		OperationTimeoutSeconds:  service.OperationTimeoutSeconds,
	}
}

// oauthBrowserEndpointPaths returns the shared pages and the authorization endpoint of each OAuth tenant.
func oauthBrowserEndpointPaths(config appconfig.OAuthServerConfig, tenantConfig tenants.Config) map[string]struct{} {
	endpoints := []string{config.LoginEndpoint(), config.ConsentEndpoint()}
	for _, tenant := range tenantConfig.Tenants() {
		if tenant.OAuthAuthorization().Enabled() {
			endpoints = append(endpoints, config.TenantIssuer(string(tenant.ID())).AuthorizationEndpoint())
		}
	}
	paths := make(map[string]struct{}, len(endpoints))
	for _, endpoint := range endpoints {
		parsed, parseErr := url.Parse(endpoint)
		if parseErr == nil && parsed.EscapedPath() != "" {
			paths[parsed.EscapedPath()] = struct{}{}
		}
	}
	return paths
}

func corsMiddlewareExceptPaths(corsMiddleware gin.HandlerFunc, excludedPaths map[string]struct{}) gin.HandlerFunc {
	return func(contextGin *gin.Context) {
		if _, excluded := excludedPaths[contextGin.Request.URL.EscapedPath()]; excluded {
			contextGin.Next()
			return
		}
		corsMiddleware(contextGin)
	}
}

func seedPasswordUsers(ctx context.Context, tenantConfig tenants.Config, userStore authkit.UserStore, passwordCredentialStore authkit.PasswordCredentialStore) error {
	if userStore == nil || passwordCredentialStore == nil {
		return nil
	}
	for _, tenant := range tenantConfig.Tenants() {
		tenantID := string(tenant.ID())
		configuredUsers := tenant.PasswordUsers()
		configuredEmails := make([]string, 0, len(configuredUsers))
		for _, passwordUser := range configuredUsers {
			configuredEmails = append(configuredEmails, passwordUser.Email())
			credentialErr := passwordCredentialStore.UpsertPasswordCredential(ctx, tenantID, authkit.PasswordCredentialSeed{
				UserEmail:    passwordUser.Email(),
				DisplayName:  passwordUser.DisplayName(),
				AvatarURL:    passwordUser.AvatarURL(),
				PasswordHash: passwordUser.PasswordHash(),
			})
			// Configuration cannot overwrite an inactive account's credentials or profile.
			if errors.Is(credentialErr, authkit.ErrAccountNotActive) {
				continue
			}
			if credentialErr != nil {
				return fmt.Errorf("password_auth.seed_credential tenant=%s user=%s: %w", tenantID, passwordUser.Email(), credentialErr)
			}
			accounts := passwordCredentialStore.(authkit.AccountManagementStore)
			profile, profileErr := accounts.EnsurePasswordAccount(ctx, tenantID, passwordUser.Email())
			if profileErr == nil {
				_, _, profileErr = userStore.UpsertAccountUser(ctx, tenantID, profile.AccountID, profile.UserEmail, profile.DisplayName, profile.AvatarURL)
			}
			if profileErr != nil {
				return fmt.Errorf("password_auth.seed_profile tenant=%s user=%s: %w", tenantID, passwordUser.Email(), profileErr)
			}
		}
		reconcileErr := passwordCredentialStore.ReconcilePasswordCredentials(ctx, tenantID, configuredEmails)
		if reconcileErr != nil {
			return fmt.Errorf("password_auth.reconcile_credentials tenant=%s: %w", tenantID, reconcileErr)
		}
	}
	return nil
}

func originGateMiddleware(config tenants.Config, allowHeaderOverride bool) gin.HandlerFunc {
	return func(context *gin.Context) {
		if appleOAuthBypassPath(context.Request) {
			context.Next()
			return
		}
		if !originAllowed(context.Request, config, allowHeaderOverride) {
			context.AbortWithStatus(http.StatusForbidden)
			return
		}
		context.Next()
	}
}

func tenantMiddleware(resolver *tenants.Resolver, rejectionStatus int) gin.HandlerFunc {
	delegate := tenants.TenantMiddleware(resolver, rejectionStatus)
	return func(context *gin.Context) {
		if appleOAuthBypassPath(context.Request) {
			context.Next()
			return
		}
		delegate(context)
	}
}

func appleOAuthBypassPath(request *http.Request) bool {
	if request == nil || request.URL == nil {
		return false
	}
	if request.URL.Path == authkit.AppleCallbackPath || request.URL.Path == authkit.AppleNotificationPath {
		return true
	}
	return request.URL.Path == "/auth/apple/start" && strings.TrimSpace(request.Header.Get("Origin")) == ""
}

func originAllowed(request *http.Request, config tenants.Config, allowHeaderOverride bool) bool {
	origin := strings.TrimSpace(request.Header.Get("Origin"))
	if origin == "" {
		if !allowHeaderOverride {
			return false
		}
		return headerOverrideAllowed(request, config)
	}
	if _, ok := config.OriginOwner(origin); !ok {
		return false
	}
	if !allowHeaderOverride && config.OriginIsAmbiguous(origin) {
		return false
	}
	return true
}

func headerOverrideAllowed(request *http.Request, config tenants.Config) bool {
	override := strings.TrimSpace(request.Header.Get(tenantHeaderName))
	if override == "" {
		return false
	}
	if strings.Contains(override, "://") {
		if config.OriginIsAmbiguous(override) {
			return false
		}
		_, ok := config.OriginOwner(override)
		return ok
	}
	_, ok := config.TenantByID(tenants.TenantID(override))
	return ok
}

func zapLoggerMiddleware(logger *zap.Logger) gin.HandlerFunc {
	return func(contextGin *gin.Context) {
		startTime := time.Now()
		contextGin.Next()
		duration := time.Since(startTime)
		logger.Info("http",
			zap.String("method", contextGin.Request.Method),
			zap.String("path", contextGin.Request.URL.Path),
			zap.Int("status", contextGin.Writer.Status()),
			zap.String("ip", contextGin.ClientIP()),
			zap.Duration("elapsed", duration),
		)
	}
}

var managementSetupNetwork = controlplane.DefaultSetupNetwork
var managementNow = time.Now
