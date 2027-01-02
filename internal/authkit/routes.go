package authkit

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/web"
	sessionvalidator "github.com/tyemirov/tauth/pkg/sessionvalidator"
	"go.uber.org/zap"
	"google.golang.org/api/idtoken"
)

type GoogleTokenValidator interface {
	Validate(ctx context.Context, idToken string, audience string) (*idtoken.Payload, error)
}

var newGoogleTokenValidator = func(ctx context.Context) (GoogleTokenValidator, error) {
	return idtoken.NewValidator(ctx)
}

// NewGoogleTokenValidator exposes the default validator constructor.
func NewGoogleTokenValidator(ctx context.Context) (GoogleTokenValidator, error) {
	return newGoogleTokenValidator(ctx)
}

var configuredGoogleValidator GoogleTokenValidator
var configuredClock Clock
var configuredLogger *zap.Logger
var configuredMetrics MetricsRecorder

var validatorCache struct {
	sync.RWMutex
	value GoogleTokenValidator
}

var errMissingTenantContext = errors.New("auth.tenant.missing_context")
var errInvalidGoogleIssuer = errors.New("auth.login.invalid_issuer")
var errGoogleLoginMintJWT = errors.New("auth.login.mint_jwt")
var errGoogleLoginIssueRefresh = errors.New("auth.login.issue_refresh")

// ProvideGoogleTokenValidator injects a singleton validator for auth routes.
func ProvideGoogleTokenValidator(validator GoogleTokenValidator) {
	configuredGoogleValidator = validator
	validatorCache.Lock()
	validatorCache.value = nil
	validatorCache.Unlock()
}

// ProvideClock injects the clock used for minting tokens and expirations.
func ProvideClock(clock Clock) {
	configuredClock = clock
}

// ProvideLogger sets the logger used for auth route instrumentation.
func ProvideLogger(logger *zap.Logger) {
	configuredLogger = logger
}

// ProvideMetrics sets the metrics recorder used for auth route counters.
func ProvideMetrics(recorder MetricsRecorder) {
	configuredMetrics = recorder
}

func resolveGoogleValidator(ctx context.Context) (GoogleTokenValidator, error) {
	if configuredGoogleValidator != nil {
		return configuredGoogleValidator, nil
	}

	validatorCache.RLock()
	cached := validatorCache.value
	validatorCache.RUnlock()
	if cached != nil {
		return cached, nil
	}

	validatorCache.Lock()
	defer validatorCache.Unlock()
	if validatorCache.value != nil {
		return validatorCache.value, nil
	}

	validator, err := newGoogleTokenValidator(ctx)
	if err != nil {
		return nil, err
	}
	validatorCache.value = validator
	return validator, nil
}

const (
	metricAuthLoginSuccess                 = "auth.login.success"
	metricAuthLoginFailure                 = "auth.login.failure"
	metricAuthRefreshSuccess               = "auth.refresh.success"
	metricAuthRefreshFailure               = "auth.refresh.failure"
	metricAuthLogoutSuccess                = "auth.logout.success"
	errorUserNotAllowed                    = "user_not_allowed"
	errorGoogleLoginNotConfigured          = "google_login_not_configured"
	errorNativeGoogleLoginNotConfigured    = "native_google_login_not_configured"
	errorNativeGooglePlatformNotConfigured = "native_google_platform_not_configured"
	errorNativeGoogleRedirectURIInvalid    = "invalid_redirect_uri"
	errorAppleLoginNotConfigured           = "apple_login_not_configured"
	errorNativeAppleLoginNotConfigured     = "native_apple_login_not_configured"
	errorAppleCallbackInvalid              = "invalid_apple_callback"
	errorAppleStateInvalid                 = "invalid_state"
	errorAppleReturnToInvalid              = "invalid_return_to"
	errorAppleTokenInvalid                 = "invalid_apple_token"
	errorPasswordAuthNotConfigured         = "password_auth_not_configured"
	errorPasswordCredentialInvalid         = "invalid_credentials"
	errorAccountManagementNotConfigured    = "account_management_not_configured"
	errorTransientCapacity                 = "transient_capacity"
	errorNonceTemporarilyUnavailable       = "nonce_temporarily_unavailable"
	errorPasswordSignupNotConfigured       = "password_signup_not_configured"
	errorEmailChallengeDeliveryFailed      = "email_challenge_delivery_failed"
	errorEmailVerificationDeliveryMissing  = "email_verification_delivery_not_configured"
	errorAccountExists                     = "account_exists"
	errorAccountChallengeInvalid           = "invalid_challenge"
	errorAccountNotActive                  = "account_not_active"
	errorAccountDisabled                   = "account_disabled"
	errorAccountLastIdentity               = "last_identity"
	googleIssuerHTTPS                      = "https://accounts.google.com"
	googleIssuerLegacy                     = "accounts.google.com"
	googleAuthorizationEndpoint            = "https://accounts.google.com/o/oauth2/v2/auth"
	googleTokenEndpoint                    = "https://oauth2.googleapis.com/token"
	googleOAuthResponseTypeCode            = "code"
	googleCodeChallengeMethodS256          = "S256"
	nativeGoogleDefaultPlatform            = "desktop"
	nativeApplePlatform                    = "ios"
)

var googleNativeScopes = []string{"openid", "email", "profile"}
var nativeAppleRequestedScopes = []string{"email", "full_name"}

type googleLoginInbound struct {
	GoogleIDToken string `json:"google_id_token"`
	NonceToken    string `json:"nonce_token"`
	Platform      string `json:"platform"`
	RedirectURI   string `json:"redirect_uri"`
}

type nativeAppleLoginInbound struct {
	AppleIDToken      string                      `json:"apple_id_token"`
	AuthorizationCode string                      `json:"authorization_code"`
	NonceToken        string                      `json:"nonce_token"`
	FullName          *nativeAppleFullNameInbound `json:"full_name"`
}

type nativeAppleFullNameInbound struct {
	NamePrefix string `json:"name_prefix"`
	GivenName  string `json:"given_name"`
	MiddleName string `json:"middle_name"`
	FamilyName string `json:"family_name"`
	NameSuffix string `json:"name_suffix"`
	Nickname   string `json:"nickname"`
}

func (fullName *nativeAppleFullNameInbound) displayName() string {
	if fullName == nil {
		return ""
	}
	components := []string{
		strings.TrimSpace(fullName.NamePrefix),
		strings.TrimSpace(fullName.GivenName),
		strings.TrimSpace(fullName.MiddleName),
		strings.TrimSpace(fullName.FamilyName),
		strings.TrimSpace(fullName.NameSuffix),
	}
	populatedComponents := components[:0]
	for _, component := range components {
		if component != "" {
			populatedComponents = append(populatedComponents, component)
		}
	}
	if len(populatedComponents) != 0 {
		return strings.Join(populatedComponents, " ")
	}
	return strings.TrimSpace(fullName.Nickname)
}

type passwordLoginInbound struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type passwordSignupInbound struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	AvatarURL   string `json:"avatar_url"`
}

type challengeTokenInbound struct {
	Token string `json:"token"`
}

type passwordResetStartInbound struct {
	Email string `json:"email"`
}

type passwordResetCompleteInbound struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type passwordChangeInbound struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type accountUnlinkInbound struct {
	Provider   string `json:"provider"`
	ProviderID string `json:"provider_id"`
}

type authenticatedSessionProfile struct {
	applicationUserID string
	userEmail         string
	userDisplayName   string
	userAvatarURL     string
	userRoles         []string
}

type nativeGoogleAcquisitionFlow = tenants.NativeGoogleAcquisitionFlow

const (
	nativeGoogleAuthorizationCode     nativeGoogleAcquisitionFlow = tenants.NativeGoogleAuthorizationCode
	nativeGoogleCredentialManager     nativeGoogleAcquisitionFlow = tenants.NativeGoogleCredentialManager
	errorNativeGooglePlatformRequired                             = "native_google_platform_required"
)

type nativeGoogleConfigResponse struct {
	AcquisitionFlow               nativeGoogleAcquisitionFlow  `json:"acquisition_flow"`
	ClientID                      string                       `json:"client_id"`
	ClientIDs                     []string                     `json:"client_ids"`
	Platform                      string                       `json:"platform,omitempty"`
	RedirectURIs                  []string                     `json:"redirect_uris,omitempty"`
	Clients                       []nativeGoogleClientResponse `json:"clients"`
	AuthorizationEndpoint         string                       `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                 string                       `json:"token_endpoint,omitempty"`
	Scopes                        []string                     `json:"scopes"`
	ResponseType                  string                       `json:"response_type,omitempty"`
	NonceRequired                 bool                         `json:"nonce_required"`
	PKCERequired                  bool                         `json:"pkce_required,omitempty"`
	CodeChallengeMethodsSupported []string                     `json:"code_challenge_methods_supported,omitempty"`
}

type nativeGoogleClientResponse struct {
	AcquisitionFlow nativeGoogleAcquisitionFlow `json:"acquisition_flow"`
	Platform        string                      `json:"platform"`
	ClientID        string                      `json:"client_id"`
	RedirectURIs    []string                    `json:"redirect_uris,omitempty"`
}

type nativeAppleConfigResponse struct {
	ClientID        string   `json:"client_id"`
	ClientIDs       []string `json:"client_ids"`
	Platform        string   `json:"platform"`
	RequestedScopes []string `json:"requested_scopes"`
	NonceRequired   bool     `json:"nonce_required"`
}

type googleIdentity struct {
	Sub           string
	Email         string
	EmailVerified bool
	DisplayName   string
	AvatarURL     string
	Nonce         string
}

func recordMetric(event string) {
	if configuredMetrics == nil {
		return
	}
	configuredMetrics.Increment(event)
}

func logAuthWarning(code string, err error, fields ...zap.Field) {
	if configuredLogger == nil {
		return
	}
	logFields := append([]zap.Field{zap.String("code", code)}, fields...)
	if err != nil {
		logFields = append(logFields, zap.Error(err))
	}
	configuredLogger.Warn("auth", logFields...)
}

func logAuthError(code string, err error, fields ...zap.Field) {
	if configuredLogger == nil {
		return
	}
	logFields := append([]zap.Field{zap.String("code", code)}, fields...)
	if err != nil {
		logFields = append(logFields, zap.Error(err))
	}
	configuredLogger.Error("auth", logFields...)
}

// OAuthGrantRevoker revokes OAuth grants for one tenant and account.
type OAuthGrantRevoker interface {
	RevokeUser(ctx context.Context, tenantID string, userID string, nowUnix int64) error
}

// MountAuthRoutes registers /auth endpoints with explicit canonical account storage.
func MountAuthRoutes(router gin.IRouter, registry TenantRegistry, users UserStore, refreshTokens RefreshTokenStore, nonces NonceStore, accountStore AccountManagementStore, resetDispatcher *PasswordResetDispatcher) {
	mountAuthRoutes(router, registry, users, refreshTokens, nonces, accountStore, nil, resetDispatcher, nil, nil)
}

// MountAuthRoutesWithPassword registers /auth endpoints, including optional password login.
func MountAuthRoutesWithPassword(router gin.IRouter, registry TenantRegistry, users UserStore, refreshTokens RefreshTokenStore, nonces NonceStore, passwordCredentials PasswordCredentialStore, resetDispatcher *PasswordResetDispatcher, emailChallengeSender EmailChallengeSender, oauthGrants OAuthGrantRevoker, providers ...AccountProviderRevoker) {
	accountStore, _ := passwordCredentials.(AccountManagementStore)
	mountAuthRoutes(router, registry, users, refreshTokens, nonces, accountStore, passwordCredentials, resetDispatcher, emailChallengeSender, oauthGrants, providers...)
}

func mountAuthRoutes(router gin.IRouter, registry TenantRegistry, users UserStore, refreshTokens RefreshTokenStore, nonces NonceStore, accountStore AccountManagementStore, passwordCredentials PasswordCredentialStore, resetDispatcher *PasswordResetDispatcher, emailChallengeSender EmailChallengeSender, oauthGrants OAuthGrantRevoker, providers ...AccountProviderRevoker) {
	mountPasswordInvitationPreviews(router, registry, accountStore)
	router = router.Group("", RequireCredentialTransport(registry), boundedAuthBody)
	clock := configuredClock
	if clock == nil {
		clock = NewSystemClock()
	}
	mountAccountErasureRoutes(router, registry, users, accountStore, refreshTokens, oauthGrants, providers...)
	accounts, _ := accountStore.(*DatabaseUserStore)
	mountAppleNotifications(router, registry, accounts)
	if nonces == nil {
		nonces = NewMemoryNonceStoreWithTTLResolver(func(tenantID string) time.Duration {
			return registry.Config(tenantID).NonceTTL
		})
	}
	consoleActions := consoleProviderActions{registry: registry, accounts: accountStore, credentials: passwordCredentials, nonces: nonces, clock: clock}

	router.POST("/auth/nonce", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		token, issueErr := nonces.Issue(contextGin.Request.Context(), tenantID)
		if issueErr != nil {
			if errors.Is(issueErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.nonce.issue_failed", issueErr)
			if errors.Is(issueErr, errNonceTemporarilyUnavailable) {
				contextGin.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": errorNonceTemporarilyUnavailable})
				return
			}
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		contextGin.JSON(http.StatusOK, gin.H{"nonce": token})
	})

	router.GET("/auth/session", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		claims, validateSessionErr := validateSessionRequest(contextGin.Request, config)
		if validateSessionErr == nil {
			if strings.TrimSpace(claims.GetTenantID()) == tenantID {
				payload, activeErr := activeSessionPayloadForClaims(contextGin, config, accountStore, tenantID, claims)
				if activeErr != nil {
					if isInactiveAccountSessionError(activeErr) {
						clearCookie(contextGin, config, config.SessionCookieName, "/")
						clearCookie(contextGin, config, config.RefreshCookieName, "/auth")
						contextGin.Status(http.StatusNoContent)
						return
					}
					logAuthError("auth.session.account_state", activeErr)
					contextGin.AbortWithStatus(http.StatusInternalServerError)
					return
				}
				contextGin.JSON(http.StatusOK, payload)
				return
			}
			contextGin.Status(http.StatusNoContent)
			return
		}

		refreshCookieValues := refreshCookieCandidates(contextGin.Request, config.RefreshCookieName)
		if len(refreshCookieValues) == 0 {
			contextGin.Status(http.StatusNoContent)
			return
		}

		var applicationUserID string
		var currentTokenID string
		validationSucceeded := false
		for _, cookieValue := range refreshCookieValues {
			candidateUserID, candidateTokenID, _, validateErr := refreshTokens.Validate(contextGin.Request.Context(), tenantID, cookieValue)
			if validateErr == nil {
				applicationUserID = candidateUserID
				currentTokenID = candidateTokenID
				validationSucceeded = true
				break
			}
			if errors.Is(validateErr, ErrRefreshTokenRevoked) || isUnauthorizedRefreshTokenError(validateErr) {
				continue
			}
			logAuthError("auth.session.refresh_validate", validateErr, zap.Int("cookie_candidates", len(refreshCookieValues)))
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if !validationSucceeded {
			contextGin.Status(http.StatusNoContent)
			return
		}

		sessionProfile, profileErr := activeSessionProfileForUser(contextGin, users, config, accountStore, tenantID, applicationUserID)
		if profileErr != nil {
			if isInactiveAccountSessionError(profileErr) {
				clearCookie(contextGin, config, config.SessionCookieName, "/")
				clearCookie(contextGin, config, config.RefreshCookieName, "/auth")
				contextGin.Status(http.StatusNoContent)
				return
			}
			logAuthError("auth.session.profile", profileErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		sessionToken, sessionExpiresAt, mintErr := MintAppJWT(
			clock,
			tenantID,
			sessionProfile.applicationUserID,
			sessionProfile.userEmail,
			sessionProfile.userDisplayName,
			sessionProfile.userAvatarURL,
			sessionProfile.userRoles,
			config.AppJWTIssuer,
			config.AppJWTSigningKey,
			config.SessionTTL,
		)
		if mintErr != nil {
			logAuthError("auth.session.mint_jwt", mintErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		refreshDeadline := clock.Now().UTC().Add(config.RefreshTTL)
		_, newOpaque, issueErr := refreshTokens.Issue(contextGin.Request.Context(), tenantID, applicationUserID, refreshDeadline.Unix(), currentTokenID)
		if errors.Is(issueErr, ErrRefreshTokenRevoked) || isUnauthorizedRefreshTokenError(issueErr) {
			contextGin.AbortWithStatus(http.StatusNoContent)
			return
		}
		if errors.Is(issueErr, ErrTransientCapacity) {
			contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
			return
		}
		overlap := errors.Is(issueErr, ErrRefreshTokenOverlap)
		if !overlap && (issueErr != nil || strings.TrimSpace(newOpaque) == "") {
			logAuthError("auth.session.issue_refresh", issueErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		writeSessionCookie(contextGin, config, sessionToken, sessionExpiresAt)
		if !overlap {
			writeRefreshCookie(contextGin, config, newOpaque, refreshDeadline)
		}
		contextGin.JSON(http.StatusOK, sessionProfilePayload(
			sessionProfile.applicationUserID,
			sessionProfile.userEmail,
			sessionProfile.userDisplayName,
			sessionProfile.userAvatarURL,
			sessionProfile.userRoles,
			sessionExpiresAt,
		))
	})

	router.GET("/auth/google/native/config", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		platform := strings.TrimSpace(contextGin.Query("platform"))
		nativeClients := nativeGoogleClientsForPlatform(config, platform)
		if len(nativeClients) == 0 {
			errorCode := errorNativeGoogleLoginNotConfigured
			if platform != "" {
				errorCode = errorNativeGooglePlatformNotConfigured
			}
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorCode})
			return
		}
		flow := nativeClients[0].AcquisitionFlow
		for _, client := range nativeClients[1:] {
			if client.AcquisitionFlow != flow {
				contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorNativeGooglePlatformRequired})
				return
			}
		}
		clientIDs := nativeGoogleClientIDs(nativeClients)
		response := nativeGoogleConfigResponse{
			AcquisitionFlow: flow,
			ClientID:        clientIDs[0],
			ClientIDs:       clientIDs,
			Platform:        normalizeNativeGooglePlatform(platform),
			Clients:         nativeGoogleClientResponses(nativeClients),
			Scopes:          append([]string(nil), googleNativeScopes...),
			NonceRequired:   true,
		}
		if flow == nativeGoogleAuthorizationCode {
			response.RedirectURIs = nativeGoogleRedirectURIs(nativeClients)
			response.AuthorizationEndpoint = googleAuthorizationEndpoint
			response.TokenEndpoint = googleTokenEndpoint
			response.ResponseType = googleOAuthResponseTypeCode
			response.PKCERequired = true
			response.CodeChallengeMethodsSupported = []string{googleCodeChallengeMethodS256}
		}
		contextGin.JSON(http.StatusOK, response)
	})

	router.GET(NativeAppleConfigPath, func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		clientIDs := append([]string(nil), config.AppleOAuth.NativeClientIDs...)
		platform := strings.ToLower(strings.TrimSpace(contextGin.Query("platform")))
		if platform == "" {
			platform = nativeApplePlatform
		}
		android := platform == androidApplePlatform && len(config.AppleOAuth.AndroidRedirectURIs) > 0
		if !config.AppleOAuth.signInEnabled() || !android && (platform != nativeApplePlatform || len(clientIDs) == 0) {
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorNativeAppleLoginNotConfigured})
			return
		}
		contextGin.Header("Cache-Control", "no-store")
		if android {
			writeAndroidAppleConfig(contextGin, config)
			return
		}
		contextGin.JSON(http.StatusOK, nativeAppleConfigResponse{
			ClientID:        clientIDs[0],
			ClientIDs:       clientIDs,
			Platform:        nativeApplePlatform,
			RequestedScopes: append([]string(nil), nativeAppleRequestedScopes...),
			NonceRequired:   true,
		})
	})

	androidCodes := androidAppleCodes{accounts: accountStore, nonces: nonces, clock: clock}
	mountAndroidAppleSessions(router, registry, users, refreshTokens, androidCodes)

	router.GET(appleStartPath, func(contextGin *gin.Context) {
		loginPrivateHeaders(contextGin.Writer)
		query, queryErr := url.ParseQuery(contextGin.Request.URL.RawQuery)
		android, androidValid := parseAndroidAppleAuthorization(query)
		if queryErr != nil || !androidValid || !loginQueryValid(query, "tenant_id", "return_to", androidRedirectURIField, androidStateField, androidChallengeField, androidChallengeMethodField) ||
			query.Has("tenant_id") && strings.TrimSpace(query.Get("tenant_id")) == "" {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
		tenantID, resolved := resolveAppleStartTenantID(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.missing_tenant", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_tenant"})
			return
		}
		config := registry.Config(tenantID)
		if !config.AppleOAuth.signInEnabled() {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorAppleLoginNotConfigured})
			return
		}
		returnTo, returnToErr := validateAppleOAuthReturnTo(config, query.Get("return_to"))
		if returnToErr != nil || !loginTenantMatches(contextGin.Request, tenantID) ||
			query.Has("return_to") && (!strings.HasPrefix(returnTo, "https://") || !loginReturnToAllowed(returnTo, config.TenantOrigins) || !loginOriginMatches(contextGin.Request, loginURLOrigin(returnTo))) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.invalid_return_to", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorAppleReturnToInvalid})
			return
		}
		if android.requested() && !android.registered(config) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.invalid_redirect_uri", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorAndroidRedirectURIInvalid})
			return
		}
		if (returnTo != "" || android.requested()) && (!config.TransportPolicy.IsHTTPS(contextGin.Request) || loginURLOrigin(config.AppleOAuth.RedirectURI) != "https://"+contextGin.Request.Host) {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_callback_origin"})
			return
		}
		redirectURL, startErr := startAppleAuthorization(contextGin.Request.Context(), contextGin.Writer, nonces, clock, config, appleOAuthState{ReturnTo: returnTo, Android: android}, "")
		switch {
		case errors.Is(startErr, ErrTransientCapacity):
			contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
			return
		case errors.Is(startErr, errAppleOAuthStateSize):
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorAppleReturnToInvalid})
			return
		case startErr != nil:
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.login.apple.start", startErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		contextGin.Redirect(http.StatusFound, redirectURL)
	})

	handleAppleCallback := func(contextGin *gin.Context) {
		loginPrivateHeaders(contextGin.Writer)
		request := contextGin.Request
		invalid := func(status int, code string) {
			recordMetric(metricAuthLoginFailure)
			if !appleRedirect.recoverFailure(contextGin.Writer, request, registry, clock.Now(), request.Form.Get("state"), redirectInvalid) {
				contextGin.AbortWithStatusJSON(status, gin.H{"error": code})
			}
		}
		code, state, providerError, inboundOK := bindAppleCallbackInbound(contextGin)
		if !inboundOK {
			invalid(http.StatusBadRequest, errorAppleCallbackInvalid)
			return
		}
		config, statePayload, stateErr := validateAppleOAuthState(registry, state)
		if stateErr != nil {
			logAuthWarning("auth.login.apple.invalid_state", stateErr)
			invalid(http.StatusUnauthorized, errorAppleStateInvalid)
			return
		}
		consoleAuthorization := statePayload.Console
		android := statePayload.Android
		if consoleAuthorization.Purpose == "" && statePayload.ReturnTo == "" && !android.requested() && !statePayload.OAuthLogin && code == "" {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorAppleCallbackInvalid})
			return
		}
		cookies := request.CookiesNamed(appleBrowserCookie(state))
		if len(cookies) != 1 || subtle.ConstantTimeCompare([]byte(hashOpaque(cookies[0].Value)), []byte(statePayload.BrowserHash)) != 1 {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleStateInvalid})
			return
		}
		origin := ""
		if statePayload.ReturnTo != "" && consoleAuthorization.Purpose == "" {
			origin = appleRedirect.trustedOrigin(registry, request, cookies[0].Value, clock.Now())
			if origin == "" || origin != loginURLOrigin(statePayload.ReturnTo) {
				recordMetric(metricAuthLoginFailure)
				contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleStateInvalid})
				return
			}
		}
		if (android.requested() || statePayload.OAuthLogin) && !appleRedirect.callbackTrusted(config, request) {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleStateInvalid})
			return
		}
		oauthLoginURL := ""
		if statePayload.OAuthLogin {
			oauthLoginURL = appleOAuthLoginURL(cookies[0].Value)
		}
		appleRedirect.setCookie(contextGin.Writer, cookies[0].Name, "", -1)
		redirects := origin != "" || android.requested() || oauthLoginURL != ""
		redirectError := func(reason string) {
			if android.requested() {
				android.returnResult(contextGin, androidResultError, reason)
				return
			}
			if oauthLoginURL != "" {
				redirectOAuthLoginError(contextGin.Writer, request, oauthLoginURL, reason)
				return
			}
			redirectLoginError(contextGin.Writer, request, origin, reason)
		}
		fail := func(status int, code string) {
			if consoleAuthorization.Purpose != "" {
				redirectConsoleApple(contextGin, consoleAuthorization, consoleAppleFailed)
				return
			}
			if redirects {
				reason := redirectFailed
				switch code {
				case errorUserNotAllowed:
					reason = errorUserNotAllowed
				case "invalid_nonce":
					reason = redirectInvalid
				}
				redirectError(reason)
				return
			}
			if code == "" {
				contextGin.AbortWithStatus(status)
				return
			}
			contextGin.AbortWithStatusJSON(status, gin.H{"error": code})
		}
		if !config.AppleOAuth.signInEnabled() {
			recordMetric(metricAuthLoginFailure)
			fail(http.StatusNotFound, errorAppleLoginNotConfigured)
			return
		}
		requestContext := request.Context()
		if err := nonces.Consume(requestContext, statePayload.TenantID, statePayload.Nonce); err != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.invalid_nonce_token", err)
			fail(http.StatusUnauthorized, "invalid_nonce")
			return
		}
		if providerError != "" {
			recordMetric(metricAuthLoginFailure)
			reason := providerFailureCode(providerError)
			if consoleAuthorization.Purpose != "" {
				status := consoleAppleFailed
				if reason == redirectCancelled {
					status = consoleAppleCancelled
				}
				redirectConsoleApple(contextGin, consoleAuthorization, status)
			} else {
				redirectError(reason)
			}
			return
		}
		tokenResponse, tokenErr := exchangeAppleAuthorizationCode(requestContext, resolveAppleOAuthHTTPClient(), config.AppleOAuth, clock, code)
		if tokenErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.token", tokenErr)
			fail(http.StatusUnauthorized, errorAppleTokenInvalid)
			return
		}
		identity, identityErr := validateAppleIDToken(requestContext, resolveAppleOAuthHTTPClient(), config.AppleOAuth, tokenResponse.IDToken)
		if identityErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.id_token", identityErr)
			fail(http.StatusUnauthorized, errorAppleTokenInvalid)
			return
		}
		if strings.TrimSpace(identity.Nonce) == "" || identity.Nonce != statePayload.Nonce {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.nonce_mismatch", nil)
			fail(http.StatusUnauthorized, "invalid_nonce")
			return
		}
		if identity.Subject == "" || identity.Email == "" || !identity.EmailVerified {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.unverified_identity", nil)
			fail(http.StatusUnauthorized, "unverified_identity")
			return
		}
		if !isAllowedUser(identity.Email, config.AllowedUsers) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.user_not_allowed", nil)
			fail(http.StatusForbidden, errorUserNotAllowed)
			return
		}
		if consoleAuthorization.Purpose != "" {
			consoleActions.completeAppleAuthorization(contextGin, config, consoleAuthorization, identity, tokenResponse)
			return
		}
		{
			if accountStore == nil {
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.apple.account_store_missing", nil)
				fail(http.StatusInternalServerError, "")
				return
			}
			// An unusable name must not stop a verified sign-in.
			displayName, nameErr := appleCallbackDisplayName(request.Form.Get("user"))
			if nameErr != nil {
				logAuthWarning("auth.login.apple.user_name", nameErr)
			}
			providerIdentity := AccountProviderIdentity{
				Provider:    accountProviderApple,
				Subject:     identity.Subject,
				UserEmail:   identity.Email,
				DisplayName: displayName,
			}
			accountProfile, accountErr := accountStore.UpsertProviderAccount(contextGin.Request.Context(), statePayload.TenantID, providerIdentity)
			if accountErr != nil {
				recordMetric(metricAuthLoginFailure)
				if redirects {
					logAuthWarning("auth.login.apple.account_store", accountErr)
					fail(http.StatusInternalServerError, "")
				} else {
					writeAccountError(contextGin, accountErr)
				}
				return
			}
			if err := persistAppleLoginGrant(requestContext, accountStore, statePayload.TenantID, accountProfile.AccountID, identity, tokenResponse); err != nil {
				logAuthError("auth.apple.grant_store", err)
				fail(http.StatusServiceUnavailable, "")
				return
			}
			if android.requested() {
				// The browser must not receive the session. The application exchanges this code for it.
				authorizationCode, codeErr := androidCodes.issue(requestContext, statePayload.TenantID, accountProfile.AccountID, android)
				if codeErr != nil {
					recordMetric(metricAuthLoginFailure)
					logAuthError("auth.login.apple.android.code", codeErr)
					fail(http.StatusInternalServerError, "")
					return
				}
				android.returnResult(contextGin, androidResultCode, authorizationCode)
				return
			}
			responsePayload, finalizeErr := finalizeAccountLoginPayload(contextGin, users, refreshTokens, clock, config, statePayload.TenantID, accountProfile)
			if finalizeErr != nil {
				if errors.Is(finalizeErr, ErrTransientCapacity) {
					fail(http.StatusTooManyRequests, errorTransientCapacity)
					return
				}
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.apple.account_finalize", finalizeErr)
				fail(http.StatusInternalServerError, "")
				return
			}
			if oauthLoginURL != "" {
				oauthLoginCompletion(contextGin.Writer, "Apple", oauthLoginURL)
			} else {
				writeAppleCallbackSuccess(contextGin, statePayload, responsePayload)
			}
			recordMetric(metricAuthLoginSuccess)
			return
		}
	}
	router.GET(AppleCallbackPath, handleAppleCallback)
	router.POST(AppleCallbackPath, handleAppleCallback)

	router.POST("/auth/apple/native", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		if !config.AppleOAuth.signInEnabled() || len(config.AppleOAuth.NativeClientIDs) == 0 {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorNativeAppleLoginNotConfigured})
			return
		}
		inbound, inboundOK := bindNativeAppleLoginInbound(contextGin)
		if !inboundOK {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.invalid_json", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if strings.TrimSpace(inbound.NonceToken) == "" {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.missing_nonce", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_nonce"})
			return
		}
		if strings.TrimSpace(inbound.AuthorizationCode) == "" {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_authorization_code"})
			return
		}
		identity, identityErr := validateAppleIDTokenForAudiences(
			contextGin.Request.Context(),
			resolveAppleOAuthHTTPClient(),
			config.AppleOAuth,
			inbound.AppleIDToken,
			config.AppleOAuth.NativeClientIDs,
		)
		if identityErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.id_token", identityErr)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleTokenInvalid})
			return
		}
		nonceToken := strings.TrimSpace(inbound.NonceToken)
		if strings.TrimSpace(identity.Nonce) == "" || identity.Nonce != nonceToken {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.nonce_mismatch", nil)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}
		nativeConfig := config.AppleOAuth
		nativeConfig.ClientID = identity.Audience
		nativeConfig.RedirectURI = ""
		tokenResponse, exchangeErr := exchangeAppleAuthorizationCode(contextGin.Request.Context(), resolveAppleOAuthHTTPClient(), nativeConfig, clock, inbound.AuthorizationCode)
		if exchangeErr != nil {
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleTokenInvalid})
			return
		}
		exchanged, exchangeErr := validateAppleIDToken(contextGin.Request.Context(), resolveAppleOAuthHTTPClient(), nativeConfig, tokenResponse.IDToken)
		if exchangeErr != nil || exchanged.Subject != identity.Subject || exchanged.Audience != identity.Audience || exchanged.Nonce != identity.Nonce {
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAppleTokenInvalid})
			return
		}
		if consumeErr := nonces.Consume(contextGin.Request.Context(), tenantID, nonceToken); consumeErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.invalid_nonce_token", consumeErr)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}
		if identity.Subject == "" || identity.Email == "" || !identity.EmailVerified {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.unverified_identity", nil)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unverified_identity"})
			return
		}
		if !isAllowedUser(identity.Email, config.AllowedUsers) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.apple.native.user_not_allowed", nil)
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
			return
		}
		{
			if accountStore == nil {
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.apple.native.account_store_missing", nil)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			providerIdentity := AccountProviderIdentity{
				Provider:    accountProviderApple,
				Subject:     identity.Subject,
				UserEmail:   identity.Email,
				DisplayName: inbound.FullName.displayName(),
			}
			accountProfile, accountErr := accountStore.UpsertProviderAccount(contextGin.Request.Context(), tenantID, providerIdentity)
			if accountErr != nil {
				recordMetric(metricAuthLoginFailure)
				writeAccountError(contextGin, accountErr)
				return
			}
			if err := persistAppleLoginGrant(contextGin.Request.Context(), accountStore, tenantID, accountProfile.AccountID, identity, tokenResponse); err != nil {
				logAuthError("auth.apple.grant_store", err)
				contextGin.AbortWithStatus(http.StatusServiceUnavailable)
				return
			}
			if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, accountProfile); finalizeErr != nil {
				if errors.Is(finalizeErr, ErrTransientCapacity) {
					contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
					return
				}
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.apple.native.account_finalize", finalizeErr)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			recordMetric(metricAuthLoginSuccess)
			return
		}
	})

	router.POST("/auth/password/login", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		if !config.PasswordAuthEnabled {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorPasswordAuthNotConfigured})
			return
		}
		if passwordCredentials == nil {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.login.password.store_missing", nil)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		inbound, ok := bindPasswordLoginInbound(contextGin)
		if !ok {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.password.invalid_json", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		normalizedEmail, emailErr := normalizePasswordEmail(inbound.Email)
		if emailErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.password.invalid_email", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_email"})
			return
		}
		if inbound.Password == "" {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.password.missing_password", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_password"})
			return
		}
		if !isAllowedUser(normalizedEmail, config.AllowedUsers) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.password.user_not_allowed", nil)
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
			return
		}
		profile, authErr := passwordCredentials.AuthenticatePassword(withRequestSource(contextGin.Request.Context(), contextGin.Request), tenantID, normalizedEmail, inbound.Password)
		if authErr != nil {
			recordMetric(metricAuthLoginFailure)
			if errors.Is(authErr, ErrAuthenticationRateLimited) {
				contextGin.Header("Retry-After", strconv.Itoa(AuthenticationRetryAfter(authErr)))
				contextGin.AbortWithStatus(http.StatusTooManyRequests)
				return
			}
			if errors.Is(authErr, ErrPasswordCredentialInvalid) {
				logAuthWarning("auth.login.password.invalid_credentials", nil)
				contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorPasswordCredentialInvalid})
				return
			}
			if errors.Is(authErr, ErrAccountNotActive) || errors.Is(authErr, ErrAccountDisabled) {
				writeAccountError(contextGin, authErr)
				return
			}
			if errors.Is(authErr, ErrTransientCapacity) {
				writeAccountError(contextGin, authErr)
				return
			}
			logAuthError("auth.login.password.authenticate", authErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		{
			store := accountStore
			if store == nil {
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			accountProfile, ensureErr := store.EnsurePasswordAccount(contextGin.Request.Context(), tenantID, profile.UserEmail)
			if ensureErr != nil {
				recordMetric(metricAuthLoginFailure)
				writeAccountError(contextGin, ensureErr)
				return
			}
			if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, accountProfile); finalizeErr != nil {
				if errors.Is(finalizeErr, ErrTransientCapacity) {
					contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
					return
				}
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.password.account_finalize", finalizeErr)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			recordMetric(metricAuthLoginSuccess)
			return
		}
	})

	router.POST("/auth/password/signup", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		store, ok := requireAccountManagementStore(contextGin, config, accountStore)
		if !ok {
			return
		}
		if !config.PasswordAuthEnabled || !config.PasswordSignupEnabled {
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorPasswordSignupNotConfigured})
			return
		}
		if emailChallengeSender == nil || strings.TrimSpace(config.EmailVerificationURL) == "" {
			contextGin.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": errorEmailVerificationDeliveryMissing})
			return
		}
		inbound, ok := bindPasswordSignupInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		normalizedEmail, emailErr := normalizePasswordEmail(inbound.Email)
		if emailErr != nil {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_email"})
			return
		}
		if !isAllowedUser(normalizedEmail, config.AllowedUsers) {
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
			return
		}
		if !requireNewPasswordPolicy(contextGin, config.PasswordPolicy, inbound.Password) {
			return
		}
		expiresAt := clock.Now().UTC().Add(effectiveDuration(config.EmailVerificationTTL, 30*time.Minute))
		challenge, signupErr := store.CreatePasswordSignup(withRequestSource(contextGin.Request.Context(), contextGin.Request), tenantID, AccountPasswordRequest{
			UserEmail:   normalizedEmail,
			Password:    inbound.Password,
			DisplayName: inbound.DisplayName,
			AvatarURL:   inbound.AvatarURL,
		}, expiresAt.Unix())
		if signupErr != nil {
			writeAccountError(contextGin, signupErr)
			return
		}
		if config.EmailDeliveryEnabled && emailChallengeSender != nil {
			verificationURL, verificationURLErr := BuildEmailChallengeURL(config.EmailVerificationURL, challenge.Token)
			if verificationURLErr != nil {
				cancelPasswordSignup(contextGin.Request.Context(), store, tenantID, challenge.AccountID)
				logAuthError("auth.account.email_verification_url", verificationURLErr)
				contextGin.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": errorEmailChallengeDeliveryFailed})
				return
			}
			deliveryErr := emailChallengeSender.SendEmailChallenge(contextGin.Request.Context(), EmailChallengeRequest{
				Kind:      EmailChallengeKindVerification,
				TenantID:  tenantID,
				Recipient: normalizedEmail,
				PublicURL: verificationURL,
				ExpiresAt: expiresAt,
			})
			if deliveryErr != nil {
				cancelPasswordSignup(contextGin.Request.Context(), store, tenantID, challenge.AccountID)
				logAuthError("auth.account.email_verification_delivery", deliveryErr)
				contextGin.AbortWithStatusJSON(http.StatusBadGateway, gin.H{"error": errorEmailChallengeDeliveryFailed})
				return
			}
		}
		contextGin.JSON(http.StatusAccepted, challengePayload(challenge))
	})

	router.POST("/auth/password/verify-email", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		store, ok := requireAccountManagementStore(contextGin, config, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		inbound, ok := bindChallengeTokenInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		profile, verifyErr := store.VerifyEmailChallenge(contextGin.Request.Context(), tenantID, inbound.Token)
		if verifyErr != nil {
			writeAccountError(contextGin, verifyErr)
			return
		}
		if allowedErr := requireAllowedAccount(contextGin.Request.Context(), config, store, tenantID, profile); allowedErr != nil {
			writeAccountError(contextGin, allowedErr)
			return
		}
		if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, profile); finalizeErr != nil {
			if errors.Is(finalizeErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.account.verify.finalize", finalizeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
		}
	})

	router.POST("/auth/password/reset/start", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		store, ok := requirePasswordRecoveryStore(contextGin, config, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		inbound, ok := bindPasswordResetStartInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		source, _ := withRequestSource(context.Background(), contextGin.Request).Value(requestSourceKey{}).(string)
		resetDispatcher.enqueue(passwordResetJob{tenantID: tenantID, email: strings.TrimSpace(strings.ToLower(inbound.Email)), source: source, resetURL: config.PasswordResetURL, resetTTL: config.PasswordResetTTL, emailDeliveryEnabled: config.EmailDeliveryEnabled, store: store, sender: emailChallengeSender, clock: clock})
		contextGin.JSON(http.StatusAccepted, gin.H{"status": "accepted"})
	})

	router.POST("/auth/password/reset/complete", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		store, ok := requirePasswordRecoveryStore(contextGin, config, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		inbound, ok := bindPasswordResetCompleteInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if !requireNewPasswordPolicy(contextGin, config.PasswordPolicy, inbound.Password) {
			return
		}
		profile, resetErr := store.CompletePasswordReset(contextGin.Request.Context(), tenantID, inbound.Token, inbound.Password)
		if resetErr != nil {
			writeAccountError(contextGin, resetErr)
			return
		}
		if allowedErr := requireAllowedAccount(contextGin.Request.Context(), config, store, tenantID, profile); allowedErr != nil {
			logAuthWarning("auth.account.reset_user_not_allowed", allowedErr)
			writeAccountError(contextGin, allowedErr)
			return
		}
		if revokeErr := refreshTokens.RevokeUser(contextGin.Request.Context(), tenantID, profile.UserID); revokeErr != nil {
			logAuthError("auth.account.reset_revoke", revokeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, profile); finalizeErr != nil {
			if errors.Is(finalizeErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.account.reset_finalize", finalizeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
		}
	})

	router.POST("/auth/password/invitation-acceptances", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		invitations, available := accountStore.(PasswordInvitationStore)
		if !available || !config.PasswordAuthEnabled || config.PasswordInvitationURL == "" {
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "password_invitation_not_configured"})
			return
		}
		inbound, valid := bindPasswordResetCompleteInbound(contextGin)
		if !valid {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if !requireNewPasswordPolicy(contextGin, config.PasswordPolicy, inbound.Password) {
			return
		}
		requestContext := withRequestSource(contextGin.Request.Context(), contextGin.Request)
		profile, acceptErr := invitations.CompletePasswordInvitation(requestContext, tenantID, inbound.Token, inbound.Password, config.AllowedUsers)
		if errors.Is(acceptErr, ErrPasswordCredentialInvalid) {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorPasswordCredentialInvalid})
			return
		}
		if acceptErr != nil {
			writeAccountError(contextGin, acceptErr)
			return
		}
		if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, profile); finalizeErr != nil {
			if errors.Is(finalizeErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.account.invitation_finalize", finalizeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
		}
	})

	router.POST("/auth/google", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		if strings.TrimSpace(config.GoogleWebClientID) == "" {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorGoogleLoginNotConfigured})
			return
		}
		inbound, ok := bindGoogleLoginInbound(contextGin)
		if !ok {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.invalid_json", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if strings.TrimSpace(inbound.NonceToken) == "" {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.missing_nonce", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_nonce"})
			return
		}

		validator, validatorErr := resolveGoogleValidator(contextGin.Request.Context())
		if validatorErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.login.validator_init", validatorErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		payload, identity, validateErr := validateGoogleIdentityToken(contextGin.Request.Context(), validator, inbound.GoogleIDToken, config.GoogleWebClientID)
		if validateErr != nil {
			recordMetric(metricAuthLoginFailure)
			if errors.Is(validateErr, errInvalidGoogleIssuer) {
				logAuthWarning("auth.login.invalid_issuer", validateErr)
				contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_issuer"})
				return
			}
			logAuthWarning("auth.login.invalid_google_token", validateErr)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_google_token"})
			return
		}
		if consumeErr := consumeBrowserNonce(contextGin, nonces, tenantID, inbound.NonceToken, payload); consumeErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.invalid_nonce_token", consumeErr)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}

		if identity.Sub == "" || identity.Email == "" || !identity.EmailVerified {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.unverified_identity", nil)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unverified_identity"})
			return
		}
		if !isAllowedUser(identity.Email, config.AllowedUsers) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.user_not_allowed", nil)
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
			return
		}

		{
			if accountStore == nil {
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.account_store_missing", nil)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			providerIdentity := AccountProviderIdentity{
				Provider:    accountProviderGoogle,
				Subject:     identity.Sub,
				UserEmail:   identity.Email,
				DisplayName: identity.DisplayName,
				AvatarURL:   identity.AvatarURL,
			}
			accountProfile, accountErr := accountStore.UpsertProviderAccount(contextGin.Request.Context(), tenantID, providerIdentity)
			if accountErr != nil {
				recordMetric(metricAuthLoginFailure)
				writeAccountError(contextGin, accountErr)
				return
			}
			if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, accountProfile); finalizeErr != nil {
				if errors.Is(finalizeErr, ErrTransientCapacity) {
					contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
					return
				}
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.account_finalize", finalizeErr)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			recordMetric(metricAuthLoginSuccess)
			return
		}

	})

	router.POST("/auth/google/native", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		nativeClients := nativeGoogleClientsForPlatform(config, "")
		if len(nativeClients) == 0 {
			recordMetric(metricAuthLoginFailure)
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorNativeGoogleLoginNotConfigured})
			return
		}
		inbound, ok := bindGoogleLoginInbound(contextGin)
		if !ok {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.invalid_json", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if strings.TrimSpace(inbound.NonceToken) == "" {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.missing_nonce", nil)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_nonce"})
			return
		}
		nativeClients = nativeGoogleClientsForPlatform(config, inbound.Platform)
		if len(nativeClients) == 0 {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.platform_not_configured", nil, zap.String("platform", inbound.Platform))
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorNativeGooglePlatformNotConfigured})
			return
		}
		for _, client := range nativeClients[1:] {
			if client.AcquisitionFlow != nativeClients[0].AcquisitionFlow {
				recordMetric(metricAuthLoginFailure)
				contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorNativeGooglePlatformRequired})
				return
			}
		}
		if redirectErr := validateNativeGoogleRedirectURI(nativeClients, inbound.RedirectURI); redirectErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.invalid_redirect_uri", redirectErr)
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorNativeGoogleRedirectURIInvalid})
			return
		}
		validator, validatorErr := resolveGoogleValidator(contextGin.Request.Context())
		if validatorErr != nil {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.login.native.validator_init", validatorErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		_, identity, validateErr := validateGoogleIdentityTokenForAudiences(contextGin.Request.Context(), validator, inbound.GoogleIDToken, nativeGoogleClientIDs(nativeClients))
		if validateErr != nil {
			recordMetric(metricAuthLoginFailure)
			if errors.Is(validateErr, errInvalidGoogleIssuer) {
				logAuthWarning("auth.login.native.invalid_issuer", validateErr)
				contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_issuer"})
				return
			}
			logAuthWarning("auth.login.native.invalid_google_token", validateErr)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_google_token"})
			return
		}
		if strings.TrimSpace(identity.Nonce) == "" {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.missing_nonce_claim", nil)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}
		if identity.Nonce != strings.TrimSpace(inbound.NonceToken) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning(
				"auth.login.native.nonce_mismatch",
				nil,
				zap.String("google_nonce", identity.Nonce),
			)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}
		if identity.Sub == "" || identity.Email == "" || !identity.EmailVerified {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.unverified_identity", nil)
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unverified_identity"})
			return
		}
		if !isAllowedUser(identity.Email, config.AllowedUsers) {
			recordMetric(metricAuthLoginFailure)
			logAuthWarning("auth.login.native.user_not_allowed", nil)
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
			return
		}
		if consumeErr := nonces.Consume(contextGin.Request.Context(), tenantID, strings.TrimSpace(inbound.NonceToken)); consumeErr != nil {
			recordMetric(metricAuthLoginFailure)
			if errors.Is(consumeErr, ErrNonceNotFound) || errors.Is(consumeErr, ErrNonceExpired) {
				logAuthWarning("auth.login.native.invalid_nonce_token", consumeErr)
				contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
				return
			}
			logAuthError("auth.login.native.consume_nonce", consumeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		{
			if accountStore == nil {
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.native.account_store_missing", nil)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			providerIdentity := AccountProviderIdentity{
				Provider:    accountProviderGoogle,
				Subject:     identity.Sub,
				UserEmail:   identity.Email,
				DisplayName: identity.DisplayName,
				AvatarURL:   identity.AvatarURL,
			}
			accountProfile, accountErr := accountStore.UpsertProviderAccount(contextGin.Request.Context(), tenantID, providerIdentity)
			if accountErr != nil {
				recordMetric(metricAuthLoginFailure)
				writeAccountError(contextGin, accountErr)
				return
			}
			if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, accountProfile); finalizeErr != nil {
				if errors.Is(finalizeErr, ErrTransientCapacity) {
					contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
					return
				}
				recordMetric(metricAuthLoginFailure)
				logAuthError("auth.login.native.account_finalize", finalizeErr)
				contextGin.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			recordMetric(metricAuthLoginSuccess)
			return
		}
	})

	router.POST("/auth/refresh", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			recordMetric(metricAuthRefreshFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		refreshCookieValues := refreshCookieCandidates(contextGin.Request, config.RefreshCookieName)
		if len(refreshCookieValues) == 0 {
			recordMetric(metricAuthRefreshFailure)
			logAuthWarning("auth.refresh.missing_cookie", nil)
			contextGin.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		var applicationUserID string
		var currentTokenID string
		validationSucceeded := false
		var lastUnauthorizedErr error
		for _, cookieValue := range refreshCookieValues {
			candidateUserID, candidateTokenID, _, validateErr := refreshTokens.Validate(contextGin.Request.Context(), tenantID, cookieValue)
			if validateErr == nil {
				applicationUserID = candidateUserID
				currentTokenID = candidateTokenID
				validationSucceeded = true
				break
			}
			if errors.Is(validateErr, ErrRefreshTokenRevoked) || isUnauthorizedRefreshTokenError(validateErr) {
				lastUnauthorizedErr = validateErr
				continue
			}
			recordMetric(metricAuthRefreshFailure)
			logAuthError("auth.refresh.validate", validateErr, zap.Int("cookie_candidates", len(refreshCookieValues)))
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if !validationSucceeded {
			recordMetric(metricAuthRefreshFailure)
			logAuthWarning("auth.refresh.validate", lastUnauthorizedErr, zap.Int("cookie_candidates", len(refreshCookieValues)))
			contextGin.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		sessionProfile, profileErr := activeSessionProfileForUser(contextGin, users, config, accountStore, tenantID, applicationUserID)
		if profileErr != nil {
			recordMetric(metricAuthRefreshFailure)
			if isInactiveAccountSessionError(profileErr) {
				clearCookie(contextGin, config, config.SessionCookieName, "/")
				clearCookie(contextGin, config, config.RefreshCookieName, "/auth")
				contextGin.AbortWithStatus(http.StatusUnauthorized)
				return
			}
			logAuthError("auth.refresh.profile", profileErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		sessionToken, sessionExpiresAt, mintErr := MintAppJWT(
			clock,
			tenantID,
			sessionProfile.applicationUserID,
			sessionProfile.userEmail,
			sessionProfile.userDisplayName,
			sessionProfile.userAvatarURL,
			sessionProfile.userRoles,
			config.AppJWTIssuer,
			config.AppJWTSigningKey,
			config.SessionTTL,
		)
		if mintErr != nil {
			recordMetric(metricAuthRefreshFailure)
			logAuthError("auth.refresh.mint_jwt", mintErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		refreshDeadline := clock.Now().UTC().Add(config.RefreshTTL)
		_, newOpaque, issueErr := refreshTokens.Issue(contextGin.Request.Context(), tenantID, applicationUserID, refreshDeadline.Unix(), currentTokenID)
		if errors.Is(issueErr, ErrRefreshTokenRevoked) || isUnauthorizedRefreshTokenError(issueErr) {
			contextGin.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		if errors.Is(issueErr, ErrTransientCapacity) {
			contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
			return
		}
		overlap := errors.Is(issueErr, ErrRefreshTokenOverlap)
		if !overlap && (issueErr != nil || strings.TrimSpace(newOpaque) == "") {
			recordMetric(metricAuthRefreshFailure)
			logAuthError("auth.refresh.issue_refresh", issueErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		writeSessionCookie(contextGin, config, sessionToken, sessionExpiresAt)
		if !overlap {
			writeRefreshCookie(contextGin, config, newOpaque, refreshDeadline)
		}

		contextGin.Status(http.StatusNoContent)
		recordMetric(metricAuthRefreshSuccess)
	})

	router.POST("/auth/logout", func(contextGin *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		refreshCookie, cookieErr := contextGin.Request.Cookie(config.RefreshCookieName)
		if cookieErr == nil && refreshCookie != nil && strings.TrimSpace(refreshCookie.Value) != "" {
			_, tokenID, _, validateErr := refreshTokens.Validate(contextGin.Request.Context(), tenantID, refreshCookie.Value)
			if validateErr == nil && tokenID != "" {
				if revokeErr := refreshTokens.Revoke(contextGin.Request.Context(), tenantID, tokenID); revokeErr != nil && !errors.Is(revokeErr, ErrRefreshTokenAlreadyRevoked) {
					logAuthWarning("auth.logout.revoke", revokeErr)
				}
			}
		}
		clearCookie(contextGin, config, config.SessionCookieName, "/")
		clearCookie(contextGin, config, config.RefreshCookieName, "/auth")
		if tenantID == tenants.ConsoleTenantID {
			for _, target := range []string{accountProviderGoogle, accountProviderApple, accountProviderPassword} {
				setConsoleProofCookie(contextGin, config.SameSiteMode, consoleLinkCookiePrefix+target, "", accountProfilePath, -1)
			}
		}
		contextGin.Status(http.StatusNoContent)
		recordMetric(metricAuthLogoutSuccess)
	})

	accountRoutes := router.Group(accountProfilePath)
	accountRoutes.Use(RequireSession(registry), requireExpectedUser)
	mountAccountProfileRoute(accountRoutes, registry, accountStore, users)
	consoleActions.mount(accountRoutes)
	accountRoutes.POST("/password/change", func(contextGin *gin.Context) {
		tenantID, config, accountID, store, ok := currentAccountContext(contextGin, registry, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		inbound, ok := bindPasswordChangeInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if !requireNewPasswordPolicy(contextGin, config.PasswordPolicy, inbound.NewPassword) {
			return
		}
		profile, changeErr := store.ChangePassword(contextGin.Request.Context(), tenantID, accountID, inbound.CurrentPassword, inbound.NewPassword)
		if changeErr != nil {
			writeAccountError(contextGin, changeErr)
			return
		}
		if revokeErr := refreshTokens.RevokeUser(contextGin.Request.Context(), tenantID, profile.UserID); revokeErr != nil {
			logAuthError("auth.account.change_password_revoke", revokeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, profile); finalizeErr != nil {
			if errors.Is(finalizeErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.account.change_password_finalize", finalizeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
		}
	})

	accountRoutes.POST("/password/link/start", func(contextGin *gin.Context) {
		tenantID, config, account, store, ok := activeAccountContext(contextGin, registry, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		inbound, ok := bindPasswordSignupInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if !requireNewPasswordPolicy(contextGin, config.PasswordPolicy, inbound.Password) {
			return
		}
		if !consoleActions.requireLinkAuthorization(contextGin, config, account, accountProviderPassword) {
			return
		}
		challenge, linkErr := store.CreatePasswordLink(contextGin.Request.Context(), tenantID, account.AccountID, AccountPasswordRequest{
			UserEmail:   inbound.Email,
			Password:    inbound.Password,
			DisplayName: inbound.DisplayName,
			AvatarURL:   inbound.AvatarURL,
		}, clock.Now().UTC().Add(effectiveDuration(config.EmailVerificationTTL, 30*time.Minute)).Unix())
		if linkErr != nil {
			writeAccountError(contextGin, linkErr)
			return
		}
		if config.EmailDeliveryEnabled && emailChallengeSender != nil {
			expiresAt := time.Unix(challenge.ExpiresUnix, 0).UTC()
			linkURL, linkURLErr := BuildEmailChallengeURL(config.PasswordLinkURL, challenge.Token)
			if linkURLErr != nil {
				cancelAccountChallenge(contextGin.Request.Context(), store, tenantID, challenge)
				logAuthError("auth.account.password_link_url", linkURLErr)
				contextGin.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": errorEmailChallengeDeliveryFailed})
				return
			}
			if deliveryErr := emailChallengeSender.SendEmailChallenge(contextGin.Request.Context(), EmailChallengeRequest{
				Kind:      EmailChallengeKindPasswordLink,
				TenantID:  tenantID,
				Recipient: strings.TrimSpace(strings.ToLower(inbound.Email)),
				PublicURL: linkURL,
				ExpiresAt: expiresAt,
			}); deliveryErr != nil {
				cancelAccountChallenge(contextGin.Request.Context(), store, tenantID, challenge)
				logAuthError("auth.account.password_link_delivery", deliveryErr)
				contextGin.AbortWithStatusJSON(http.StatusBadGateway, gin.H{"error": errorEmailChallengeDeliveryFailed})
				return
			}
		}
		contextGin.JSON(http.StatusAccepted, challengePayload(challenge))
	})

	accountRoutes.POST("/password/link/verify", func(contextGin *gin.Context) {
		tenantID, config, accountID, store, ok := currentAccountContext(contextGin, registry, accountStore)
		if !ok || !requirePasswordSignIn(contextGin, config) {
			return
		}
		if tenantID == tenants.ConsoleTenantID && !isConsoleOrigin(contextGin.Request, config) {
			contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": consoleLinkRequired})
			return
		}
		inbound, ok := bindChallengeTokenInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		profile, linkErr := store.VerifyPasswordLink(contextGin.Request.Context(), tenantID, accountID, inbound.Token)
		if linkErr != nil {
			writeAccountError(contextGin, linkErr)
			return
		}
		contextGin.JSON(http.StatusOK, accountProfilePayload(profile))
	})

	accountRoutes.POST("/google/link", func(contextGin *gin.Context) {
		tenantID, config, account, store, ok := activeAccountContext(contextGin, registry, accountStore)
		if !ok {
			return
		}
		if strings.TrimSpace(config.GoogleWebClientID) == "" {
			contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorGoogleLoginNotConfigured})
			return
		}
		inbound, ok := bindGoogleLoginInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if strings.TrimSpace(inbound.NonceToken) == "" {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "missing_nonce"})
			return
		}
		if !consoleActions.requireLinkAuthorization(contextGin, config, account, accountProviderGoogle) {
			return
		}
		validator, validatorErr := resolveGoogleValidator(contextGin.Request.Context())
		if validatorErr != nil {
			logAuthError("auth.account.link_google.validator_init", validatorErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		payload, identity, validateErr := validateGoogleIdentityToken(contextGin.Request.Context(), validator, inbound.GoogleIDToken, config.GoogleWebClientID)
		if validateErr != nil {
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_google_token"})
			return
		}
		if consumeErr := consumeBrowserNonce(contextGin, nonces, tenantID, inbound.NonceToken, payload); consumeErr != nil {
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_nonce"})
			return
		}
		if identity.Sub == "" || identity.Email == "" || !identity.EmailVerified {
			contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unverified_identity"})
			return
		}
		profile, linkErr := store.LinkProviderIdentity(contextGin.Request.Context(), tenantID, account.AccountID, AccountProviderIdentity{
			Provider:    accountProviderGoogle,
			Subject:     identity.Sub,
			UserEmail:   identity.Email,
			DisplayName: identity.DisplayName,
			AvatarURL:   identity.AvatarURL,
		})
		if linkErr != nil {
			writeAccountError(contextGin, linkErr)
			return
		}
		contextGin.JSON(http.StatusOK, accountProfilePayload(profile))
	})

	accountRoutes.POST("/unlink", func(contextGin *gin.Context) {
		tenantID, config, accountID, store, ok := currentAccountContext(contextGin, registry, accountStore)
		if !ok {
			return
		}
		inbound, ok := bindAccountUnlinkInbound(contextGin)
		if !ok {
			contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		profile, unlinkErr := store.UnlinkIdentity(contextGin.Request.Context(), tenantID, accountID, inbound.Provider, inbound.ProviderID)
		if unlinkErr != nil {
			writeAccountError(contextGin, unlinkErr)
			return
		}
		if revokeErr := refreshTokens.RevokeUser(contextGin.Request.Context(), tenantID, profile.UserID); revokeErr != nil {
			logAuthError("auth.account.unlink_revoke", revokeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if finalizeErr := finalizeAccountLogin(contextGin, users, refreshTokens, clock, config, tenantID, profile); finalizeErr != nil {
			if errors.Is(finalizeErr, ErrTransientCapacity) {
				contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
				return
			}
			logAuthError("auth.account.unlink_finalize", finalizeErr)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
		}
	})

	accountRoutes.POST("/disable", func(contextGin *gin.Context) {
		tenantID, config, accountID, store, ok := currentAccountDisableContext(contextGin, registry, accountStore)
		if !ok {
			return
		}
		profile, disableErr := store.BeginAccountDisable(contextGin.Request.Context(), tenantID, accountID)
		if disableErr != nil {
			writeAccountError(contextGin, disableErr)
			return
		}
		if err := completeAccountDisablement(contextGin.Request.Context(), store, refreshTokens, oauthGrants, AccountReference{TenantID: tenantID, AccountID: profile.AccountID}, clock.Now().UTC().Unix()); err != nil {
			logAuthError("auth.account.disable_cleanup", err)
			contextGin.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		clearCookie(contextGin, config, config.SessionCookieName, "/")
		clearCookie(contextGin, config, config.RefreshCookieName, "/auth")
		contextGin.Status(http.StatusNoContent)
	})

	whoAmI := router.Group("/")
	whoAmI.Use(RequireSession(registry))
	whoAmI.Use(RequireActiveAccountSession(registry, accountStore))
	whoAmI.GET("/me", web.HandleWhoAmI(configuredLogger))
}

func bindGoogleLoginInbound(contextGin *gin.Context) (googleLoginInbound, bool) {
	var inbound googleLoginInbound
	if err := contextGin.BindJSON(&inbound); err != nil {
		return googleLoginInbound{}, false
	}
	if strings.TrimSpace(inbound.GoogleIDToken) == "" {
		return googleLoginInbound{}, false
	}
	return inbound, true
}

func bindAppleCallbackInbound(contextGin *gin.Context) (string, string, string, bool) {
	request := contextGin.Request
	if err := request.ParseForm(); err != nil || !loginFieldsValid(request.Form, appleStateMaxBytes, "state", "code", "error", "error_description", "error_uri", "user", "id_token") || !loginResultValid(request.Form) {
		return "", "", "", false
	}
	return request.Form.Get("code"), request.Form.Get("state"), request.Form.Get("error"), true
}

func bindNativeAppleLoginInbound(contextGin *gin.Context) (nativeAppleLoginInbound, bool) {
	var inbound nativeAppleLoginInbound
	if err := contextGin.BindJSON(&inbound); err != nil {
		return nativeAppleLoginInbound{}, false
	}
	if strings.TrimSpace(inbound.AppleIDToken) == "" {
		return nativeAppleLoginInbound{}, false
	}
	return inbound, true
}

func bindPasswordLoginInbound(contextGin *gin.Context) (passwordLoginInbound, bool) {
	var inbound passwordLoginInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return passwordLoginInbound{}, false
	}
	return inbound, true
}

func bindPasswordSignupInbound(contextGin *gin.Context) (passwordSignupInbound, bool) {
	var inbound passwordSignupInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return passwordSignupInbound{}, false
	}
	if strings.TrimSpace(inbound.Email) == "" || inbound.Password == "" {
		return passwordSignupInbound{}, false
	}
	return inbound, true
}

func bindChallengeTokenInbound(contextGin *gin.Context) (challengeTokenInbound, bool) {
	var inbound challengeTokenInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return challengeTokenInbound{}, false
	}
	if strings.TrimSpace(inbound.Token) == "" {
		return challengeTokenInbound{}, false
	}
	return inbound, true
}

func bindPasswordResetStartInbound(contextGin *gin.Context) (passwordResetStartInbound, bool) {
	var inbound passwordResetStartInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return passwordResetStartInbound{}, false
	}
	return inbound, true
}

func bindPasswordResetCompleteInbound(contextGin *gin.Context) (passwordResetCompleteInbound, bool) {
	var inbound passwordResetCompleteInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return passwordResetCompleteInbound{}, false
	}
	if strings.TrimSpace(inbound.Token) == "" || inbound.Password == "" {
		return passwordResetCompleteInbound{}, false
	}
	return inbound, true
}

func bindPasswordChangeInbound(contextGin *gin.Context) (passwordChangeInbound, bool) {
	var inbound passwordChangeInbound
	if !decodeAuthJSON(contextGin.Request.Body, &inbound) {
		return passwordChangeInbound{}, false
	}
	if inbound.CurrentPassword == "" || inbound.NewPassword == "" {
		return passwordChangeInbound{}, false
	}
	return inbound, true
}

func bindAccountUnlinkInbound(contextGin *gin.Context) (accountUnlinkInbound, bool) {
	var inbound accountUnlinkInbound
	if err := contextGin.BindJSON(&inbound); err != nil {
		return accountUnlinkInbound{}, false
	}
	if strings.TrimSpace(inbound.Provider) == "" || strings.TrimSpace(inbound.ProviderID) == "" {
		return accountUnlinkInbound{}, false
	}
	return inbound, true
}

func validateGoogleIdentityToken(ctx context.Context, validator GoogleTokenValidator, idToken string, audience string) (*idtoken.Payload, googleIdentity, error) {
	payload, validateErr := validator.Validate(ctx, idToken, audience)
	if validateErr != nil {
		return nil, googleIdentity{}, validateErr
	}
	issuerValue, okIssuer := payload.Claims["iss"].(string)
	if !okIssuer || (issuerValue != googleIssuerHTTPS && issuerValue != googleIssuerLegacy) {
		return nil, googleIdentity{}, fmt.Errorf("%w issuer=%s", errInvalidGoogleIssuer, issuerValue)
	}
	return payload, googleIdentity{
		Sub:           readStringClaim(payload, "sub"),
		Email:         readStringClaim(payload, "email"),
		EmailVerified: readBoolClaim(payload, "email_verified"),
		DisplayName:   readStringClaim(payload, "name"),
		AvatarURL:     readStringClaim(payload, "picture"),
		Nonce:         readStringClaim(payload, "nonce"),
	}, nil
}

func validateGoogleIdentityTokenForAudiences(ctx context.Context, validator GoogleTokenValidator, idToken string, audiences []string) (*idtoken.Payload, googleIdentity, error) {
	acceptedAudiences := uniqueNonEmptyStrings(audiences)
	if len(acceptedAudiences) == 0 {
		return nil, googleIdentity{}, errors.New("auth.login.native.missing_audience")
	}
	var lastErr error
	for _, audience := range acceptedAudiences {
		payload, identity, validateErr := validateGoogleIdentityToken(ctx, validator, idToken, audience)
		if validateErr == nil {
			return payload, identity, nil
		}
		lastErr = validateErr
	}
	return nil, googleIdentity{}, lastErr
}

func nativeGoogleClientsForPlatform(config ServerConfig, platform string) []NativeGoogleClientConfig {
	clients := configuredNativeGoogleClients(config)
	normalizedPlatform := normalizeNativeGooglePlatform(platform)
	if normalizedPlatform == "" {
		return clients
	}
	filteredClients := make([]NativeGoogleClientConfig, 0, len(clients))
	for _, client := range clients {
		if normalizeNativeGooglePlatform(client.Platform) == normalizedPlatform {
			filteredClients = append(filteredClients, client)
		}
	}
	return filteredClients
}

func configuredNativeGoogleClients(config ServerConfig) []NativeGoogleClientConfig {
	clients := make([]NativeGoogleClientConfig, 0, len(config.NativeGoogleClients)+1)
	for _, client := range config.NativeGoogleClients {
		clientID := strings.TrimSpace(client.ClientID)
		if clientID == "" {
			continue
		}
		platform := normalizeNativeGooglePlatform(client.Platform)
		if platform == "" {
			platform = nativeGoogleDefaultPlatform
		}
		clients = append(clients, NativeGoogleClientConfig{
			AcquisitionFlow: client.AcquisitionFlow.Effective(),
			Platform:        platform,
			ClientID:        clientID,
			RedirectURIs:    append([]string(nil), client.RedirectURIs...),
		})
	}
	legacyClientID := strings.TrimSpace(config.GoogleNativeClientID)
	if legacyClientID != "" && !nativeGoogleClientIDExists(clients, legacyClientID) {
		clients = append(clients, NativeGoogleClientConfig{
			AcquisitionFlow: tenants.NativeGoogleAuthorizationCode,
			Platform:        nativeGoogleDefaultPlatform,
			ClientID:        legacyClientID,
		})
	}
	return clients
}

func nativeGoogleClientIDExists(clients []NativeGoogleClientConfig, clientID string) bool {
	for _, client := range clients {
		if client.ClientID == clientID {
			return true
		}
	}
	return false
}

func nativeGoogleClientIDs(clients []NativeGoogleClientConfig) []string {
	clientIDs := make([]string, 0, len(clients))
	seenClientIDs := make(map[string]struct{}, len(clients))
	for _, client := range clients {
		clientID := strings.TrimSpace(client.ClientID)
		if clientID == "" {
			continue
		}
		if _, exists := seenClientIDs[clientID]; exists {
			continue
		}
		seenClientIDs[clientID] = struct{}{}
		clientIDs = append(clientIDs, clientID)
	}
	return clientIDs
}

func nativeGoogleRedirectURIs(clients []NativeGoogleClientConfig) []string {
	redirectURIs := make([]string, 0)
	seenRedirectURIs := make(map[string]struct{})
	for _, client := range clients {
		for _, redirectURI := range client.RedirectURIs {
			trimmedRedirectURI := strings.TrimSpace(redirectURI)
			if trimmedRedirectURI == "" {
				continue
			}
			if _, exists := seenRedirectURIs[trimmedRedirectURI]; exists {
				continue
			}
			seenRedirectURIs[trimmedRedirectURI] = struct{}{}
			redirectURIs = append(redirectURIs, trimmedRedirectURI)
		}
	}
	return redirectURIs
}

func nativeGoogleClientResponses(clients []NativeGoogleClientConfig) []nativeGoogleClientResponse {
	responses := make([]nativeGoogleClientResponse, 0, len(clients))
	for _, client := range clients {
		responses = append(responses, nativeGoogleClientResponse{
			AcquisitionFlow: client.AcquisitionFlow,
			Platform:        normalizeNativeGooglePlatform(client.Platform),
			ClientID:        strings.TrimSpace(client.ClientID),
			RedirectURIs:    append([]string(nil), client.RedirectURIs...),
		})
	}
	return responses
}

func validateNativeGoogleRedirectURI(clients []NativeGoogleClientConfig, redirectURI string) error {
	if len(clients) > 0 && clients[0].AcquisitionFlow == nativeGoogleCredentialManager {
		if strings.TrimSpace(redirectURI) != "" || len(nativeGoogleRedirectURIs(clients)) != 0 {
			return errors.New("auth.login.native.redirect_uri_not_allowed")
		}
		return nil
	}
	acceptedRedirectURIs := nativeGoogleRedirectURIs(clients)
	if len(acceptedRedirectURIs) == 0 {
		return nil
	}
	trimmedRedirectURI := strings.TrimSpace(redirectURI)
	if trimmedRedirectURI == "" {
		return errors.New("auth.login.native.redirect_uri_required")
	}
	for _, acceptedRedirectURI := range acceptedRedirectURIs {
		if acceptedRedirectURI == trimmedRedirectURI {
			return nil
		}
	}
	return errors.New("auth.login.native.redirect_uri_not_allowed")
}

func normalizeNativeGooglePlatform(platform string) string {
	return strings.ToLower(strings.TrimSpace(platform))
}

func uniqueNonEmptyStrings(values []string) []string {
	uniqueValues := make([]string, 0, len(values))
	seenValues := make(map[string]struct{}, len(values))
	for _, value := range values {
		trimmedValue := strings.TrimSpace(value)
		if trimmedValue == "" {
			continue
		}
		if _, exists := seenValues[trimmedValue]; exists {
			continue
		}
		seenValues[trimmedValue] = struct{}{}
		uniqueValues = append(uniqueValues, trimmedValue)
	}
	return uniqueValues
}

func readStringClaim(payload *idtoken.Payload, claim string) string {
	if payload == nil {
		return ""
	}
	value, _ := payload.Claims[claim].(string)
	return value
}

func readBoolClaim(payload *idtoken.Payload, claim string) bool {
	if payload == nil {
		return false
	}
	value, _ := payload.Claims[claim].(bool)
	return value
}

func validateSessionRequest(request *http.Request, config ServerConfig) (*sessionvalidator.Claims, error) {
	validator, validatorErr := sessionvalidator.New(sessionvalidator.Config{
		SigningKey: config.AppJWTSigningKey,
		Issuer:     config.AppJWTIssuer,
		CookieName: config.SessionCookieName,
	})
	if validatorErr != nil {
		return nil, validatorErr
	}
	return validator.ValidateRequest(request)
}

func sessionProfilePayload(userID string, userEmail string, userDisplayName string, userAvatarURL string, userRoles []string, expiresAt time.Time) gin.H {
	return gin.H{
		"user_id":    userID,
		"user_email": userEmail,
		"display":    userDisplayName,
		"avatar_url": userAvatarURL,
		"roles":      userRoles,
		"expires":    expiresAt,
	}
}

func accountProfilePayload(profile AccountProfile) gin.H {
	return gin.H{
		"user_id":    profile.UserID,
		"user_email": profile.UserEmail,
		"display":    profile.DisplayName,
		"avatar_url": profile.AvatarURL,
		"roles":      profile.Roles,
		"state":      profile.State,
	}
}

func challengePayload(challenge AccountChallenge) gin.H {
	payload := gin.H{
		"status":       "accepted",
		"account_id":   challenge.AccountID,
		"expires_unix": challenge.ExpiresUnix,
	}
	return payload
}

// BuildEmailChallengeURL puts the one-time token in the client-only fragment.
func BuildEmailChallengeURL(baseURL string, token string) (string, error) {
	challengeURL, parseErr := url.Parse(baseURL)
	if parseErr != nil {
		return "", fmt.Errorf("parse email challenge URL: %w", parseErr)
	}
	fragment := url.Values{}
	fragment.Set("token", token)
	challengeURL.Fragment = fragment.Encode()
	return challengeURL.String(), nil
}

func cancelPasswordSignup(ctx context.Context, store AccountManagementStore, tenantID string, accountID string) {
	if cancelErr := store.CancelPasswordSignup(ctx, tenantID, accountID); cancelErr != nil {
		logAuthError("auth.account.signup_cancel", cancelErr)
	}
}

func cancelAccountChallenge(ctx context.Context, store AccountManagementStore, tenantID string, challenge AccountChallenge) {
	if cancelErr := store.CancelAccountChallenge(ctx, tenantID, challenge.AccountID, challenge.Token); cancelErr != nil {
		logAuthError("auth.account.challenge_cancel", cancelErr)
	}
}

func effectiveDuration(value time.Duration, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func requireAccountManagementStore(contextGin *gin.Context, config ServerConfig, accountStore AccountManagementStore) (AccountManagementStore, bool) {
	return requireAccountStore(contextGin, config.AccountManagementEnabled, accountStore)
}

func requirePasswordRecoveryStore(contextGin *gin.Context, config ServerConfig, accountStore AccountManagementStore) (AccountManagementStore, bool) {
	return requireAccountStore(contextGin, config.AccountManagementEnabled || config.PasswordRecoveryEnabled, accountStore)
}

func requireAccountStore(contextGin *gin.Context, enabled bool, accountStore AccountManagementStore) (AccountManagementStore, bool) {
	if !enabled {
		contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorAccountManagementNotConfigured})
		return nil, false
	}
	if accountStore == nil {
		logAuthError("auth.account.store_missing", nil)
		contextGin.AbortWithStatus(http.StatusInternalServerError)
		return nil, false
	}
	return accountStore, true
}

func requirePasswordSignIn(contextGin *gin.Context, config ServerConfig) bool {
	if !config.PasswordAuthEnabled {
		contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorPasswordAuthNotConfigured})
		return false
	}
	return true
}

func activeSessionPayloadForClaims(contextGin *gin.Context, config ServerConfig, accountStore AccountManagementStore, tenantID string, claims *JwtCustomClaims) (gin.H, error) {
	profile, err := activeAccountProfileForSession(contextGin.Request.Context(), config, accountStore, tenantID, claims.GetUserID())
	if err != nil {
		return nil, err
	}
	return sessionProfilePayload(profile.UserID, profile.UserEmail, profile.DisplayName, profile.AvatarURL, profile.Roles, claims.GetExpiresAt()), nil
}

func activeSessionProfileForUser(contextGin *gin.Context, users UserStore, config ServerConfig, accountStore AccountManagementStore, tenantID, userID string) (authenticatedSessionProfile, error) {
	profile, err := activeAccountProfileForSession(contextGin.Request.Context(), config, accountStore, tenantID, userID)
	if err != nil {
		return authenticatedSessionProfile{}, err
	}
	return authenticatedSessionProfile{applicationUserID: profile.UserID, userEmail: profile.UserEmail, userDisplayName: profile.DisplayName, userAvatarURL: profile.AvatarURL, userRoles: profile.Roles}, nil
}

func activeAccountProfileForSession(ctx context.Context, config ServerConfig, accountStore AccountManagementStore, tenantID, userID string) (AccountProfile, error) {
	if accountStore == nil {
		return AccountProfile{}, fmt.Errorf("auth.account.store_missing")
	}
	profile, err := accountStore.ResolveAccountForUser(ctx, tenantID, userID)
	if err != nil {
		return AccountProfile{}, err
	}
	if profile.State == accountStateDisabled {
		return AccountProfile{}, ErrAccountDisabled
	}
	if profile.State != accountStateActive {
		return AccountProfile{}, ErrAccountNotActive
	}
	if err := requireAllowedAccount(ctx, config, accountStore, tenantID, profile); err != nil {
		return AccountProfile{}, err
	}
	return profile, nil
}

// requireAllowedAccount applies the current allowed users to an account that already has access.
// A linked password can have a different email from the account. Password sign-in accepts that email,
// so a listed password email also keeps the account allowed.
func requireAllowedAccount(ctx context.Context, config ServerConfig, accountStore AccountManagementStore, tenantID string, profile AccountProfile) error {
	if isAllowedUser(profile.UserEmail, config.AllowedUsers) {
		return nil
	}
	identities, err := accountStore.AccountIdentities(ctx, tenantID, profile.AccountID)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		if identity.Provider == accountProviderPassword && isAllowedUser(identity.ProviderID, config.AllowedUsers) {
			return nil
		}
	}
	return ErrAccountNotAllowed
}

// isInactiveAccountSessionError reports whether an account can no longer use its existing sessions and grants.
func isInactiveAccountSessionError(err error) bool {
	return errors.Is(err, ErrAccountNotAllowed) || errors.Is(err, ErrAccountDisabled) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrAccountNotFound) || errors.Is(err, ErrAccountInvalidID)
}

func currentAccountProfile(contextGin *gin.Context, registry TenantRegistry, accountStore AccountManagementStore) (string, ServerConfig, AccountProfile, AccountManagementStore, bool) {
	tenantID, resolved := resolveTenantIDRequired(contextGin, registry)
	if !resolved {
		contextGin.AbortWithStatus(http.StatusInternalServerError)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	config := registry.Config(tenantID)
	store, ok := requireAccountManagementStore(contextGin, config, accountStore)
	if !ok {
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	claimsValue, exists := contextGin.Get("auth_claims")
	if !exists {
		contextGin.AbortWithStatus(http.StatusUnauthorized)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	claims, ok := claimsValue.(*JwtCustomClaims)
	if !ok {
		contextGin.AbortWithStatus(http.StatusUnauthorized)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	profile, profileErr := store.ResolveAccountForUser(contextGin.Request.Context(), tenantID, claims.GetUserID())
	if profileErr != nil {
		writeAccountError(contextGin, profileErr)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	return tenantID, config, profile, store, true
}

func currentAccountContext(contextGin *gin.Context, registry TenantRegistry, accountStore AccountManagementStore) (string, ServerConfig, string, AccountManagementStore, bool) {
	tenantID, config, profile, store, ok := activeAccountContext(contextGin, registry, accountStore)
	return tenantID, config, profile.AccountID, store, ok
}

func activeAccountContext(contextGin *gin.Context, registry TenantRegistry, accountStore AccountManagementStore) (string, ServerConfig, AccountProfile, AccountManagementStore, bool) {
	tenantID, config, profile, store, ok := currentAccountProfile(contextGin, registry, accountStore)
	if !ok {
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	if profile.State == accountStateDisabled {
		writeAccountError(contextGin, ErrAccountDisabled)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	if profile.State != accountStateActive {
		writeAccountError(contextGin, ErrAccountNotActive)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	if err := requireAllowedAccount(contextGin.Request.Context(), config, store, tenantID, profile); err != nil {
		writeAccountError(contextGin, err)
		return "", ServerConfig{}, AccountProfile{}, nil, false
	}
	return tenantID, config, profile, store, true
}

// currentAccountDisableContext does not apply the allowed users, so a removed user can still disable the account.
func currentAccountDisableContext(contextGin *gin.Context, registry TenantRegistry, accountStore AccountManagementStore) (string, ServerConfig, string, AccountManagementStore, bool) {
	tenantID, config, profile, store, ok := currentAccountProfile(contextGin, registry, accountStore)
	if !ok {
		return "", ServerConfig{}, "", nil, false
	}
	switch profile.State {
	case accountStateActive, accountStateDisabling, accountStateDisabled:
		return tenantID, config, profile.AccountID, store, true
	default:
		writeAccountError(contextGin, ErrAccountNotActive)
		return "", ServerConfig{}, "", nil, false
	}
}

func resolveAppleStartTenantID(contextGin *gin.Context, registry TenantRegistry) (string, bool) {
	queryTenantID := strings.TrimSpace(contextGin.Query("tenant_id"))
	if queryTenantID != "" {
		if _, exists := registry.ConfigByID(queryTenantID); exists {
			return queryTenantID, true
		}
		return "", false
	}
	return resolveTenantIDRequired(contextGin, registry)
}

func writeAccountError(contextGin *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrTransientCapacity):
		contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
	case errors.Is(err, ErrAuthenticationRateLimited):
		contextGin.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate_limited"})
	case errors.Is(err, ErrAccountExists):
		contextGin.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": errorAccountExists})
	case errors.Is(err, ErrPasswordInvitationInvalid):
		contextGin.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_password_invitation"})
	case errors.Is(err, ErrPasswordInvitationNotAllowed), errors.Is(err, ErrAccountNotAllowed):
		contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorUserNotAllowed})
	case errors.Is(err, ErrAccountChallengeInvalid):
		contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAccountChallengeInvalid})
	case errors.Is(err, ErrAccountLastIdentity):
		contextGin.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": errorAccountLastIdentity})
	case errors.Is(err, ErrAccountDisabled):
		contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorAccountDisabled})
	case errors.Is(err, ErrAccountNotActive):
		contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorAccountNotActive})
	case errors.Is(err, ErrAccountInvalidID):
		contextGin.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": errorAccountNotActive})
	case errors.Is(err, ErrPasswordCredentialInvalid):
		contextGin.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorPasswordCredentialInvalid})
	case errors.Is(err, ErrAccountNotFound):
		contextGin.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "account_not_found"})
	default:
		logAuthError("auth.account.error", err)
		contextGin.AbortWithStatus(http.StatusInternalServerError)
	}
}

func consumeBrowserNonce(contextGin *gin.Context, nonces NonceStore, tenantID string, nonceToken string, payload *idtoken.Payload) error {
	nonceClaim := strings.TrimSpace(readStringClaim(payload, "nonce"))
	issuedNonceToken := strings.TrimSpace(nonceToken)
	if nonceClaim == "" {
		return fmt.Errorf("%w: missing google nonce claim", ErrNonceNotFound)
	}
	expectedHashedNonce := hashOpaque(issuedNonceToken)
	nonceMatchesInbound := nonceClaim == issuedNonceToken
	nonceMatchesHashed := nonceClaim == expectedHashedNonce
	if !nonceMatchesInbound && !nonceMatchesHashed {
		return fmt.Errorf("%w: google nonce claim mismatch", ErrNonceNotFound)
	}
	return nonces.Consume(contextGin.Request.Context(), tenantID, issuedNonceToken)
}

func finalizeAccountLogin(
	contextGin *gin.Context,
	users UserStore,
	refreshTokens RefreshTokenStore,
	clock Clock,
	config ServerConfig,
	tenantID string,
	profile AccountProfile,
) error {
	responsePayload, finalizeErr := finalizeAccountLoginPayload(contextGin, users, refreshTokens, clock, config, tenantID, profile)
	if finalizeErr != nil {
		return finalizeErr
	}
	writeAuthenticatedProfile(contextGin, responsePayload)
	return nil
}

func finalizeAccountLoginPayload(
	contextGin *gin.Context,
	users UserStore,
	refreshTokens RefreshTokenStore,
	clock Clock,
	config ServerConfig,
	tenantID string,
	profile AccountProfile,
) (gin.H, error) {
	if profile.State == accountStateDisabled {
		return nil, ErrAccountDisabled
	}
	if profile.State != accountStateActive {
		return nil, ErrAccountNotActive
	}
	if validateErr := validateOpaqueAccountID(profile.AccountID); validateErr != nil {
		return nil, validateErr
	}
	applicationUserID, userRoles, upsertErr := users.UpsertAccountUser(
		contextGin.Request.Context(),
		tenantID,
		profile.AccountID,
		profile.UserEmail,
		profile.DisplayName,
		profile.AvatarURL,
	)
	if upsertErr != nil || applicationUserID == "" {
		if upsertErr != nil {
			return nil, fmt.Errorf("auth.login.account.user_store: %w", upsertErr)
		}
		return nil, fmt.Errorf("auth.login.account.user_store: empty_user_id")
	}
	return finalizeAuthenticatedSessionPayload(contextGin, refreshTokens, clock, config, tenantID, authenticatedSessionProfile{
		applicationUserID: applicationUserID,
		userEmail:         profile.UserEmail,
		userDisplayName:   profile.DisplayName,
		userAvatarURL:     profile.AvatarURL,
		userRoles:         userRoles,
	})
}

func finalizeAuthenticatedSessionPayload(
	contextGin *gin.Context,
	refreshTokens RefreshTokenStore,
	clock Clock,
	config ServerConfig,
	tenantID string,
	profile authenticatedSessionProfile,
) (gin.H, error) {
	sessionToken, sessionExpiresAt, mintErr := MintAppJWT(
		clock,
		tenantID,
		profile.applicationUserID,
		profile.userEmail,
		profile.userDisplayName,
		profile.userAvatarURL,
		profile.userRoles,
		config.AppJWTIssuer,
		config.AppJWTSigningKey,
		config.SessionTTL,
	)
	if mintErr != nil {
		return nil, fmt.Errorf("%w: %w", errGoogleLoginMintJWT, mintErr)
	}
	refreshDeadline := clock.Now().UTC().Add(config.RefreshTTL)
	_, refreshOpaque, issueErr := refreshTokens.Issue(contextGin.Request.Context(), tenantID, profile.applicationUserID, refreshDeadline.Unix(), "")
	if issueErr != nil || strings.TrimSpace(refreshOpaque) == "" {
		if issueErr != nil {
			return nil, fmt.Errorf("%w: %w", errGoogleLoginIssueRefresh, issueErr)
		}
		return nil, fmt.Errorf("%w: empty_token", errGoogleLoginIssueRefresh)
	}
	writeSessionCookie(contextGin, config, sessionToken, sessionExpiresAt)
	writeRefreshCookie(contextGin, config, refreshOpaque, refreshDeadline)
	return gin.H{
		"user_id":    profile.applicationUserID,
		"user_email": profile.userEmail,
		"display":    profile.userDisplayName,
		"avatar_url": profile.userAvatarURL,
		"roles":      profile.userRoles,
	}, nil
}

func writeAuthenticatedProfile(contextGin *gin.Context, responsePayload gin.H) {
	contextGin.JSON(http.StatusOK, responsePayload)
}

func writeAppleCallbackSuccess(contextGin *gin.Context, statePayload appleOAuthState, responsePayload gin.H) {
	if strings.TrimSpace(statePayload.ReturnTo) != "" {
		contextGin.Redirect(http.StatusSeeOther, statePayload.ReturnTo)
		return
	}
	writeAuthenticatedProfile(contextGin, responsePayload)
}

func writeSessionCookie(contextGin *gin.Context, configuration ServerConfig, sessionToken string, expiresAt time.Time) {
	secure := !configuration.AllowInsecureHTTP
	http.SetCookie(contextGin.Writer, &http.Cookie{
		Name:     configuration.SessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		Domain:   configuration.CookieDomain,
		Expires:  expiresAt,
		Secure:   secure,
		HttpOnly: true,
		SameSite: configuration.SameSiteMode,
	})
}

func writeRefreshCookie(contextGin *gin.Context, configuration ServerConfig, opaque string, expiresAt time.Time) {
	secure := !configuration.AllowInsecureHTTP
	http.SetCookie(contextGin.Writer, &http.Cookie{
		Name:     configuration.RefreshCookieName,
		Value:    opaque,
		Path:     "/auth",
		Domain:   configuration.CookieDomain,
		Expires:  expiresAt,
		Secure:   secure,
		HttpOnly: true,
		SameSite: configuration.SameSiteMode,
	})
}

func clearCookie(contextGin *gin.Context, configuration ServerConfig, name string, path string) {
	clearCookieVariants(contextGin, configuration, name, path)
}

func clearCookieVariants(contextGin *gin.Context, configuration ServerConfig, name string, path string) {
	secure := !configuration.AllowInsecureHTTP
	domains := []string{configuration.CookieDomain}
	if configuration.CookieDomain != "" {
		domains = append(domains, "")
	}
	for _, domain := range domains {
		http.SetCookie(contextGin.Writer, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     path,
			Domain:   domain,
			MaxAge:   -1,
			Secure:   secure,
			HttpOnly: true,
			SameSite: configuration.SameSiteMode,
		})
	}
}

func refreshCookieCandidates(request *http.Request, cookieName string) []string {
	if request == nil {
		return nil
	}
	trimmedName := strings.TrimSpace(cookieName)
	if trimmedName == "" {
		return nil
	}
	parsedCookies := request.Cookies()
	if len(parsedCookies) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(parsedCookies))
	for _, cookie := range parsedCookies {
		if cookie == nil {
			continue
		}
		if cookie.Name != trimmedName {
			continue
		}
		trimmedValue := strings.TrimSpace(cookie.Value)
		if trimmedValue == "" {
			continue
		}
		candidates = append(candidates, trimmedValue)
	}
	return candidates
}

func isUnauthorizedRefreshTokenError(err error) bool {
	return errors.Is(err, ErrRefreshTokenEmptyOpaque) ||
		errors.Is(err, ErrRefreshTokenNotFound) ||
		errors.Is(err, ErrRefreshTokenExpired)
}

func isAllowedUser(userEmail string, allowedUsers map[string]struct{}) bool {
	if allowedUsers == nil {
		return true
	}
	normalizedEmail := normalizeUserEmail(userEmail)
	if normalizedEmail == "" {
		return false
	}
	_, allowed := allowedUsers[normalizedEmail]
	return allowed
}

func normalizeUserEmail(userEmail string) string {
	return strings.ToLower(strings.TrimSpace(userEmail))
}
