package authkit

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	// ConsolePasswordConfirmationsPath verifies a linked password for a pending owner confirmation.
	ConsolePasswordConfirmationsPath = accountProfilePath + "/password/confirmations"
	// ConsoleCSRFHeader is required on privileged console browser mutations.
	ConsoleCSRFHeader               = "X-TAuth-CSRF"
	consoleProofAudience            = "tauth.console.session-key-confirmation"
	consoleConfirmationCookiePrefix = "tauth_console_confirmation_"
	consoleConfirmationCookiePath   = "/api/management/tenants"
	consoleConfirmationError        = "confirmation_invalid"
	consoleProofLifetime            = 5 * time.Minute
)

// ErrConsoleConfirmationInvalid indicates an absent, expired, or mismatched proof.
var ErrConsoleConfirmationInvalid = errors.New("auth.console.confirmation_invalid")

// ConsoleConfirmation is a recent provider verification for an existing owner account.
type ConsoleConfirmation struct {
	Method       string
	ConfirmedAt  time.Time
	identityHash string
}

// MatchesIdentity reports whether the confirmed provider identity is still linked.
func (proof ConsoleConfirmation) MatchesIdentity(identity AccountIdentity) bool {
	return matchesConfirmedIdentity(proof.Method, proof.identityHash, identity)
}

func matchesConfirmedIdentity(method, identityHash string, identity AccountIdentity) bool {
	return identity.Provider == method && subtle.ConstantTimeCompare([]byte(identityHash), []byte(hashOpaque(identity.ProviderID))) == 1
}

type consoleConfirmationClaims struct {
	jwt.RegisteredClaims
	Method            string `json:"method"`
	IdentityHash      string `json:"identity_hash"`
	ProviderBinding   string `json:"provider_binding,omitempty"`
	ConfirmedUnixNano int64  `json:"confirmed_unix_nano"`
}

type consolePasswordConfirmationInput struct {
	ReauthenticationID string `json:"reauthentication_id"`
	Email              string `json:"email"`
	Password           string `json:"password"`
}

// ReadConsoleConfirmation validates the proof for the already authenticated console caller and pending challenge.
func ReadConsoleConfirmation(request *http.Request, config ServerConfig, subject, reauthenticationID string, challengeCreatedAt, now time.Time) (ConsoleConfirmation, error) {
	if config.TenantID != tenants.ConsoleTenantID || !validConsoleChallengeID(reauthenticationID) || subject == "" {
		return ConsoleConfirmation{}, ErrConsoleConfirmationInvalid
	}
	cookie, err := request.Cookie(consoleConfirmationCookiePrefix + reauthenticationID)
	if err != nil {
		return ConsoleConfirmation{}, ErrConsoleConfirmationInvalid
	}
	var claims consoleConfirmationClaims
	_, err = jwt.ParseWithClaims(cookie.Value, &claims, func(*jwt.Token) (any, error) {
		return config.AppJWTSigningKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(config.AppJWTIssuer), jwt.WithAudience(consoleProofAudience), jwt.WithSubject(subject), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || claims.ID != reauthenticationID || claims.IdentityHash == "" ||
		!consoleConfirmationMethodEnabled(config, claims.Method) || claims.ProviderBinding != consoleConfirmationProviderBinding(config, claims.Method) {
		return ConsoleConfirmation{}, ErrConsoleConfirmationInvalid
	}
	confirmedAt := time.Unix(0, claims.ConfirmedUnixNano).UTC()
	if confirmedAt.Before(challengeCreatedAt) || confirmedAt.After(now) || !now.Before(confirmedAt.Add(consoleProofLifetime)) {
		return ConsoleConfirmation{}, ErrConsoleConfirmationInvalid
	}
	return ConsoleConfirmation{Method: claims.Method, ConfirmedAt: confirmedAt, identityHash: claims.IdentityHash}, nil
}

func consoleConfirmationMethodEnabled(config ServerConfig, method string) bool {
	switch method {
	case accountProviderPassword:
		return config.PasswordAuthEnabled
	case accountProviderApple:
		return config.AppleOAuth.signInEnabled()
	default:
		return false
	}
}

func consoleConfirmationProviderBinding(config ServerConfig, method string) string {
	if method != accountProviderApple {
		return ""
	}
	return hashOpaque(fmt.Sprintf("%s:apple:%q:%q", consoleProofAudience, config.AppleOAuth.ClientID, config.AppleOAuth.TeamID))
}

func validConsoleChallengeID(id string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(decoded) == 16 && id == base64.RawURLEncoding.EncodeToString(decoded)
}

func issueConsoleConfirmation(ctx *gin.Context, config ServerConfig, subject, reauthenticationID string, identity AccountIdentity, confirmedAt time.Time) error {
	claims := consoleConfirmationClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: config.AppJWTIssuer, Subject: subject, Audience: jwt.ClaimStrings{consoleProofAudience},
			ExpiresAt: jwt.NewNumericDate(confirmedAt.Add(consoleProofLifetime)), ID: reauthenticationID,
		},
		Method:            identity.Provider,
		IdentityHash:      hashOpaque(identity.ProviderID),
		ProviderBinding:   consoleConfirmationProviderBinding(config, identity.Provider),
		ConfirmedUnixNano: confirmedAt.UnixNano(),
	}
	value, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(config.AppJWTSigningKey)
	if err != nil {
		return fmt.Errorf("%w: sign: %w", ErrConsoleConfirmationInvalid, err)
	}
	setConsoleProofCookie(ctx, config.SameSiteMode, consoleConfirmationCookiePrefix+reauthenticationID, value, consoleConfirmationCookiePath, int(consoleProofLifetime.Seconds()))
	return nil
}

func setConsoleProofCookie(ctx *gin.Context, sameSite http.SameSite, name, value, path string, maxAge int) {
	http.SetCookie(ctx.Writer, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: sameSite,
	})
}

type consoleProviderActions struct {
	registry    TenantRegistry
	accounts    AccountManagementStore
	credentials PasswordCredentialStore
	nonces      NonceStore
	clock       Clock
}

func (actions consoleProviderActions) mount(routes *gin.RouterGroup) {
	if _, exists := actions.registry.ConfigByID(tenants.ConsoleTenantID); !exists {
		return
	}
	routes.POST(strings.TrimPrefix(ConsolePasswordConfirmationsPath, accountProfilePath), actions.authorize, actions.confirmPassword)
	routes.POST(strings.TrimPrefix(ConsoleLinkAuthorizationsPath, accountProfilePath), actions.authorize, actions.authorizeLink)
	routes.POST(strings.TrimPrefix(ConsoleAppleAuthorizationsPath, accountProfilePath), actions.authorize, actions.authorizeApple)
	routes.POST(strings.TrimPrefix(ConsoleAppleLinksPath, accountProfilePath), actions.authorize, actions.linkApple)
}

func (actions consoleProviderActions) authorize(ctx *gin.Context) {
	ctx.Header("Cache-Control", "no-store")
	tenantID, resolved := resolveTenantIDRequired(ctx, actions.registry)
	if !resolved || tenantID != tenants.ConsoleTenantID {
		ctx.AbortWithStatus(http.StatusNotFound)
		return
	}
	config := actions.registry.Config(tenantID)
	if !isConsoleOrigin(ctx.Request, config) || ctx.GetHeader(ConsoleCSRFHeader) != "1" {
		ctx.AbortWithStatus(http.StatusForbidden)
		return
	}
	ctx.Next()
}

func isConsoleOrigin(request *http.Request, config ServerConfig) bool {
	origins := request.Header.Values("Origin")
	return len(config.TenantOrigins) == 1 && len(origins) == 1 && origins[0] == config.TenantOrigins[0]
}

func (actions consoleProviderActions) currentAccount(ctx *gin.Context) (ServerConfig, AccountProfile, bool) {
	_, config, account, _, ok := currentAccountProfile(ctx, actions.registry, actions.accounts)
	if !ok {
		return ServerConfig{}, AccountProfile{}, false
	}
	if account.State != accountStateActive {
		writeAccountError(ctx, ErrAccountNotActive)
		return ServerConfig{}, AccountProfile{}, false
	}
	return config, account, true
}

func (actions consoleProviderActions) confirmPassword(ctx *gin.Context) {
	config, account, ok := actions.currentAccount(ctx)
	if !ok || !requirePasswordSignIn(ctx, config) {
		return
	}
	var input consolePasswordConfirmationInput
	if !decodeAuthJSON(ctx.Request.Body, &input) || !validConsoleChallengeID(input.ReauthenticationID) || input.Password == "" {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	identity, ok := actions.confirmLinkedPassword(ctx, config, account, input.Email, input.Password)
	if !ok {
		return
	}
	if err := issueConsoleConfirmation(ctx, config, account.UserID, input.ReauthenticationID, identity, actions.clock.Now()); err != nil {
		logAuthError("auth.console.confirmation.sign", err)
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func (actions consoleProviderActions) confirmLinkedPassword(ctx *gin.Context, config ServerConfig, account AccountProfile, suppliedEmail, password string) (AccountIdentity, bool) {
	if actions.credentials == nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return AccountIdentity{}, false
	}
	email, err := normalizePasswordEmail(suppliedEmail)
	if err != nil {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_email"})
		return AccountIdentity{}, false
	}
	identities, err := actions.accounts.AccountIdentities(ctx.Request.Context(), config.TenantID, account.AccountID)
	if err != nil {
		writeAccountError(ctx, err)
		return AccountIdentity{}, false
	}
	linked := false
	for _, identity := range identities {
		if identity.Provider == accountProviderPassword && identity.ProviderID == email {
			linked = true
			break
		}
	}
	if !linked {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return AccountIdentity{}, false
	}
	requestContext := withRequestSource(ctx.Request.Context(), ctx.Request)
	credential, err := actions.credentials.AuthenticatePassword(requestContext, config.TenantID, email, password)
	if errors.Is(err, ErrAuthenticationRateLimited) {
		ctx.Header("Retry-After", strconv.Itoa(AuthenticationRetryAfter(err)))
		ctx.AbortWithStatus(http.StatusTooManyRequests)
		return AccountIdentity{}, false
	}
	if err != nil && !errors.Is(err, ErrPasswordCredentialInvalid) {
		writeAccountError(ctx, err)
		return AccountIdentity{}, false
	}
	if credential.AccountID != account.AccountID || err != nil {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return AccountIdentity{}, false
	}
	return AccountIdentity{Provider: accountProviderPassword, ProviderID: email}, true
}
