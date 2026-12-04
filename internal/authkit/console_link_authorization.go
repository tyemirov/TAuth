package authkit

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	// ConsoleLinkAuthorizationsPath confirms a linked identity before enrolling a new one.
	ConsoleLinkAuthorizationsPath = accountProfilePath + "/link-authorizations"
	consoleLinkAudience           = "tauth.console.link-authorization"
	consoleLinkCookiePrefix       = "tauth_console_link_authorization_"
	consoleLinkRequired           = "link_authorization_required"
)

type consoleLinkAuthorizationInput struct {
	Provider      string `json:"provider"`
	Method        string `json:"method"`
	GoogleIDToken string `json:"google_id_token"`
	NonceToken    string `json:"nonce_token"`
	Email         string `json:"email"`
	Password      string `json:"password"`
}

type consoleLinkClaims struct {
	jwt.RegisteredClaims
	Target        string `json:"target"`
	TargetBinding string `json:"target_binding"`
	Method        string `json:"method"`
	MethodBinding string `json:"method_binding"`
	IdentityHash  string `json:"identity_hash"`
}

func (actions consoleProviderActions) authorizeLink(ctx *gin.Context) {
	config, account, ok := actions.currentAccount(ctx)
	if !ok {
		return
	}
	var input consoleLinkAuthorizationInput
	if !decodeAuthJSON(ctx.Request.Body, &input) || (input.Method != accountProviderGoogle && input.Method != accountProviderPassword) {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if consoleLinkProviderBinding(config, input.Provider) == "" || consoleLinkProviderBinding(config, input.Method) == "" {
		ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": consoleLinkRequired})
		return
	}
	var identity AccountIdentity
	switch input.Method {
	case accountProviderGoogle:
		if input.GoogleIDToken == "" || input.NonceToken == "" || input.Email != "" || input.Password != "" {
			ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		identity, ok = actions.confirmLinkedGoogle(ctx, config, account, input.GoogleIDToken, input.NonceToken)
	case accountProviderPassword:
		if input.Email == "" || input.Password == "" || input.GoogleIDToken != "" || input.NonceToken != "" {
			ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		identity, ok = actions.confirmLinkedPassword(ctx, config, account, input.Email, input.Password)
	}
	if !ok {
		return
	}
	if err := actions.issueLinkAuthorization(ctx, config, account.UserID, input.Provider, identity); err != nil {
		if errors.Is(err, ErrTransientCapacity) {
			ctx.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
			return
		}
		logAuthError("auth.console.link_authorization.issue", err)
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func (actions consoleProviderActions) confirmLinkedGoogle(ctx *gin.Context, config ServerConfig, account AccountProfile, token, nonce string) (AccountIdentity, bool) {
	store, ok := actions.accounts.(*DatabaseUserStore)
	if !ok {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return AccountIdentity{}, false
	}
	requestContext := ctx.Request.Context()
	validator, err := resolveGoogleValidator(requestContext)
	if err != nil {
		logAuthError("auth.console.link_authorization.validator_init", err)
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return AccountIdentity{}, false
	}
	payload, verified, err := validateGoogleIdentityToken(requestContext, validator, token, config.GoogleWebClientID)
	if err != nil || verified.Sub == "" || verified.Email == "" || !verified.EmailVerified {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return AccountIdentity{}, false
	}
	now := actions.clock.Now()
	issuedAt := time.Unix(payload.IssuedAt, 0)
	if payload.IssuedAt <= 0 || issuedAt.After(now) || !now.Before(issuedAt.Add(consoleProofLifetime)) {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return AccountIdentity{}, false
	}
	if err := consumeBrowserNonce(ctx, actions.nonces, config.TenantID, nonce, payload); err != nil {
		if errors.Is(err, ErrNonceNotFound) || errors.Is(err, ErrNonceExpired) {
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
			return AccountIdentity{}, false
		}
		logAuthError("auth.console.link_authorization.consume_google", err)
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return AccountIdentity{}, false
	}
	linked, err := store.ConfirmConsoleGoogleIdentity(requestContext, account.UserID, GoogleAccountIdentity{Subject: verified.Sub, UserEmail: verified.Email})
	if err != nil {
		writeAccountError(ctx, err)
		return AccountIdentity{}, false
	}
	if !linked {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return AccountIdentity{}, false
	}
	return AccountIdentity{Provider: accountProviderGoogle, ProviderID: verified.Sub}, true
}

func (actions consoleProviderActions) issueLinkAuthorization(ctx *gin.Context, config ServerConfig, subject, target string, identity AccountIdentity) error {
	targetBinding := consoleLinkProviderBinding(config, target)
	methodBinding := consoleLinkProviderBinding(config, identity.Provider)
	if targetBinding == "" || methodBinding == "" {
		return ErrConsoleConfirmationInvalid
	}
	nonce, err := actions.nonces.Issue(ctx.Request.Context(), config.TenantID)
	if err != nil {
		return err
	}
	now := actions.clock.Now()
	claims := consoleLinkClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: config.AppJWTIssuer, Subject: subject, Audience: jwt.ClaimStrings{consoleLinkAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(consoleProofLifetime)), IssuedAt: jwt.NewNumericDate(now), ID: nonce,
		},
		Target: target, TargetBinding: targetBinding, Method: identity.Provider, MethodBinding: methodBinding,
		IdentityHash: hashOpaque(identity.ProviderID),
	}
	value, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(config.AppJWTSigningKey)
	if err != nil {
		return fmt.Errorf("sign console link authorization: %w", err)
	}
	setConsoleProofCookie(ctx, config.SameSiteMode, consoleLinkCookiePrefix+target, value, accountProfilePath, int(consoleProofLifetime.Seconds()))
	return nil
}

func (actions consoleProviderActions) requireLinkAuthorization(ctx *gin.Context, config ServerConfig, account AccountProfile, target string) bool {
	if config.TenantID != tenants.ConsoleTenantID {
		return true
	}
	ctx.Header("Cache-Control", "no-store")
	var claims consoleLinkClaims
	if !isConsoleOrigin(ctx.Request, config) || !readLinkAuthorization(ctx.Request, config, account.UserID, target, actions.clock.Now(), &claims) {
		ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": consoleLinkRequired})
		return false
	}
	identities, err := actions.accounts.AccountIdentities(ctx.Request.Context(), config.TenantID, account.AccountID)
	if err != nil {
		writeAccountError(ctx, err)
		return false
	}
	linked := slices.ContainsFunc(identities, func(identity AccountIdentity) bool {
		return matchesConfirmedIdentity(claims.Method, claims.IdentityHash, identity)
	})
	if !linked {
		ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": consoleLinkRequired})
		return false
	}
	if err := actions.nonces.Consume(ctx.Request.Context(), config.TenantID, claims.ID); err != nil {
		if errors.Is(err, ErrNonceNotFound) || errors.Is(err, ErrNonceExpired) {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": consoleLinkRequired})
			return false
		}
		logAuthError("auth.console.link_authorization.consume", err)
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return false
	}
	setConsoleProofCookie(ctx, config.SameSiteMode, consoleLinkCookiePrefix+target, "", accountProfilePath, -1)
	return true
}

func readLinkAuthorization(request *http.Request, config ServerConfig, subject, target string, now time.Time, claims *consoleLinkClaims) bool {
	cookie, err := request.Cookie(consoleLinkCookiePrefix + target)
	if err != nil {
		return false
	}
	_, err = jwt.ParseWithClaims(cookie.Value, claims, func(*jwt.Token) (any, error) {
		return config.AppJWTSigningKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(config.AppJWTIssuer), jwt.WithAudience(consoleLinkAudience),
		jwt.WithSubject(subject), jwt.WithIssuedAt(), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || claims.IssuedAt == nil || !validConsoleLinkID(claims.ID) || claims.IdentityHash == "" || claims.Target != target {
		return false
	}
	targetBinding := consoleLinkProviderBinding(config, target)
	methodBinding := consoleLinkProviderBinding(config, claims.Method)
	return targetBinding != "" && methodBinding != "" && claims.TargetBinding == targetBinding && claims.MethodBinding == methodBinding
}

func consoleLinkProviderBinding(config ServerConfig, provider string) string {
	switch provider {
	case accountProviderGoogle:
		if strings.TrimSpace(config.GoogleWebClientID) != "" {
			return hashOpaque(fmt.Sprintf("%s:google:%q", consoleLinkAudience, config.GoogleWebClientID))
		}
	case accountProviderApple:
		if config.AppleOAuth.signInEnabled() {
			return hashOpaque(fmt.Sprintf("%s:apple:%q:%q", consoleLinkAudience, config.AppleOAuth.ClientID, config.AppleOAuth.TeamID))
		}
	case accountProviderPassword:
		if config.PasswordAuthEnabled {
			return hashOpaque(consoleLinkAudience + ":password")
		}
	}
	return ""
}
