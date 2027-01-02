package authkit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// NativeAppleConfigPath returns the Apple sign-in settings for one native platform.
	NativeAppleConfigPath = "/auth/apple/native/config"
	// AndroidAppleSessionsPath exchanges an Android authorization code for a session.
	AndroidAppleSessionsPath = "/auth/apple/native/sessions"

	androidApplePlatform = "android"
	// androidAppleCodeLifetime covers only the return from the browser to the application.
	androidAppleCodeLifetime = time.Minute

	androidRedirectURIField     = "redirect_uri"
	androidStateField           = "state"
	androidChallengeField       = "code_challenge"
	androidChallengeMethodField = "code_challenge_method"
	androidResultCode           = "code"
	androidResultError          = "error"

	errorAndroidRedirectURIInvalid = "invalid_redirect_uri"
	errorAndroidCodeInvalid        = "invalid_authorization_code"
)

var (
	errAndroidAppleCodeInvalid = errors.New("auth.apple.android_code_invalid")
	errAndroidAppleCodeCipher  = errors.New("auth.apple.android_code_cipher_unavailable")
	androidVerifierPattern     = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// androidAppleAuthorization is the application half of one Android login transaction.
// TAuth keeps these values in its signed Apple state. Apple and the browser can read that state.
type androidAppleAuthorization struct {
	RedirectURI   string
	CodeChallenge string
	State         string
}

// parseAndroidAppleAuthorization returns an empty value for a request without Android fields.
func parseAndroidAppleAuthorization(query url.Values) (androidAppleAuthorization, bool) {
	present := 0
	for _, field := range []string{androidRedirectURIField, androidStateField, androidChallengeField, androidChallengeMethodField} {
		if query.Has(field) {
			present++
		}
	}
	if present == 0 {
		return androidAppleAuthorization{}, true
	}
	authorization := androidAppleAuthorization{
		RedirectURI: query.Get(androidRedirectURIField), CodeChallenge: query.Get(androidChallengeField), State: query.Get(androidStateField),
	}
	return authorization, present == 4 && !query.Has("return_to") && query.Get(androidChallengeMethodField) == googleCodeChallengeMethodS256 && authorization.valuesValid()
}

func (authorization androidAppleAuthorization) requested() bool {
	return authorization != androidAppleAuthorization{}
}

func (authorization androidAppleAuthorization) valuesValid() bool {
	return loginOpaqueValid(authorization.CodeChallenge) && loginOpaqueValid(authorization.State)
}

func (authorization androidAppleAuthorization) registered(config ServerConfig) bool {
	return slices.Contains(config.AppleOAuth.AndroidRedirectURIs, authorization.RedirectURI)
}

// returnResult sends one code or one error to the registered application address.
func (authorization androidAppleAuthorization) returnResult(ctx *gin.Context, name, value string) {
	result := url.Values{name: {value}, androidStateField: {authorization.State}}
	ctx.Redirect(http.StatusSeeOther, authorization.RedirectURI+"?"+result.Encode())
}

// androidAppleCode is the sealed content of a one-time authorization code.
type androidAppleCode struct {
	AccountID   string `json:"account_id"`
	Nonce       string `json:"nonce"`
	ExpiresUnix int64  `json:"expires_unix"`
}

// androidAppleCodeBinding ties a code to its tenant, application address, and PKCE challenge.
// A request with any other value cannot open the code.
func androidAppleCodeBinding(tenantID, redirectURI, challenge string) string {
	binding, _ := json.Marshal([]string{"apple_android_code", tenantID, redirectURI, challenge})
	return string(binding)
}

// androidAppleCodes issues and redeems single-use authorization codes for Android applications.
type androidAppleCodes struct {
	accounts AccountManagementStore
	nonces   NonceStore
	clock    Clock
}

func (codes androidAppleCodes) cipher() (ProviderGrantCipher, error) {
	store, ok := codes.accounts.(*DatabaseUserStore)
	if !ok || store.providerGrantCipher == nil {
		return nil, errAndroidAppleCodeCipher
	}
	return store.providerGrantCipher, nil
}

func (codes androidAppleCodes) issue(ctx context.Context, tenantID, accountID string, authorization androidAppleAuthorization) (string, error) {
	cipher, err := codes.cipher()
	if err != nil {
		return "", err
	}
	nonce, err := codes.nonces.Issue(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("auth.apple.android_code_issue: %w", err)
	}
	encoded, _ := json.Marshal(androidAppleCode{AccountID: accountID, Nonce: nonce, ExpiresUnix: codes.clock.Now().Add(androidAppleCodeLifetime).Unix()})
	sealed, err := cipher.SealAuthorizationCode(androidAppleCodeBinding(tenantID, authorization.RedirectURI, authorization.CodeChallenge), encoded)
	if err != nil {
		return "", fmt.Errorf("auth.apple.android_code_seal: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// redeem opens the code before it consumes the nonce, so a rejected request cannot spend a valid code.
func (codes androidAppleCodes) redeem(ctx context.Context, tenantID string, exchange androidAppleExchange) (string, error) {
	cipher, err := codes.cipher()
	if err != nil {
		return "", err
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(exchange.Code)
	if err != nil {
		return "", fmt.Errorf("%w: encoding", errAndroidAppleCodeInvalid)
	}
	encoded, err := cipher.OpenAuthorizationCode(androidAppleCodeBinding(tenantID, exchange.RedirectURI, hashOpaque(exchange.CodeVerifier)), sealed)
	if err != nil {
		return "", fmt.Errorf("%w: open: %w", errAndroidAppleCodeInvalid, err)
	}
	var code androidAppleCode
	if err := json.Unmarshal(encoded, &code); err != nil {
		return "", fmt.Errorf("%w: content: %w", errAndroidAppleCodeInvalid, err)
	}
	if code.ExpiresUnix <= codes.clock.Now().Unix() {
		return "", fmt.Errorf("%w: expired", errAndroidAppleCodeInvalid)
	}
	if err := codes.nonces.Consume(ctx, tenantID, code.Nonce); err != nil {
		if errors.Is(err, ErrNonceNotFound) || errors.Is(err, ErrNonceExpired) {
			return "", fmt.Errorf("%w: consumed", errAndroidAppleCodeInvalid)
		}
		return "", fmt.Errorf("auth.apple.android_code_consume: %w", err)
	}
	return code.AccountID, nil
}

type androidAppleExchange struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
}

type androidAppleConfigResponse struct {
	Platform                      string   `json:"platform"`
	RedirectURIs                  []string `json:"redirect_uris"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	PKCERequired                  bool     `json:"pkce_required"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
}

func writeAndroidAppleConfig(ctx *gin.Context, config ServerConfig) {
	ctx.JSON(http.StatusOK, androidAppleConfigResponse{
		Platform:                      androidApplePlatform,
		RedirectURIs:                  append([]string(nil), config.AppleOAuth.AndroidRedirectURIs...),
		AuthorizationEndpoint:         loginURLOrigin(config.AppleOAuth.RedirectURI) + appleStartPath,
		PKCERequired:                  true,
		CodeChallengeMethodsSupported: []string{googleCodeChallengeMethodS256},
	})
}

// mountAndroidAppleSessions exchanges an authorization code and its PKCE verifier for the
// session cookies that the other sign-in methods create.
func mountAndroidAppleSessions(router gin.IRouter, registry TenantRegistry, users UserStore, refreshTokens RefreshTokenStore, codes androidAppleCodes) {
	router.POST(AndroidAppleSessionsPath, func(ctx *gin.Context) {
		loginPrivateHeaders(ctx.Writer)
		tenantID, resolved := resolveTenantIDRequired(ctx, registry)
		if !resolved {
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			ctx.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		reject := func(status int, code string) {
			recordMetric(metricAuthLoginFailure)
			ctx.AbortWithStatusJSON(status, gin.H{"error": code})
		}
		config := registry.Config(tenantID)
		if !config.AppleOAuth.signInEnabled() || len(config.AppleOAuth.AndroidRedirectURIs) == 0 {
			reject(http.StatusNotFound, errorNativeAppleLoginNotConfigured)
			return
		}
		var exchange androidAppleExchange
		if !decodeAuthJSON(ctx.Request.Body, &exchange) {
			reject(http.StatusBadRequest, "invalid_json")
			return
		}
		if exchange.Code == "" || !androidVerifierPattern.MatchString(exchange.CodeVerifier) {
			reject(http.StatusBadRequest, "invalid_request")
			return
		}
		if !slices.Contains(config.AppleOAuth.AndroidRedirectURIs, exchange.RedirectURI) {
			reject(http.StatusBadRequest, errorAndroidRedirectURIInvalid)
			return
		}
		accountID, err := codes.redeem(ctx.Request.Context(), tenantID, exchange)
		if err != nil {
			if errors.Is(err, errAndroidAppleCodeInvalid) {
				logAuthWarning("auth.login.apple.android.code", err)
				reject(http.StatusUnauthorized, errorAndroidCodeInvalid)
				return
			}
			recordMetric(metricAuthLoginFailure)
			logAuthError("auth.login.apple.android.code", err)
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		profile, err := codes.accounts.ResolveAccountProfile(ctx.Request.Context(), tenantID, accountID)
		if err == nil {
			err = requireAllowedAccount(ctx.Request.Context(), config, codes.accounts, tenantID, profile)
		}
		if err == nil {
			err = finalizeAccountLogin(ctx, users, refreshTokens, codes.clock, config, tenantID, profile)
		}
		if err != nil {
			recordMetric(metricAuthLoginFailure)
			writeAccountError(ctx, err)
			return
		}
		recordMetric(metricAuthLoginSuccess)
	})
}
