package authkit

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	appleBrowserHashClaim = "browser_hash"
	// AppleCallbackPath receives the Apple authorization response.
	AppleCallbackPath           = "/auth/apple/callback"
	appleStartPath              = "/auth/apple/start"
	appleIssuer                 = "https://appleid.apple.com"
	appleOAuthGrantTypeCode     = "authorization_code"
	appleOAuthResponseTypeCode  = "code"
	appleOAuthResponseModeForm  = "form_post"
	appleStateAudience          = "tauth.apple.oauth"
	appleStateMaxBytes          = 8192
	appleStateTenantIDClaim     = "tenant_id"
	appleStateNonceClaim        = "nonce"
	appleStateReturnToClaim     = "return_to"
	appleStatePurposeClaim      = "purpose"
	appleStateSubjectClaim      = "console_subject"
	appleStateChallengeClaim    = "console_challenge"
	appleStateLinkAuthorized    = "console_link_authorized"
	appleStateLinkProvider      = "console_link_provider"
	appleStateAndroidRedirect   = "android_redirect_uri"
	appleStateAndroidChallenge  = "android_code_challenge"
	appleStateAndroidState      = "android_state"
	appleStateOAuthLogin        = "oauth_login"
	appleDefaultClientSecretTTL = 5 * time.Minute
	appleOAuthRequestTimeout    = 5 * time.Second
)

var configuredAppleOAuthHTTPClient *http.Client
var configuredAppleOAuthHTTPClientMutex sync.RWMutex
var defaultAppleOAuthHTTPClient = &http.Client{Timeout: appleOAuthRequestTimeout}

var (
	errAppleOAuthInvalidState = errors.New("auth.apple.invalid_state")
	errAppleOAuthReturnTo     = errors.New("auth.apple.invalid_return_to")
	errAppleOAuthStateSize    = errors.New("auth.apple.state_size")
	errAppleOAuthToken        = errors.New("auth.apple.token")
	errAppleOAuthIDToken      = errors.New("auth.apple.id_token")
)

type appleOAuthState struct {
	TenantID    string
	Nonce       string
	ReturnTo    string
	BrowserHash string
	Console     consoleAppleAuthorization
	Android     androidAppleAuthorization
	// OAuthLogin means that the browser credential holds an OAuth login page address.
	OAuthLogin bool
}

type appleTokenResponse struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	AccessToken  string `json:"access_token"`
}

type appleIdentity struct {
	Audience      string
	Subject       string
	Email         string
	EmailVerified bool
	Nonce         string
}

// appleCallbackUser is the JSON `user` field that Apple posts only at the first browser authorization.
// Apple does not sign this field, so TAuth reads no email or identity from it.
type appleCallbackUser struct {
	Name struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	} `json:"name"`
}

// appleCallbackDisplayName returns an empty name when Apple sends no name.
func appleCallbackDisplayName(field string) (string, error) {
	if field == "" {
		return "", nil
	}
	var user appleCallbackUser
	if err := json.Unmarshal([]byte(field), &user); err != nil {
		return "", fmt.Errorf("auth.login.apple.user: %w", err)
	}
	fullName := nativeAppleFullNameInbound{GivenName: user.Name.FirstName, FamilyName: user.Name.LastName}
	joined := fullName.displayName()
	if joined == "" {
		return "", nil
	}
	name, err := NewAccountDisplayName(joined)
	if err != nil {
		return "", fmt.Errorf("auth.login.apple.user: %w", err)
	}
	return name.value, nil
}

type appleJWKS struct {
	Keys []appleJWK `json:"keys"`
}

type appleJWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

// ProvideAppleOAuthHTTPClient injects the HTTP client used for Apple token and JWKS requests.
func ProvideAppleOAuthHTTPClient(client *http.Client) {
	configuredAppleOAuthHTTPClientMutex.Lock()
	defer configuredAppleOAuthHTTPClientMutex.Unlock()
	configuredAppleOAuthHTTPClient = client
}

func resolveAppleOAuthHTTPClient() *http.Client {
	configuredAppleOAuthHTTPClientMutex.RLock()
	client := configuredAppleOAuthHTTPClient
	configuredAppleOAuthHTTPClientMutex.RUnlock()
	if client != nil {
		return client
	}
	return defaultAppleOAuthHTTPClient
}

func buildAppleAuthorizationRedirect(config AppleOAuthConfig, state string, nonce string) (string, error) {
	authorizationURL, parseErr := url.Parse(strings.TrimSpace(config.AuthorizationEndpoint))
	if parseErr != nil {
		return "", fmt.Errorf("auth.apple.authorization_url: %w", parseErr)
	}
	query := authorizationURL.Query()
	query.Set("client_id", strings.TrimSpace(config.ClientID))
	query.Set("redirect_uri", strings.TrimSpace(config.RedirectURI))
	query.Set("response_type", appleOAuthResponseTypeCode)
	query.Set("response_mode", appleOAuthResponseModeForm)
	query.Set("scope", strings.Join(config.Scopes, " "))
	query.Set("state", state)
	query.Set("nonce", nonce)
	authorizationURL.RawQuery = query.Encode()
	return authorizationURL.String(), nil
}

// startAppleAuthorization creates the nonce, the signed state, and the browser credential for
// one sign-in, and returns Apple's authorization URL. An oauthLoginURL returns the browser to
// that OAuth login page. The credential holds it, so Apple does not receive the pending request.
func startAppleAuthorization(ctx context.Context, response http.ResponseWriter, nonces NonceStore, clock Clock, config ServerConfig, state appleOAuthState, oauthLoginURL string) (string, error) {
	nonce, err := nonces.Issue(ctx, config.TenantID)
	if err != nil {
		return "", fmt.Errorf("auth.login.apple.nonce: %w", err)
	}
	credential, _, err := generateRefreshOpaque()
	if err != nil {
		return "", fmt.Errorf("auth.login.apple.browser: %w", err)
	}
	lifetime := effectiveDuration(config.NonceTTL, 5*time.Minute)
	if state.ReturnTo != "" {
		credential, err = appleRedirect.signedBinding(config, state.ReturnTo, credential, clock.Now().Add(lifetime))
		if err != nil {
			return "", fmt.Errorf("auth.login.apple.browser: %w", err)
		}
	}
	if oauthLoginURL != "" {
		credential = appleOAuthLoginCredential(credential, oauthLoginURL)
		state.OAuthLogin = true
	}
	state.TenantID, state.Nonce, state.BrowserHash = config.TenantID, nonce, hashOpaque(credential)
	signedState, err := signAppleOAuthState(clock, config, state)
	if err != nil {
		return "", fmt.Errorf("auth.login.apple.state: %w", err)
	}
	if len(signedState) > appleStateMaxBytes {
		if err := nonces.Consume(ctx, config.TenantID, nonce); err != nil {
			return "", fmt.Errorf("auth.login.apple.nonce: %w", err)
		}
		return "", errAppleOAuthStateSize
	}
	target, err := buildAppleAuthorizationRedirect(config.AppleOAuth, signedState, nonce)
	if err != nil {
		return "", fmt.Errorf("auth.login.apple.redirect: %w", err)
	}
	appleRedirect.setCookie(response, appleBrowserCookie(signedState), credential, int(lifetime.Seconds()))
	return target, nil
}

func signAppleOAuthState(clock Clock, config ServerConfig, state appleOAuthState) (string, error) {
	now := clock.Now().UTC()
	lifetime := effectiveDuration(config.NonceTTL, 5*time.Minute)
	if state.Console.Purpose != "" {
		lifetime = min(lifetime, consoleProofLifetime)
	}
	claims := jwt.MapClaims{
		"iss":                   config.AppJWTIssuer,
		"aud":                   appleStateAudience,
		"iat":                   now.Unix(),
		"exp":                   now.Add(lifetime).Unix(),
		appleStateTenantIDClaim: strings.TrimSpace(state.TenantID),
		appleStateNonceClaim:    strings.TrimSpace(state.Nonce),
		appleBrowserHashClaim:   state.BrowserHash,
	}
	trimmedReturnTo := strings.TrimSpace(state.ReturnTo)
	if trimmedReturnTo != "" {
		claims[appleStateReturnToClaim] = trimmedReturnTo
	}
	if console := state.Console; console.Purpose != "" {
		claims[appleStatePurposeClaim] = string(console.Purpose)
		claims[appleStateSubjectClaim] = console.Subject
		claims[appleStateChallengeClaim] = console.ChallengeID
		claims[appleStateLinkAuthorized] = console.LinkAuthorized
		claims[appleStateLinkProvider] = console.LinkProvider
	}
	if android := state.Android; android.requested() {
		claims[appleStateAndroidRedirect] = android.RedirectURI
		claims[appleStateAndroidChallenge] = android.CodeChallenge
		claims[appleStateAndroidState] = android.State
	}
	if state.OAuthLogin {
		claims[appleStateOAuthLogin] = true
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, signErr := token.SignedString(config.AppJWTSigningKey)
	if signErr != nil {
		return "", fmt.Errorf("%w: sign: %w", errAppleOAuthInvalidState, signErr)
	}
	return signedToken, nil
}

func validateAppleOAuthState(registry TenantRegistry, state string) (ServerConfig, appleOAuthState, error) {
	trimmedState := strings.TrimSpace(state)
	if trimmedState == "" {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: missing", errAppleOAuthInvalidState)
	}
	unverifiedClaims := jwt.MapClaims{}
	_, _, parseErr := jwt.NewParser().ParseUnverified(trimmedState, unverifiedClaims)
	if parseErr != nil {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: parse_unverified: %w", errAppleOAuthInvalidState, parseErr)
	}
	tenantID := readStringMapClaim(unverifiedClaims, appleStateTenantIDClaim)
	config, exists := registry.ConfigByID(tenantID)
	if !exists {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: unknown_tenant", errAppleOAuthInvalidState)
	}
	verifiedClaims := jwt.MapClaims{}
	_, verifyErr := jwt.ParseWithClaims(trimmedState, verifiedClaims, func(token *jwt.Token) (interface{}, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("%w: invalid_state_alg", errAppleOAuthInvalidState)
		}
		return config.AppJWTSigningKey, nil
	}, jwt.WithAudience(appleStateAudience), jwt.WithIssuer(config.AppJWTIssuer), jwt.WithExpirationRequired())
	if verifyErr != nil {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: verify: %w", errAppleOAuthInvalidState, verifyErr)
	}
	nonce := readStringMapClaim(verifiedClaims, appleStateNonceClaim)
	if strings.TrimSpace(nonce) == "" {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: missing_nonce", errAppleOAuthInvalidState)
	}
	returnTo := readStringMapClaim(verifiedClaims, appleStateReturnToClaim)
	if strings.TrimSpace(returnTo) != "" {
		validatedReturnTo, returnToErr := validateAppleOAuthReturnTo(config, returnTo)
		if returnToErr != nil {
			return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: %w", errAppleOAuthInvalidState, returnToErr)
		}
		returnTo = validatedReturnTo
	}
	browserHash := readStringMapClaim(verifiedClaims, "browser_hash")
	if browserHash == "" {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: missing_browser", errAppleOAuthInvalidState)
	}
	linkAuthorized, _ := verifiedClaims[appleStateLinkAuthorized].(bool)
	console := consoleAppleAuthorization{
		Purpose: consoleApplePurpose(readStringMapClaim(verifiedClaims, appleStatePurposeClaim)),
		Subject: readStringMapClaim(verifiedClaims, appleStateSubjectClaim), ChallengeID: readStringMapClaim(verifiedClaims, appleStateChallengeClaim),
		LinkAuthorized: linkAuthorized, LinkProvider: readStringMapClaim(verifiedClaims, appleStateLinkProvider),
	}
	if console.Purpose != "" || console.Subject != "" || console.ChallengeID != "" || console.LinkAuthorized || console.LinkProvider != "" {
		console.ReturnTo, verifyErr = validateConsoleAppleReturnTo(config, returnTo)
		if verifyErr != nil || !console.valid(config) {
			return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: invalid_console_authorization", errAppleOAuthInvalidState)
		}
	}
	android := androidAppleAuthorization{
		RedirectURI:   readStringMapClaim(verifiedClaims, appleStateAndroidRedirect),
		CodeChallenge: readStringMapClaim(verifiedClaims, appleStateAndroidChallenge),
		State:         readStringMapClaim(verifiedClaims, appleStateAndroidState),
	}
	if android.requested() && (returnTo != "" || !android.valuesValid() || !android.registered(config)) {
		return ServerConfig{}, appleOAuthState{}, fmt.Errorf("%w: invalid_android_authorization", errAppleOAuthInvalidState)
	}
	oauthLogin, _ := verifiedClaims[appleStateOAuthLogin].(bool)
	return config, appleOAuthState{TenantID: tenantID, Nonce: nonce, ReturnTo: returnTo, BrowserHash: browserHash, Console: console, Android: android, OAuthLogin: oauthLogin}, nil
}

func appleBrowserCookie(state string) string { return appleRedirect.cookieName(state) }

func validateAppleOAuthReturnTo(config ServerConfig, returnTo string) (string, error) {
	trimmedReturnTo := strings.TrimSpace(returnTo)
	if trimmedReturnTo == "" {
		return "", nil
	}
	parsedReturnTo, parseErr := url.Parse(trimmedReturnTo)
	if parseErr != nil {
		return "", fmt.Errorf("%w: parse: %w", errAppleOAuthReturnTo, parseErr)
	}
	if parsedReturnTo.Scheme == "" || parsedReturnTo.Host == "" {
		return "", fmt.Errorf("%w: absolute_url_required", errAppleOAuthReturnTo)
	}
	if parsedReturnTo.User != nil {
		return "", fmt.Errorf("%w: userinfo_forbidden", errAppleOAuthReturnTo)
	}
	returnToOrigin, originErr := normalizeAppleReturnOrigin(parsedReturnTo)
	if originErr != nil {
		return "", fmt.Errorf("%w: origin: %w", errAppleOAuthReturnTo, originErr)
	}
	for _, tenantOrigin := range config.TenantOrigins {
		normalizedTenantOrigin, normalizeErr := tenants.NormalizeOrigin(tenantOrigin)
		if normalizeErr != nil {
			return "", fmt.Errorf("%w: tenant_origin: %w", errAppleOAuthReturnTo, normalizeErr)
		}
		if normalizedTenantOrigin == returnToOrigin {
			return parsedReturnTo.String(), nil
		}
	}
	return "", fmt.Errorf("%w: origin_not_allowed", errAppleOAuthReturnTo)
}

func normalizeAppleReturnOrigin(parsedReturnTo *url.URL) (string, error) {
	return tenants.NormalizeOrigin((&url.URL{
		Scheme: parsedReturnTo.Scheme,
		Host:   parsedReturnTo.Host,
	}).String())
}

func exchangeAppleAuthorizationCode(ctx context.Context, client *http.Client, config AppleOAuthConfig, clock Clock, code string) (appleTokenResponse, error) {
	clientSecret, secretErr := buildAppleClientSecret(config, clock)
	if secretErr != nil {
		return appleTokenResponse{}, secretErr
	}
	form := url.Values{}
	form.Set("client_id", strings.TrimSpace(config.ClientID))
	form.Set("client_secret", clientSecret)
	form.Set("code", strings.TrimSpace(code))
	form.Set("grant_type", appleOAuthGrantTypeCode)
	if strings.TrimSpace(config.RedirectURI) != "" {
		form.Set("redirect_uri", strings.TrimSpace(config.RedirectURI))
	}
	request, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(config.TokenEndpoint), strings.NewReader(form.Encode()))
	if requestErr != nil {
		return appleTokenResponse{}, fmt.Errorf("%w: request: %w", errAppleOAuthToken, requestErr)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, responseErr := client.Do(request)
	if responseErr != nil {
		return appleTokenResponse{}, fmt.Errorf("%w: request_failed: %w", errAppleOAuthToken, responseErr)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return appleTokenResponse{}, fmt.Errorf("%w: status=%d", errAppleOAuthToken, response.StatusCode)
	}
	var payload appleTokenResponse
	if decodeErr := json.NewDecoder(response.Body).Decode(&payload); decodeErr != nil {
		return appleTokenResponse{}, fmt.Errorf("%w: decode: %w", errAppleOAuthToken, decodeErr)
	}
	if strings.TrimSpace(payload.IDToken) == "" {
		return appleTokenResponse{}, fmt.Errorf("%w: missing_id_token", errAppleOAuthToken)
	}
	return payload, nil
}

func buildAppleClientSecret(config AppleOAuthConfig, clock Clock) (string, error) {
	privateKey, keyErr := jwt.ParseECPrivateKeyFromPEM([]byte(config.PrivateKey))
	if keyErr != nil {
		return "", fmt.Errorf("%w: private_key: %w", errAppleOAuthToken, keyErr)
	}
	now := clock.Now().UTC()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": strings.TrimSpace(config.TeamID),
		"iat": now.Unix(),
		"exp": now.Add(appleDefaultClientSecretTTL).Unix(),
		"aud": appleIssuer,
		"sub": strings.TrimSpace(config.ClientID),
	})
	token.Header["kid"] = strings.TrimSpace(config.KeyID)
	signedToken, signErr := token.SignedString(privateKey)
	if signErr != nil {
		return "", fmt.Errorf("%w: client_secret: %w", errAppleOAuthToken, signErr)
	}
	return signedToken, nil
}

func validateAppleIDToken(ctx context.Context, client *http.Client, config AppleOAuthConfig, idToken string) (appleIdentity, error) {
	return validateAppleIDTokenForAudiences(ctx, client, config, idToken, []string{config.ClientID})
}

func validateAppleIDTokenForAudiences(ctx context.Context, client *http.Client, config AppleOAuthConfig, idToken string, audiences []string) (appleIdentity, error) {
	jwks, jwksErr := fetchAppleJWKS(ctx, client, config.JWKSURL)
	if jwksErr != nil {
		return appleIdentity{}, jwksErr
	}
	var lastParseErr error
	for _, rawAudience := range audiences {
		audience := strings.TrimSpace(rawAudience)
		if audience == "" {
			continue
		}
		claims := jwt.MapClaims{}
		_, parseErr := jwt.ParseWithClaims(idToken, claims, func(token *jwt.Token) (interface{}, error) {
			if token.Method != jwt.SigningMethodRS256 {
				return nil, fmt.Errorf("%w: invalid_alg", errAppleOAuthIDToken)
			}
			keyID, ok := token.Header["kid"].(string)
			if !ok || strings.TrimSpace(keyID) == "" {
				return nil, fmt.Errorf("%w: missing_kid", errAppleOAuthIDToken)
			}
			publicKey, keyErr := jwks.publicKey(keyID)
			if keyErr != nil {
				return nil, keyErr
			}
			return publicKey, nil
		}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(appleIssuer), jwt.WithAudience(audience), jwt.WithExpirationRequired())
		if parseErr != nil {
			lastParseErr = parseErr
			continue
		}
		tokenAudiences, audienceErr := claims.GetAudience()
		if audienceErr != nil || len(tokenAudiences) != 1 || tokenAudiences[0] != audience {
			lastParseErr = errors.New("ambiguous_audience")
			continue
		}
		return appleIdentity{
			Audience:      audience,
			Subject:       readStringMapClaim(claims, "sub"),
			Email:         strings.ToLower(readStringMapClaim(claims, "email")),
			EmailVerified: readBoolishMapClaim(claims, "email_verified"),
			Nonce:         readStringMapClaim(claims, "nonce"),
		}, nil
	}
	if lastParseErr == nil {
		lastParseErr = errors.New("missing_audience")
	}
	return appleIdentity{}, fmt.Errorf("%w: verify: %w", errAppleOAuthIDToken, lastParseErr)
}

func fetchAppleJWKS(ctx context.Context, client *http.Client, jwksURL string) (appleJWKS, error) {
	request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(jwksURL), nil)
	if requestErr != nil {
		return appleJWKS{}, fmt.Errorf("%w: jwks_request: %w", errAppleOAuthIDToken, requestErr)
	}
	response, responseErr := client.Do(request)
	if responseErr != nil {
		return appleJWKS{}, fmt.Errorf("%w: jwks_request_failed: %w", errAppleOAuthIDToken, responseErr)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return appleJWKS{}, fmt.Errorf("%w: jwks_status=%d", errAppleOAuthIDToken, response.StatusCode)
	}
	var keys appleJWKS
	if decodeErr := json.NewDecoder(response.Body).Decode(&keys); decodeErr != nil {
		return appleJWKS{}, fmt.Errorf("%w: jwks_decode: %w", errAppleOAuthIDToken, decodeErr)
	}
	return keys, nil
}

func (keys appleJWKS) publicKey(keyID string) (*rsa.PublicKey, error) {
	for _, key := range keys.Keys {
		if key.KeyID != keyID {
			continue
		}
		if key.KeyType != "RSA" {
			return nil, fmt.Errorf("%w: jwk_not_rsa", errAppleOAuthIDToken)
		}
		modulusBytes, modulusErr := base64.RawURLEncoding.DecodeString(key.Modulus)
		if modulusErr != nil {
			return nil, fmt.Errorf("%w: jwk_modulus: %w", errAppleOAuthIDToken, modulusErr)
		}
		exponentBytes, exponentErr := base64.RawURLEncoding.DecodeString(key.Exponent)
		if exponentErr != nil {
			return nil, fmt.Errorf("%w: jwk_exponent: %w", errAppleOAuthIDToken, exponentErr)
		}
		exponent := new(big.Int).SetBytes(exponentBytes).Int64()
		if exponent <= 0 {
			return nil, fmt.Errorf("%w: jwk_exponent_invalid", errAppleOAuthIDToken)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(modulusBytes), E: int(exponent)}, nil
	}
	return nil, fmt.Errorf("%w: jwk_not_found", errAppleOAuthIDToken)
}

func readStringMapClaim(claims jwt.MapClaims, key string) string {
	value, _ := claims[key].(string)
	return strings.TrimSpace(value)
}

func readBoolishMapClaim(claims jwt.MapClaims, key string) bool {
	switch value := claims[key].(type) {
	case bool:
		return value
	case string:
		return strings.EqualFold(strings.TrimSpace(value), "true")
	default:
		return false
	}
}
