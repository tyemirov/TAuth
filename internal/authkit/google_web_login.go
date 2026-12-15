package authkit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	googleWebAuthorizationEndpoint                 = "https://accounts.google.com/o/oauth2/v2/auth"
	googleWebTokenEndpoint                         = "https://oauth2.googleapis.com/token"
	googleWebSession               githubOperation = "google_web_session"
)

// GoogleWebLogin completes browser sign-in with a server-side code exchange.
type GoogleWebLogin struct {
	sessions              *OAuthBrowserSessions
	transactions          GitHubTransactionStore
	authorizationEndpoint string
	client                *http.Client
}

// NewGoogleWebLogin uses the same bounded store as GitHub. State and browser
// hashes have distinct Google namespaces, including when both use one database.
func NewGoogleWebLogin(sessions *OAuthBrowserSessions, transactions GitHubTransactionStore, transport http.RoundTripper) *GoogleWebLogin {
	return &GoogleWebLogin{
		sessions: sessions, transactions: transactions, authorizationEndpoint: googleWebAuthorizationEndpoint,
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Mount registers the two navigation endpoints outside the API Origin middleware.
func (login *GoogleWebLogin) Mount(router gin.IRouter) {
	router.GET(tenants.GoogleWebStartPath, gin.WrapF(login.start))
	router.GET(tenants.GoogleWebCallbackPath, gin.WrapF(login.callback))
}

func (login *GoogleWebLogin) start(response http.ResponseWriter, request *http.Request) {
	loginPrivateHeaders(response)
	query, err := url.ParseQuery(request.URL.RawQuery)
	tenantID, returnTo := query.Get("tenant_id"), query.Get("return_to")
	if err != nil || !loginQueryValid(query, "tenant_id", "return_to") || tenantID == "" || strings.TrimSpace(tenantID) != tenantID || !loginTenantMatches(request, tenantID) {
		loginError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	config, exists := login.sessions.registry.ConfigByID(tenantID)
	client, callback, enabled := googleRedirect.settings(config)
	if !exists || !enabled {
		loginError(response, http.StatusNotFound, "google_login_not_configured")
		return
	}
	if !config.TransportPolicy.IsHTTPS(request) || loginURLOrigin(callback) != "https://"+request.Host {
		loginError(response, http.StatusBadRequest, "invalid_callback_origin")
		return
	}
	if !strings.HasPrefix(returnTo, "https://") || !loginReturnToAllowed(returnTo, config.TenantOrigins) {
		loginError(response, http.StatusBadRequest, "invalid_return_to")
		return
	}
	if !loginOriginMatches(request, loginURLOrigin(returnTo)) {
		loginError(response, http.StatusBadRequest, "invalid_origin")
		return
	}
	now := login.sessions.clock.Now().UTC()
	expires := now.Add(githubTransactionTTL)
	state, _, err := generateOpaqueToken(rand.Reader, 32, "google_web.state")
	if err != nil {
		loginError(response, http.StatusInternalServerError, "store_failure")
		return
	}
	random, _, err := generateOpaqueToken(rand.Reader, 32, "google_web.browser")
	if err != nil {
		loginError(response, http.StatusInternalServerError, "store_failure")
		return
	}
	binding, err := googleRedirect.signedBinding(config, returnTo, random, expires)
	if err != nil {
		loginError(response, http.StatusInternalServerError, "store_failure")
		return
	}
	verifier, challenge, err := generateOpaqueToken(rand.Reader, 32, "google_web.pkce")
	if err != nil {
		loginError(response, http.StatusInternalServerError, "store_failure")
		return
	}
	transaction := githubTransaction{
		StateHash: googleStateHash(state), BrowserHash: googleBrowserHash(binding), Operation: googleWebSession,
		TenantID: tenantID, ClientID: client, RedirectURI: callback, ReturnTo: returnTo, Verifier: verifier,
		CreatedAtUnix: now.Unix(), ExpiresAtUnix: expires.Unix(),
	}
	if err := login.transactions.create(request.Context(), transaction); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrGitHubStoreFull) {
			status = http.StatusTooManyRequests
		}
		loginError(response, status, "store_failure")
		return
	}
	googleRedirect.setCookie(response, googleRedirect.cookieName(state), binding, int(githubTransactionTTL.Seconds()))
	parameters := url.Values{
		"client_id": {client}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid email profile"},
		"state": {state}, "nonce": {googleWebNonce(verifier)}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	http.Redirect(response, request, login.authorizationEndpoint+"?"+parameters.Encode(), http.StatusFound)
}

func googleStateHash(state string) string     { return hashOpaque("google.web.state\x00" + state) }
func googleBrowserHash(binding string) string { return hashOpaque("google.web.browser\x00" + binding) }
func googleWebNonce(verifier string) string   { return hashOpaque("google.web.nonce\x00" + verifier) }

func (login *GoogleWebLogin) callback(response http.ResponseWriter, request *http.Request) {
	loginPrivateHeaders(response)
	registry := login.sessions.registry
	now := login.sessions.clock.Now().UTC()
	if !registry.DefaultConfig().TransportPolicy.IsHTTPS(request) {
		loginError(response, http.StatusBadRequest, "https_required")
		return
	}
	if !loginOriginMatches(request, loginURLOrigin(login.authorizationEndpoint)) {
		loginError(response, http.StatusBadRequest, "invalid_origin")
		return
	}
	invalid := func() {
		if !googleRedirect.recoverFailure(response, request, registry, now, redirectInvalid) {
			loginError(response, http.StatusBadRequest, redirectInvalid)
		}
	}
	query, parseErr := url.ParseQuery(request.URL.RawQuery)
	state := query.Get("state")
	if len(query["state"]) != 1 || !loginOpaqueValid(state) {
		invalid()
		return
	}
	cookies := request.CookiesNamed(googleRedirect.cookieName(state))
	if len(cookies) != 1 {
		invalid()
		return
	}
	transaction, err := login.transactions.claim(request.Context(), googleStateHash(state), googleBrowserHash(cookies[0].Value), now.Unix())
	if err != nil {
		if errors.Is(err, ErrGitHubStateInvalid) {
			invalid()
			return
		}
		if !googleRedirect.recoverFailure(response, request, registry, now, redirectFailed) {
			loginError(response, http.StatusInternalServerError, "store_failure")
		}
		return
	}
	googleRedirect.setCookie(response, cookies[0].Name, "", -1)
	config, exists := registry.ConfigByID(transaction.TenantID)
	client, callback, enabled := googleRedirect.settings(config)
	if !exists || !enabled || transaction.Operation != googleWebSession || transaction.ClientID != client || transaction.RedirectURI != callback ||
		!config.TransportPolicy.IsHTTPS(request) || loginURLOrigin(callback) != "https://"+request.Host || !loginTenantMatches(request, transaction.TenantID) ||
		!loginReturnToAllowed(transaction.ReturnTo, config.TenantOrigins) {
		loginError(response, http.StatusBadRequest, redirectInvalid)
		return
	}
	failure := func(code string) {
		recordMetric(metricAuthLoginFailure)
		redirectLoginError(response, request, loginURLOrigin(transaction.ReturnTo), code)
	}
	issuer := query.Get("iss")
	if parseErr != nil || !loginQueryValid(query, "state", "code", "scope", "authuser", "hd", "prompt", "iss", "error", "error_description", "error_uri") ||
		!loginResultValid(query) || issuer != "" && issuer != googleIssuerHTTPS && issuer != googleIssuerLegacy {
		failure(redirectInvalid)
		return
	}
	if providerError := query.Get("error"); providerError != "" {
		failure(providerFailureCode(providerError))
		return
	}
	ctx := request.Context()
	identity, ok := login.exchange(ctx, config, transaction, query.Get("code"))
	if !ok {
		failure(redirectFailed)
		return
	}
	if !isAllowedUser(identity.Email, config.AllowedUsers) {
		failure(errorUserNotAllowed)
		return
	}
	profile, err := login.sessions.googleApplicationProfile(ctx, config, transaction.TenantID, identity)
	if err != nil || login.sessions.writeBrowserSession(ctx, response, config, transaction.TenantID, profile) != nil {
		failure(redirectFailed)
		return
	}
	recordMetric(metricAuthLoginSuccess)
	http.Redirect(response, request, transaction.ReturnTo, http.StatusSeeOther)
}

// The token, exchange body and validator errors can contain provider credentials.
// Expose only the validated identity or a fixed failure to the HTTP boundary.
func (login *GoogleWebLogin) exchange(ctx context.Context, config ServerConfig, transaction githubTransaction, code string) (googleIdentity, bool) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {transaction.Verifier},
		"client_id": {transaction.ClientID}, "client_secret": {config.GoogleWebClientSecret}, "redirect_uri": {transaction.RedirectURI},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, googleWebTokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return googleIdentity{}, false
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := login.client.Do(request)
	if err != nil {
		return googleIdentity{}, false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return googleIdentity{}, false
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var token struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err != nil || len(data) > limit || json.Unmarshal(data, &token) != nil || token.IDToken == "" || token.Error != "" {
		return googleIdentity{}, false
	}
	validator, err := resolveGoogleValidator(ctx)
	if err != nil {
		return googleIdentity{}, false
	}
	payload, identity, err := validateGoogleIdentityToken(ctx, validator, token.IDToken, transaction.ClientID)
	if err != nil || payload.Audience != transaction.ClientID || payload.Expires <= login.sessions.clock.Now().Unix() ||
		identity.Nonce != googleWebNonce(transaction.Verifier) || identity.Sub == "" || identity.Email == "" || !identity.EmailVerified {
		return googleIdentity{}, false
	}
	if party, present := payload.Claims["azp"]; present && party != transaction.ClientID {
		return googleIdentity{}, false
	}
	return identity, true
}
