package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/pkg/oauthvalidator"
)

var errInactiveUser = errors.New("oauth.user.inactive")

const (
	authorizationServerMetadataPath = "/.well-known/oauth-authorization-server"

	tenantIDParameter = "tenant_id"
	tenantIDSegment   = "/:" + tenantIDParameter
)

const (
	maximumOAuthParameterBytes = 2048
	maximumOAuthFormBytes      = 16 * 1024

	loginProviderParameter = "provider"
	appleLoginProvider     = "apple"
	loginRejectedMessage   = "Authentication was not accepted."
)

// BrowserSessions connects issuer-owned browser pages to normal TAuth sessions.
type BrowserSessions interface {
	GitHubCredential(context.Context, string, string) (authkit.GitHubCredential, error)
	ProviderIdentities(context.Context, string, string, []string) (oauthvalidator.ProviderIdentities, error)
	ActiveUser(ctx context.Context, tenantID string, userID string) (bool, error)
	Resolve(request *http.Request, tenantID string) (userID string, authenticated bool, err error)
	LoginMethods(tenantID string) (authkit.ProviderCapabilities, error)
	IssueGoogleNonce(ctx context.Context, tenantID string) (string, error)
	LoginPassword(ctx context.Context, response http.ResponseWriter, request *http.Request, tenantID string, email string, password string) (accepted bool, err error)
	StartAppleLogin(ctx context.Context, response http.ResponseWriter, tenantID string, loginURL string) (destination string, err error)
	LoginGoogle(ctx context.Context, response http.ResponseWriter, request *http.Request, tenantID string, googleIDToken string, nonceToken string) (accepted bool, err error)
}

// Server implements one OAuth 2.1 authorization issuer for each tenant. All issuers share the login and consent pages and the JWKS.
type Server struct {
	config           appconfig.OAuthServerConfig
	registry         Registry
	store            Store
	signer           *Signer
	metadataResolver MetadataClientResolver
	browserSessions  BrowserSessions
	now              func() time.Time
}

// NewServer constructs the authorization server from validated dependencies.
func NewServer(
	config appconfig.OAuthServerConfig,
	registry Registry,
	store Store,
	signer *Signer,
	metadataResolver MetadataClientResolver,
	browserSessions BrowserSessions,
) (*Server, error) {
	if !config.Enabled() || store == nil || signer == nil || metadataResolver == nil || browserSessions == nil {
		return nil, fmt.Errorf("oauth.server.invalid_dependencies")
	}
	return &Server{
		config: config, registry: registry, store: store, signer: signer,
		metadataResolver: metadataResolver, browserSessions: browserSessions,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Mount registers discovery, key, browser, token, and revocation endpoints.
func (server *Server) Mount(router gin.IRouter) error {
	paths := []struct {
		method  string
		address string
		handler http.HandlerFunc
	}{
		{http.MethodGet, endpointPath(server.config.JWKSURI()), server.handleJWKS},
		{http.MethodPost, githubCredentialsPath, server.handleGitHubCredentials},
		{http.MethodGet, endpointPath(server.config.LoginEndpoint()), server.handleLogin},
		{http.MethodPost, endpointPath(server.config.LoginEndpoint()), server.handleLogin},
		{http.MethodGet, endpointPath(server.config.ConsentEndpoint()), server.handleConsent},
		{http.MethodPost, endpointPath(server.config.ConsentEndpoint()), server.handleConsent},
	}
	for _, route := range paths {
		if route.address == "" {
			return fmt.Errorf("oauth.server.invalid_endpoint_path")
		}
		router.Handle(route.method, route.address, gin.WrapF(route.handler))
	}
	router.GET(authorizationServerMetadataPath+tenantIDSegment, server.forTenant(server.handleMetadata))
	router.GET(tenantIDSegment+server.config.AuthorizationPath(), server.forTenant(server.handleAuthorize))
	router.POST(tenantIDSegment+server.config.TokenPath(), server.forTenant(server.handleToken))
	router.POST(tenantIDSegment+server.config.RevocationPath(), server.forTenant(server.handleRevocation))
	return nil
}

type tenantHandler func(response http.ResponseWriter, request *http.Request, policy TenantPolicy)

// forTenant binds a request to the tenant in the issuer path.
func (server *Server) forTenant(handle tenantHandler) gin.HandlerFunc {
	return func(contextGin *gin.Context) {
		policy, exists := server.registry.Tenant(contextGin.Param(tenantIDParameter))
		if !exists {
			writeOAuthError(contextGin.Writer, http.StatusNotFound, "invalid_request")
			return
		}
		handle(contextGin.Writer, contextGin.Request, policy)
	}
}

func (server *Server) handleMetadata(response http.ResponseWriter, _ *http.Request, policy TenantPolicy) {
	tenant := server.config.TenantIssuer(policy.TenantID)
	writePublicJSON(response, http.StatusOK, map[string]any{
		"issuer":                                         tenant.Issuer(),
		"authorization_endpoint":                         tenant.AuthorizationEndpoint(),
		"token_endpoint":                                 tenant.TokenEndpoint(),
		"revocation_endpoint":                            tenant.RevocationEndpoint(),
		"jwks_uri":                                       server.config.JWKSURI(),
		"scopes_supported":                               policy.SupportedScopes(),
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"resource_parameter_supported":                   true,
		"authorization_response_iss_parameter_supported": true,
	})
}

func (server *Server) handleJWKS(response http.ResponseWriter, request *http.Request) {
	writePublicJSON(response, http.StatusOK, server.signer.JWKS())
}

func (server *Server) handleAuthorize(response http.ResponseWriter, request *http.Request, policy TenantPolicy) {
	values := request.URL.Query()
	responseType, responseTypeOK := singleValue(values, "response_type")
	clientID, clientIDOK := singleValue(values, "client_id")
	redirectURI, redirectOK := singleValue(values, "redirect_uri")
	resourceID, resourceOK := singleValue(values, "resource")
	rawScope, scopeOK := singleValue(values, "scope")
	state, stateOK := singleValue(values, "state")
	challenge, challengeOK := singleValue(values, "code_challenge")
	challengeMethod, methodOK := singleValue(values, "code_challenge_method")
	if !responseTypeOK || responseType == "" {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	if responseType != "code" {
		writeOAuthError(response, http.StatusBadRequest, "unsupported_response_type")
		return
	}
	if !clientIDOK || !redirectOK || !resourceOK || !scopeOK || !stateOK || state == "" || !challengeOK || !methodOK || challengeMethod != "S256" || validatePKCEChallenge(challenge) != nil ||
		len(clientID) > maximumOAuthParameterBytes || len(redirectURI) > maximumOAuthParameterBytes || len(resourceID) > maximumOAuthParameterBytes || len(rawScope) > maximumOAuthParameterBytes || len(state) > maximumOAuthParameterBytes {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	resource, resourceExists := policy.Resources[resourceID]
	if !resourceExists {
		writeOAuthError(response, http.StatusBadRequest, "invalid_target")
		return
	}
	client, clientErr := server.resolveClient(request.Context(), policy, clientID)
	if clientErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "unauthorized_client")
		return
	}
	if !redirectMatches(client, redirectURI) {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	_, normalizedScope, validateScopeErr := validateRequestedScopes(resource, client, rawScope)
	if validateScopeErr != nil {
		server.redirectAuthorizationError(response, policy.TenantID, redirectURI, state, "invalid_scope")
		return
	}
	redirectURL, parseRedirectErr := url.Parse(redirectURI)
	if parseRedirectErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	now := server.now().UTC()
	pending := AuthorizationRequest{
		TenantID: policy.TenantID, ClientID: client.ID, ClientName: client.DisplayName,
		ClientSource: client.Source, RedirectURI: redirectURI, RedirectHost: redirectURL.Host,
		Resource: resource.Identifier, ResourceName: resource.DisplayName, Scope: normalizedScope, DisclosurePolicy: identityDisclosurePolicy(resource, normalizedScope),
		State: state, CodeChallenge: challenge, CreatedAtUnix: now.Unix(),
		ExpiresAtUnix: now.Add(server.config.AuthorizationRequestTTL()).Unix(),
	}
	requestToken, createErr := server.store.CreateAuthorizationRequest(request.Context(), pending)
	if errors.Is(createErr, ErrAuthorizationCapacity) {
		writeOAuthCapacityError(response)
		return
	}
	if createErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	userID, authenticated, sessionErr := server.browserSessions.Resolve(request, policy.TenantID)
	if sessionErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	if !authenticated {
		redirectIssuerPage(response, server.config.LoginEndpoint(), requestToken)
		return
	}
	if server.continueWithConsent(response, request, requestToken, pending, userID) {
		return
	}
	redirectIssuerPage(response, server.config.ConsentEndpoint(), requestToken)
}

func (server *Server) continueWithConsent(response http.ResponseWriter, request *http.Request, requestToken string, pending AuthorizationRequest, userID string) bool {
	if !server.requireGitHubCredential(response, request, pending, requestToken, userID) {
		return true
	}
	consent, consentExists, consentErr := server.store.FindConsent(request.Context(), pending.consentKey(userID), server.now().UTC().Unix())
	if consentErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return true
	}
	if consentExists {
		server.consumeAndIssueCodeAndRedirect(response, request, requestToken, pending, userID, consent.ID)
		return true
	}
	return false
}

func (server *Server) handleLogin(response http.ResponseWriter, request *http.Request) {
	loginProvider := ""
	if request.Method == http.MethodPost {
		var formOK bool
		loginProvider, formOK = server.parseBrowserLoginForm(response, request)
		if !formOK {
			return
		}
	}
	pending, requestToken, ok := server.pendingBrowserRequest(response, request)
	if !ok {
		return
	}
	_, authenticated, resolveErr := server.browserSessions.Resolve(request, pending.TenantID)
	if resolveErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	if authenticated {
		server.writeLoginContinuation(response, request, loginProvider, requestToken)
		return
	}
	if request.Method == http.MethodGet {
		if request.URL.Query().Has(loginProviderParameter) {
			server.startAppleLogin(response, request, pending, requestToken)
			return
		}
		server.writeLoginPage(response, request, pending, requestToken, http.StatusOK, loginErrorMessage(request.URL.Query().Get(authkit.LoginErrorParameter)))
		return
	}
	methods, methodsErr := server.browserSessions.LoginMethods(pending.TenantID)
	if methodsErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	loginAccepted := false
	var loginErr error
	switch loginProvider {
	case "password":
		if !methods.Password {
			break
		}
		loginAccepted, loginErr = server.browserSessions.LoginPassword(request.Context(), response, request, pending.TenantID, request.PostForm.Get("email"), request.PostForm.Get("password"))
	case "google":
		if methods.GoogleClientID == "" {
			break
		}
		loginAccepted, loginErr = server.browserSessions.LoginGoogle(request.Context(), response, request, pending.TenantID, request.PostForm.Get("google_id_token"), request.PostForm.Get("nonce_token"))
	}
	if loginErr != nil {
		if errors.Is(loginErr, authkit.ErrAuthenticationRateLimited) {
			response.Header().Set("Retry-After", strconv.Itoa(authkit.AuthenticationRetryAfter(loginErr)))
			writeOAuthError(response, http.StatusTooManyRequests, "temporarily_unavailable")
			return
		}
		if errors.Is(loginErr, authkit.ErrTransientCapacity) {
			writeOAuthError(response, http.StatusTooManyRequests, "temporarily_unavailable")
			return
		}
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	if !loginAccepted {
		server.writeLoginPage(response, request, pending, requestToken, http.StatusUnauthorized, loginRejectedMessage)
		return
	}
	server.writeLoginContinuation(response, request, loginProvider, requestToken)
}

// startAppleLogin sends the browser to Apple. The Apple callback returns to this login page,
// which continues the same pending request.
func (server *Server) startAppleLogin(response http.ResponseWriter, request *http.Request, pending AuthorizationRequest, requestToken string) {
	if provider, ok := singleValue(request.URL.Query(), loginProviderParameter); !ok || provider != appleLoginProvider {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	destination, err := server.browserSessions.StartAppleLogin(request.Context(), response, pending.TenantID, issuerPageURL(server.config.LoginEndpoint(), requestToken))
	switch {
	case errors.Is(err, authkit.ErrOAuthBrowserLoginInvalid):
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, authkit.ErrTransientCapacity):
		writeOAuthError(response, http.StatusTooManyRequests, "temporarily_unavailable")
	case err != nil:
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
	default:
		response.Header().Set("Location", destination)
		response.WriteHeader(http.StatusSeeOther)
	}
}

// loginErrorMessage describes a provider error code that the Apple callback returned.
func loginErrorMessage(code string) string {
	switch code {
	case "":
		return ""
	case authkit.LoginCancelled:
		return "Sign-in was canceled."
	default:
		return loginRejectedMessage
	}
}

func (server *Server) writeLoginContinuation(response http.ResponseWriter, request *http.Request, loginProvider, requestToken string) {
	if loginProvider == "google" && strings.Contains(request.Header.Get("Accept"), "application/json") {
		writePrivateJSON(response, http.StatusOK, map[string]string{"next": issuerPageURL(server.config.ConsentEndpoint(), requestToken)})
		return
	}
	redirectIssuerPage(response, server.config.ConsentEndpoint(), requestToken)
}

func (server *Server) handleConsent(response http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodPost && !server.parseBrowserForm(response, request, []string{"request", "decision"}, "") {
		return
	}
	pending, requestToken, ok := server.pendingBrowserRequest(response, request)
	if !ok {
		return
	}
	userID, authenticated, sessionErr := server.browserSessions.Resolve(request, pending.TenantID)
	if sessionErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	if !authenticated {
		redirectIssuerPage(response, server.config.LoginEndpoint(), requestToken)
		return
	}
	policy, resource, resourceErr := server.registry.ResolveResource(pending.TenantID, pending.Resource)
	if resourceErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	if request.Method == http.MethodGet {
		if server.continueWithConsent(response, request, requestToken, pending, userID) {
			return
		}
		data := consentPageDataFor(pending, resource, requestToken)
		scriptNonce, _, nonceErr := newOpaqueToken("browser_script_nonce")
		if nonceErr != nil {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
			return
		}
		data.ScriptNonce = scriptNonce
		writeBrowserPage(response, http.StatusOK, consentPage, data, browserPagePolicy{scriptNonce: scriptNonce, formRedirectOrigin: data.RedirectOrigin})
		return
	}
	decision := request.PostForm.Get("decision")
	if decision == "deny" {
		if _, consumeErr := server.store.ConsumeAuthorizationRequest(request.Context(), requestToken, server.now().UTC().Unix()); consumeErr != nil {
			writeAuthorizationRequestStoreError(response, consumeErr)
			return
		}
		server.redirectAuthorizationError(response, pending.TenantID, pending.RedirectURI, pending.State, "access_denied")
		return
	}
	if decision != "approve" {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	now := server.now().UTC()
	consent := Consent{
		ConsentKey: pending.consentKey(userID), CreatedAtUnix: now.Unix(),
		ExpiresAtUnix: now.Add(policy.ConsentTTL).Unix(),
	}
	server.completeAndRedirect(response, request, requestToken, pending, userID, consent, now)
}

func (server *Server) handleToken(response http.ResponseWriter, request *http.Request, policy TenantPolicy) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Pragma", "no-cache")
	if !validFormRequest(request) || request.Header.Get("Authorization") != "" || parseBoundedForm(response, request) != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	grantType, grantTypeOK := boundedSingleFormValue(request.PostForm, "grant_type", "")
	if !grantTypeOK {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	switch grantType {
	case "authorization_code":
		if !definedFormParametersValid(request.PostForm, []string{"grant_type", "code", "client_id", "resource", "code_verifier"}, nil, "") {
			writeOAuthError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		server.exchangeAuthorizationCode(response, request, policy)
	case "refresh_token":
		if !definedFormParametersValid(request.PostForm, []string{"grant_type", "refresh_token", "client_id", "resource"}, []string{"scope"}, "") {
			writeOAuthError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		server.exchangeRefreshToken(response, request, policy)
	default:
		writeOAuthError(response, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (server *Server) exchangeAuthorizationCode(response http.ResponseWriter, request *http.Request, policy TenantPolicy) {
	clientID := request.PostForm.Get("client_id")
	resourceID := request.PostForm.Get("resource")
	resource, resourceExists := policy.Resources[resourceID]
	if !resourceExists {
		writeOAuthError(response, http.StatusBadRequest, "invalid_target")
		return
	}
	client, clientErr := server.resolveTokenClient(policy, clientID)
	if clientErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		return
	}
	now := server.now().UTC()
	grant, refreshToken, redeemErr := server.store.RedeemAuthorizationCode(request.Context(), request.PostForm.Get("code"), CodeExchange{
		TenantID: policy.TenantID, ClientID: clientID, Resource: resourceID,
		CodeVerifier: request.PostForm.Get("code_verifier"), NowUnix: now.Unix(), RefreshExpiresAtUnix: now.Add(policy.RefreshTokenTTL).Unix(),
	}, server.requireActiveUser)
	if redeemErr != nil {
		if errors.Is(redeemErr, ErrAuthorizationCapacity) {
			writeOAuthCapacityError(response)
		} else if errors.Is(redeemErr, ErrAuthorizationCodeInvalid) || errors.Is(redeemErr, errInactiveUser) {
			writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		} else {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
		}
		return
	}
	if policyErr := server.enforceCurrentGrantPolicy(request.Context(), resource, client, grant.ConsentID, grant.Scope, grant.DisclosurePolicy, now.Unix()); policyErr != nil {
		if errors.Is(policyErr, ErrInvalidScope) {
			writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		} else {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
		}
		return
	}
	identities, identityErr := server.grantedIdentities(request.Context(), grant.TenantID, grant.UserID, resource, grant.Scope)
	if identityErr != nil {
		server.writeIdentityGrantError(response, identityErr)
		return
	}
	refreshGrant := RefreshGrant{
		ConsentID: grant.ConsentID, TenantID: grant.TenantID, UserID: grant.UserID,
		ClientID: grant.ClientID, Resource: grant.Resource, Scope: grant.Scope, DisclosurePolicy: grant.DisclosurePolicy,
		ExpiresAtUnix: now.Add(policy.RefreshTokenTTL).Unix(),
	}
	server.writeTokenResponse(response, refreshGrant, identities, refreshToken, policy.AccessTokenTTL, now)
}

func (server *Server) exchangeRefreshToken(response http.ResponseWriter, request *http.Request, policy TenantPolicy) {
	clientID := request.PostForm.Get("client_id")
	resourceID := request.PostForm.Get("resource")
	requestedScope, scopeOK := normalizeScopeParameter(request.PostForm.Get("scope"))
	if !scopeOK {
		writeOAuthError(response, http.StatusBadRequest, "invalid_scope")
		return
	}
	resource, resourceExists := policy.Resources[resourceID]
	if !resourceExists {
		writeOAuthError(response, http.StatusBadRequest, "invalid_target")
		return
	}
	client, clientErr := server.resolveTokenClient(policy, clientID)
	if clientErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		return
	}
	now := server.now().UTC()
	grant, rotatedToken, rotateErr := server.store.RotateRefreshToken(request.Context(), policy.TenantID, request.PostForm.Get("refresh_token"), clientID, resourceID, requestedScope, now.Unix(), server.requireActiveUser)
	if rotateErr != nil {
		if errors.Is(rotateErr, ErrAuthorizationCapacity) {
			writeOAuthCapacityError(response)
		} else if errors.Is(rotateErr, ErrRefreshTokenScope) {
			writeOAuthError(response, http.StatusBadRequest, "invalid_scope")
		} else if errors.Is(rotateErr, ErrRefreshTokenInvalid) || errors.Is(rotateErr, ErrRefreshTokenReuse) || errors.Is(rotateErr, errInactiveUser) {
			writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		} else {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
		}
		return
	}
	if policyErr := server.enforceCurrentGrantPolicy(request.Context(), resource, client, grant.ConsentID, grant.Scope, grant.DisclosurePolicy, now.Unix()); policyErr != nil {
		if errors.Is(policyErr, ErrInvalidScope) {
			writeOAuthError(response, http.StatusBadRequest, "invalid_grant")
		} else {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
		}
		return
	}
	identities, identityErr := server.grantedIdentities(request.Context(), grant.TenantID, grant.UserID, resource, grant.Scope)
	if identityErr != nil {
		if errors.Is(identityErr, authkit.ErrRequiredIdentityMissing) {
			if err := server.store.RevokeConsent(request.Context(), grant.ConsentID, now.Unix()); err != nil {
				writeOAuthError(response, http.StatusInternalServerError, "server_error")
				return
			}
		}
		server.writeIdentityGrantError(response, identityErr)
		return
	}
	server.writeTokenResponse(response, grant, identities, rotatedToken, policy.AccessTokenTTL, now)
}

func (server *Server) writeTokenResponse(response http.ResponseWriter, grant RefreshGrant, identities oauthvalidator.ProviderIdentities, refreshToken string, ttl time.Duration, now time.Time) {
	accessToken, expiresAt, mintErr := server.signer.MintAccessToken(grant, identities, now, ttl)
	if mintErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	writePrivateJSON(response, http.StatusOK, map[string]any{
		"access_token": accessToken, "token_type": "Bearer",
		"expires_in": int64(expiresAt.Sub(now).Seconds()), "scope": grant.Scope, "refresh_token": refreshToken,
	})
}

func (server *Server) handleRevocation(response http.ResponseWriter, request *http.Request, policy TenantPolicy) {
	response.Header().Set("Cache-Control", "no-store")
	if !validFormRequest(request) || request.Header.Get("Authorization") != "" || parseBoundedForm(response, request) != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	if !definedFormParametersValid(request.PostForm, []string{"token", "client_id"}, []string{"token_type_hint"}, "") {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	token := request.PostForm.Get("token")
	clientID := request.PostForm.Get("client_id")
	now := server.now().UTC()
	var revokeErr error
	if claims, parseErr := server.signer.ParseAccessToken(token, now); parseErr == nil && claims.TenantID == policy.TenantID && claims.ClientID == clientID {
		revokeErr = server.store.RevokeConsent(request.Context(), claims.GrantID, now.Unix())
	} else {
		revokeErr = server.store.RevokeRefreshToken(request.Context(), policy.TenantID, token, clientID, now.Unix())
	}
	if revokeErr != nil {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	response.WriteHeader(http.StatusOK)
}

func (server *Server) resolveClient(ctx context.Context, policy TenantPolicy, clientID string) (Client, error) {
	if client, exists := server.registry.ResolveExplicitClient(policy.TenantID, clientID); exists {
		return client, nil
	}
	if !policy.AllowClientMetadataDocuments {
		return Client{}, ErrUnknownClient
	}
	client, resolveErr := server.metadataResolver.Resolve(ctx, clientID)
	if resolveErr != nil {
		return Client{}, ErrUnknownClient
	}
	return client, nil
}

func (server *Server) resolveTokenClient(policy TenantPolicy, clientID string) (Client, error) {
	if client, exists := server.registry.ResolveExplicitClient(policy.TenantID, clientID); exists {
		return client, nil
	}
	if !policy.AllowClientMetadataDocuments {
		return Client{}, ErrUnknownClient
	}
	if _, validationErr := validateClientIdentifierURL(clientID); validationErr != nil {
		return Client{}, ErrUnknownClient
	}
	return Client{ID: clientID, Source: clientSourceMetadata}, nil
}

func (server *Server) requireActiveUser(ctx context.Context, tenantID string, userID string) error {
	active, err := server.browserSessions.ActiveUser(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if !active {
		return errInactiveUser
	}
	return nil
}

func (server *Server) enforceCurrentGrantPolicy(ctx context.Context, resource Resource, client Client, consentID string, scope string, disclosurePolicy string, nowUnix int64) error {
	if _, _, scopeErr := validateRequestedScopes(resource, client, scope); scopeErr == nil && disclosurePolicy == identityDisclosurePolicy(resource, scope) {
		return nil
	}
	if revokeErr := server.store.RevokeConsent(ctx, consentID, nowUnix); revokeErr != nil {
		return fmt.Errorf("oauth.grant.revoke: %w", revokeErr)
	}
	return ErrInvalidScope
}

func (server *Server) pendingBrowserRequest(response http.ResponseWriter, request *http.Request) (AuthorizationRequest, string, bool) {
	requestToken, requestTokenOK := singleValue(request.URL.Query(), "request")
	if request.Method == http.MethodPost {
		requestToken = request.PostForm.Get("request")
		requestTokenOK = true
	}
	if !requestTokenOK || len(requestToken) > maximumOAuthParameterBytes {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return AuthorizationRequest{}, "", false
	}
	pending, pendingErr := server.store.GetAuthorizationRequest(request.Context(), requestToken, server.now().Unix())
	if pendingErr != nil {
		writeAuthorizationRequestStoreError(response, pendingErr)
		return AuthorizationRequest{}, "", false
	}
	_, resource, resourceErr := server.registry.ResolveResource(pending.TenantID, pending.Resource)
	if resourceErr != nil || pending.DisclosurePolicy != identityDisclosurePolicy(resource, pending.Scope) {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return AuthorizationRequest{}, "", false
	}
	return pending, requestToken, true
}

func (server *Server) consumeAndIssueCodeAndRedirect(response http.ResponseWriter, request *http.Request, requestToken string, pending AuthorizationRequest, userID string, consentID string) {
	now := server.now().UTC()
	server.completeAndRedirect(response, request, requestToken, pending, userID, Consent{ID: consentID}, now)
}

func (server *Server) completeAndRedirect(response http.ResponseWriter, request *http.Request, requestToken string, pending AuthorizationRequest, userID string, consent Consent, now time.Time) {
	if !server.requireGitHubCredential(response, request, pending, requestToken, userID) {
		return
	}
	_, resource, err := server.registry.ResolveResource(pending.TenantID, pending.Resource)
	if err != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_target")
		return
	}
	if _, err := server.grantedIdentities(request.Context(), pending.TenantID, userID, resource, pending.Scope); err != nil {
		if errors.Is(err, authkit.ErrRequiredIdentityMissing) {
			server.redirectAuthorizationError(response, pending.TenantID, pending.RedirectURI, pending.State, "access_denied")
		} else {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
		}
		return
	}
	grant := AuthorizationGrant{
		TenantID: pending.TenantID, UserID: userID,
		ClientID: pending.ClientID, RedirectURI: pending.RedirectURI, Resource: pending.Resource,
		Scope: pending.Scope, DisclosurePolicy: pending.DisclosurePolicy, CodeChallenge: pending.CodeChallenge,
		ExpiresAtUnix: now.Add(server.config.AuthorizationCodeTTL()).Unix(),
	}
	code, issueErr := server.store.CompleteAuthorizationRequest(request.Context(), requestToken, AuthorizationCompletion{
		Request: pending, Consent: consent, Grant: grant, NowUnix: now.Unix(),
	})
	if issueErr != nil {
		writeAuthorizationRequestStoreError(response, issueErr)
		return
	}
	redirectWithParameters(response, pending.RedirectURI, map[string]string{"code": code, "iss": server.config.TenantIssuer(pending.TenantID).Issuer(), "state": pending.State})
}

func writeAuthorizationRequestStoreError(response http.ResponseWriter, storeErr error) {
	if errors.Is(storeErr, ErrAuthorizationCapacity) {
		writeOAuthCapacityError(response)
		return
	}
	if errors.Is(storeErr, ErrAuthorizationRequestInvalid) {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	writeOAuthError(response, http.StatusInternalServerError, "server_error")
}

func writeOAuthCapacityError(response http.ResponseWriter) {
	response.Header().Set("Retry-After", "60")
	writeOAuthError(response, http.StatusTooManyRequests, "temporarily_unavailable")
}

func (request AuthorizationRequest) consentKey(userID string) ConsentKey {
	return ConsentKey{TenantID: request.TenantID, UserID: userID, ClientID: request.ClientID, Resource: request.Resource, Scope: request.Scope, DisclosurePolicy: request.DisclosurePolicy}
}

func endpointPath(address string) string {
	parsed, parseErr := url.Parse(address)
	if parseErr != nil {
		return ""
	}
	return parsed.EscapedPath()
}

func singleValue(values url.Values, name string) (string, bool) {
	entries, exists := values[name]
	return firstSingle(entries, exists)
}

func firstSingle(entries []string, exists bool) (string, bool) {
	returnValue := ""
	if !exists || len(entries) != 1 {
		return returnValue, false
	}
	return entries[0], strings.TrimSpace(entries[0]) == entries[0] && entries[0] != ""
}

func validFormRequest(request *http.Request) bool {
	mediaType, _, parseErr := mime.ParseMediaType(request.Header.Get("Content-Type"))
	return parseErr == nil && mediaType == "application/x-www-form-urlencoded"
}

func parseBoundedForm(response http.ResponseWriter, request *http.Request) error {
	request.Body = http.MaxBytesReader(response, request.Body, maximumOAuthFormBytes)
	return request.ParseForm()
}

func (server *Server) parseBrowserForm(response http.ResponseWriter, request *http.Request, fields []string, untrimmedField string) bool {
	if !validFormRequest(request) || request.Header.Get("Authorization") != "" || !requestOriginMatches(request, server.config.IssuerOrigin()) || parseBoundedForm(response, request) != nil || len(request.PostForm) != len(fields) || !definedFormParametersValid(request.PostForm, fields, nil, untrimmedField) {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func (server *Server) parseBrowserLoginForm(response http.ResponseWriter, request *http.Request) (string, bool) {
	if !validFormRequest(request) || request.Header.Get("Authorization") != "" || !requestOriginMatches(request, server.config.IssuerOrigin()) || parseBoundedForm(response, request) != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return "", false
	}
	provider, providerOK := boundedSingleFormValue(request.PostForm, "provider", "")
	fields := []string{}
	untrimmedField := ""
	switch provider {
	case "password":
		fields = []string{"request", "provider", "email", "password"}
		untrimmedField = "password"
	case "google":
		fields = []string{"request", "provider", "google_id_token", "nonce_token"}
	default:
		providerOK = false
	}
	if !providerOK || len(request.PostForm) != len(fields) || !definedFormParametersValid(request.PostForm, fields, nil, untrimmedField) {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return "", false
	}
	return provider, true
}

func requestOriginMatches(request *http.Request, issuerOrigin string) bool {
	originURL, originErr := url.Parse(request.Header.Get("Origin"))
	issuerURL, issuerErr := url.Parse(issuerOrigin)
	if originErr != nil || issuerErr != nil || originURL.Path != "" || originURL.RawQuery != "" || originURL.Fragment != "" || originURL.User != nil {
		return false
	}
	return originURL.Scheme == issuerURL.Scheme && strings.EqualFold(originURL.Host, issuerURL.Host)
}

func definedFormParametersValid(values url.Values, required []string, optional []string, untrimmedField string) bool {
	for _, name := range required {
		if _, ok := boundedSingleFormValue(values, name, untrimmedField); !ok {
			return false
		}
	}
	for _, name := range optional {
		if entries, exists := values[name]; exists {
			if len(entries) == 1 && entries[0] == "" {
				continue
			}
			if _, ok := boundedSingleFormValue(url.Values{name: entries}, name, untrimmedField); !ok {
				return false
			}
		}
	}
	return true
}

func boundedSingleFormValue(values url.Values, name string, untrimmedField string) (string, bool) {
	entries, exists := values[name]
	if !exists || len(entries) != 1 || entries[0] == "" {
		return "", false
	}
	if name != untrimmedField && (len(entries[0]) > maximumOAuthParameterBytes || strings.TrimSpace(entries[0]) != entries[0]) {
		return "", false
	}
	return entries[0], true
}

func normalizeScopeParameter(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", false
	}
	seen := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		if _, duplicate := seen[field]; duplicate {
			return "", false
		}
		seen[field] = struct{}{}
	}
	sort.Strings(fields)
	return strings.Join(fields, " "), true
}

func redirectIssuerPage(response http.ResponseWriter, endpoint string, requestToken string) {
	redirectWithParameters(response, endpoint, map[string]string{"request": requestToken})
}

func issuerPageURL(endpoint string, requestToken string) string {
	parsed, parseErr := url.Parse(endpoint)
	if parseErr != nil {
		return ""
	}
	query := parsed.Query()
	query.Set("request", requestToken)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func (server *Server) redirectAuthorizationError(response http.ResponseWriter, tenantID string, redirectURI string, state string, code string) {
	redirectWithParameters(response, redirectURI, map[string]string{"error": code, "iss": server.config.TenantIssuer(tenantID).Issuer(), "state": state})
}

func redirectWithParameters(response http.ResponseWriter, address string, parameters map[string]string) {
	parsed, parseErr := url.Parse(address)
	if parseErr != nil {
		writeOAuthError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	query := parsed.Query()
	keys := make([]string, 0, len(parameters))
	for key := range parameters {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		query.Set(key, parameters[key])
	}
	parsed.RawQuery = query.Encode()
	response.Header().Set("Location", parsed.String())
	response.WriteHeader(http.StatusSeeOther)
}

func writeOAuthError(response http.ResponseWriter, status int, code string) {
	writePrivateJSON(response, status, map[string]string{"error": code})
}

func writePublicJSON(response http.ResponseWriter, status int, payload any) {
	response.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(response, status, payload)
}

func writePrivateJSON(response http.ResponseWriter, status int, payload any) {
	response.Header().Set("Cache-Control", "no-store")
	writeJSON(response, status, payload)
}

func writeJSON(response http.ResponseWriter, status int, payload any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(payload)
}

type loginPageData struct {
	RequestToken   string
	ClientName     string
	ResourceName   string
	ErrorMessage   string
	PasswordLogin  bool
	GoogleClientID string
	GoogleNonce    string
	AppleURL       string
	GitHubURL      string
	ScriptNonce    string
}

type consentScopeData struct {
	Name        string
	Description string
}

type consentPageData struct {
	ScriptNonce        string
	RedirectOrigin     string
	RequestToken       string
	ClientName         string
	ClientID           string
	ResourceName       string
	RedirectHost       string
	Loopback           bool
	Scopes             []consentScopeData
	IdentityDisclosure bool
}

func consentPageDataFor(pending AuthorizationRequest, resource Resource, requestToken string) consentPageData {
	parsedRedirect, _ := url.Parse(pending.RedirectURI)
	scopeData := make([]consentScopeData, 0)
	for _, scopeID := range strings.Fields(pending.Scope) {
		scope := resource.Scopes[scopeID]
		scopeData = append(scopeData, consentScopeData{Name: scope.DisplayName, Description: scope.Description})
	}
	return consentPageData{
		RequestToken: requestToken, ClientName: pending.ClientName, ClientID: pending.ClientID,
		ResourceName: pending.ResourceName, RedirectHost: pending.RedirectHost, RedirectOrigin: parsedRedirect.Scheme + "://" + parsedRedirect.Host,
		Loopback:           parsedRedirect.Hostname() == "localhost" || strings.HasPrefix(parsedRedirect.Hostname(), "127."),
		Scopes:             scopeData,
		IdentityDisclosure: len(requiredIdentityProviders(resource, pending.Scope)) != 0,
	}
}

type browserPagePolicy struct {
	scriptNonce        string
	googleLogin        bool
	formRedirectOrigin string
}

func writeBrowserPage(response http.ResponseWriter, status int, page *template.Template, data any, policy browserPagePolicy) {
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.Header().Set("Cache-Control", "no-store")
	formActions := "'self'"
	if policy.formRedirectOrigin != "" {
		formActions += " " + policy.formRedirectOrigin
	}
	contentSecurityPolicy := "default-src 'none'; style-src 'unsafe-inline'; form-action " + formActions + "; base-uri 'none'; frame-ancestors 'none'"
	if policy.scriptNonce != "" {
		contentSecurityPolicy += "; script-src 'nonce-" + policy.scriptNonce + "'"
		if policy.googleLogin {
			contentSecurityPolicy += " https://accounts.google.com; frame-src https://accounts.google.com; connect-src 'self' https://accounts.google.com"
		}
	}
	response.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	response.Header().Set("Referrer-Policy", "origin")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.WriteHeader(status)
	_ = page.Execute(response, data)
}

func (server *Server) writeLoginPage(response http.ResponseWriter, request *http.Request, pending AuthorizationRequest, requestToken string, status int, errorMessage string) {
	methods, methodsErr := server.browserSessions.LoginMethods(pending.TenantID)
	if methodsErr != nil || (!methods.Password && methods.GoogleClientID == "" && !methods.GitHub) {
		writeOAuthError(response, http.StatusInternalServerError, "server_error")
		return
	}
	data := loginPageData{
		RequestToken: requestToken, ClientName: pending.ClientName, ResourceName: pending.ResourceName,
		ErrorMessage: errorMessage, PasswordLogin: methods.Password, GoogleClientID: methods.GoogleClientID,
	}
	if methods.GoogleClientID != "" {
		googleNonce, nonceErr := server.browserSessions.IssueGoogleNonce(request.Context(), pending.TenantID)
		scriptNonce, _, scriptNonceErr := newOpaqueToken("browser_script_nonce")
		if nonceErr != nil || scriptNonceErr != nil {
			writeOAuthError(response, http.StatusInternalServerError, "server_error")
			return
		}
		data.GoogleNonce = googleNonce
		data.ScriptNonce = scriptNonce
	}
	if loginURL := issuerPageURL(server.config.LoginEndpoint(), requestToken); methods.AppleLoginAt(loginURL) {
		data.AppleURL = loginURL + "&" + loginProviderParameter + "=" + appleLoginProvider
	}
	if methods.GitHub {
		data.GitHubURL = tenants.GitHubStartPath + "?" + url.Values{"tenant_id": {pending.TenantID}, "operation": {"oauth"}, "oauth_request": {requestToken}}.Encode()
	}
	parsedRedirect, _ := url.Parse(pending.RedirectURI)
	writeBrowserPage(response, status, loginPage, data, browserPagePolicy{
		scriptNonce: data.ScriptNonce, googleLogin: methods.GoogleClientID != "",
		formRedirectOrigin: parsedRedirect.Scheme + "://" + parsedRedirect.Host,
	})
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Log in to TAuth</title><style>{{template "style"}}</style>{{if .GoogleClientID}}<script src="https://accounts.google.com/gsi/client" async defer></script>{{end}}</head><body data-request-token="{{.RequestToken}}" data-google-client-id="{{.GoogleClientID}}" data-google-nonce="{{.GoogleNonce}}"><main><h1>Log in</h1><p><strong>{{.ClientName}}</strong> is requesting access to {{.ResourceName}}.</p>{{if .ErrorMessage}}<p role="alert" class="error">{{.ErrorMessage}}</p>{{end}}<p id="login-status" role="status" hidden></p><div id="login-controls">{{if .AppleURL}}<p><a href="{{.AppleURL}}">Continue with Apple</a></p>{{end}}{{if .GitHubURL}}<p><a href="{{.GitHubURL}}">Continue with GitHub</a></p>{{end}}{{if .GoogleClientID}}<div id="google-login"></div><p id="google-error" role="alert" class="error" hidden>Google authentication was not accepted.</p><script nonce="{{.ScriptNonce}}">window.addEventListener("load",function(){var root=document.body;var error=document.getElementById("google-error");var controls=document.getElementById("login-controls");var heading=document.querySelector("h1");var status=document.getElementById("login-status");var busy=false;function setPending(pending){busy=pending;controls.hidden=pending;heading.textContent=pending?"Signing in…":"Log in";status.textContent=pending?"Please wait while we sign you in.":"";status.hidden=!pending;document.querySelector("main").setAttribute("aria-busy",String(pending));}if(!window.google||!google.accounts||!google.accounts.id){error.hidden=false;return;}google.accounts.id.initialize({client_id:root.dataset.googleClientId,nonce:root.dataset.googleNonce,callback:async function(result){if(busy){return;}error.hidden=true;setPending(true);try{var response=await fetch(window.location.href,{method:"POST",credentials:"same-origin",headers:{"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request:root.dataset.requestToken,provider:"google",google_id_token:result.credential,nonce_token:root.dataset.googleNonce})});if(!response.ok){throw new Error("login rejected");}var payload=await response.json();if(!payload.next){throw new Error("login continuation missing");}window.location.replace(payload.next);}catch(_failure){setPending(false);error.hidden=false;}}});google.accounts.id.renderButton(document.getElementById("google-login"),{theme:"outline",size:"large",width:320});});</script>{{end}}{{if and .GoogleClientID .PasswordLogin}}<p class="separator">or</p>{{end}}{{if .PasswordLogin}}<form method="post"><input type="hidden" name="request" value="{{.RequestToken}}"><input type="hidden" name="provider" value="password"><label>Email<input name="email" type="email" required autocomplete="username"></label><label>Password<input name="password" type="password" required autocomplete="current-password"></label><button type="submit">Continue</button></form>{{end}}</div></main></body></html>{{define "style"}}:root{color-scheme:dark}body{margin:0;background:#111;color:#eee;font:16px system-ui}main{max-width:30rem;margin:10vh auto;padding:2rem;background:#1b1b1b;border:1px solid #444;border-radius:12px}label{display:block;margin:1rem 0}input,button{box-sizing:border-box;width:100%;padding:.75rem;margin-top:.35rem;background:#242424;color:#fff;border:1px solid #666;border-radius:6px}button{background:#2765d7;border:0;font-weight:700}.error{color:#ff9b9b}.separator{text-align:center;color:#aaa}#google-login{display:flex;justify-content:center;margin:1.25rem 0}{{end}}`))

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Authorize access</title><style>{{template "style"}}</style></head><body><main><h1>Authorize access</h1><p><strong>{{.ClientName}}</strong> wants to access <strong>{{.ResourceName}}</strong>.</p><p class="meta">Client: {{.ClientID}}<br>Return host: {{.RedirectHost}}</p>{{if .Loopback}}<p role="note" class="warning">This client returns to an application on this device.</p>{{end}}<h2>Permissions</h2>{{if .IdentityDisclosure}}<p>This resource receives your verified GitHub user ID. This permission does not grant GitHub repository access.</p>{{end}}<ul>{{range .Scopes}}<li><strong>{{.Name}}</strong><br><span>{{.Description}}</span></li>{{end}}</ul><form method="post"><input type="hidden" name="request" value="{{.RequestToken}}"><div class="actions"><button name="decision" value="deny" class="secondary">Deny</button><button name="decision" value="approve">Approve</button></div></form><p id="consent-status" role="status" hidden></p><script nonce="{{.ScriptNonce}}">(function(){var form=document.querySelector("form");var pending=false;form.addEventListener("submit",function(event){if(pending||!event.submitter){event.preventDefault();return;}pending=true;var decision=document.createElement("input");decision.type="hidden";decision.name=event.submitter.name;decision.value=event.submitter.value;form.appendChild(decision);form.querySelectorAll("button").forEach(function(button){button.disabled=true;});form.setAttribute("aria-busy","true");var status=document.getElementById("consent-status");status.textContent=decision.value==="approve"?"Connecting…":"Cancelling…";status.hidden=false;});})();</script></main></body></html>{{define "style"}}:root{color-scheme:dark}body{margin:0;background:#111;color:#eee;font:16px system-ui}main{max-width:36rem;margin:8vh auto;padding:2rem;background:#1b1b1b;border:1px solid #444;border-radius:12px}.meta{color:#aaa;overflow-wrap:anywhere}.warning{padding:.75rem;background:#392f12;border:1px solid #7b6321}li{margin:.8rem 0}li span{color:#bbb}.actions{display:flex;gap:.75rem;margin-top:1.5rem}button{flex:1;padding:.75rem;background:#2765d7;color:#fff;border:0;border-radius:6px;font-weight:700}button:disabled{opacity:.65;cursor:wait}.secondary{background:#333;border:1px solid #666}{{end}}`))
