package oauthserver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/web"
)

const (
	// otherOAuthTenant shares its name with the first segment of the TAuth session routes.
	otherOAuthTenant = "auth"
	otherOAuthScope  = "other-tenant:use"
)

type tenantIssuerFixture struct {
	origin    string
	transport http.RoundTripper
	jwks      JWKSet
}

// newTenantIssuerFixture serves two tenants that register the same MCP endpoint.
func newTenantIssuerFixture(t *testing.T, storage string) tenantIssuerFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + listener.Addr().String()
	config, _ := loadOAuthTestConfig(t, origin)
	document := config.TenantDocument()
	other := document.Tenants[0]
	other.ID = otherOAuthTenant
	other.TenantOrigins = []string{"https://other-tenant.example.com"}
	other.SessionCookieName, other.RefreshCookieName = "app_session_other", "app_refresh_other"
	resource := other.OAuth.Resources[0]
	resource.Scopes = append(slices.Clone(resource.Scopes), tenants.FileOAuthScope{Identifier: otherOAuthScope, DisplayName: "Use the other tenant", Description: "Use the other tenant."})
	other.OAuth.Resources = []tenants.FileOAuthResource{resource}
	document.Tenants = append(document.Tenants, other)
	tenantConfig, err := tenants.LoadConfigFromDocument(document)
	if err != nil {
		t.Fatalf("two tenants must be able to register the same resource: %v", err)
	}
	databaseURL := migratedSQLiteURL(t)
	accounts, err := authkit.NewDatabaseUserStore(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := authkit.HashPassword(testOAuthPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{testOAuthTenant, otherOAuthTenant} {
		if err := accounts.UpsertPasswordCredential(context.Background(), tenant, authkit.PasswordCredentialSeed{
			UserEmail: "user@example.com", DisplayName: "User of " + tenant, PasswordHash: passwordHash,
		}); err != nil {
			t.Fatal(err)
		}
	}
	var store Store = NewMemoryStore()
	if storage == "sqlite" {
		if store, err = NewDatabaseStore(context.Background(), databaseURL); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := NewRegistry(tenantConfig)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(config.OAuthServer())
	if err != nil {
		t.Fatal(err)
	}
	baseConfig := authkit.ServerConfig{AppJWTIssuer: "tauth", SessionTTL: 15 * time.Minute, RefreshTTL: time.Hour, NonceTTL: 5 * time.Minute}
	tenantRegistry := authkit.BuildTenantRegistry(baseConfig, tenantConfig, authkit.CookieSameSiteMode(false))
	users, refresh, nonces := web.NewInMemoryUsers(), authkit.NewMemoryRefreshTokenStore(), authkit.NewMemoryNonceStore(time.Minute)
	server, err := NewServer(config.OAuthServer(), registry, store, signer, publishedMetadataResolver(config),
		authkit.NewOAuthBrowserSessions(tenantRegistry, users, refresh, nonces, accounts))
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	authkit.MountAuthRoutesWithPassword(router, tenantRegistry, users, refresh, nonces, accounts, newTestPasswordResetDispatcher(t), nil, nil)
	if err := server.Mount(router); err != nil {
		t.Fatal(err)
	}
	return tenantIssuerFixture{origin: origin, transport: serveHTTPS(t, listener, router), jwks: signer.JWKS()}
}

func (fixture tenantIssuerFixture) issuer(tenant string) string { return fixture.origin + "/" + tenant }

func (fixture tenantIssuerFixture) browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: fixture.transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// authorize signs in to one tenant issuer, answers the consent page, and returns the client callback.
func (fixture tenantIssuerFixture) authorize(t *testing.T, client *http.Client, tenant, verifier, decision string) string {
	t.Helper()
	response := doRequest(t, client, http.MethodGet, authorizationURL(fixture.issuer(tenant), pkceChallenge(verifier), "state-"+tenant, testOAuthRedirect, testOAuthResource, testOAuthScope, testOAuthClient), nil)
	assertStatus(t, response, http.StatusSeeOther)
	location := response.Header.Get("Location")
	readBody(t, response)
	if !strings.HasPrefix(location, fixture.origin+"/oauth/login?request=") {
		t.Fatalf("issuer %s did not reach the shared login page: %s", fixture.issuer(tenant), location)
	}
	requestToken := queryValue(t, location, "request")
	response = doRequest(t, client, http.MethodPost, fixture.origin+"/oauth/login", strings.NewReader(url.Values{
		"request": {requestToken}, "provider": {"password"}, "email": {"user@example.com"}, "password": {testOAuthPassword},
	}.Encode()))
	assertStatus(t, response, http.StatusSeeOther)
	readBody(t, response)
	response = doRequest(t, client, http.MethodPost, fixture.origin+"/oauth/consent", strings.NewReader(url.Values{"request": {requestToken}, "decision": {decision}}.Encode()))
	assertStatus(t, response, http.StatusSeeOther)
	readBody(t, response)
	return response.Header.Get("Location")
}

func (fixture tenantIssuerFixture) post(t *testing.T, client *http.Client, tenant, endpoint string, form url.Values) *http.Response {
	t.Helper()
	return doRequest(t, client, http.MethodPost, fixture.issuer(tenant)+"/oauth/"+endpoint, strings.NewReader(form.Encode()))
}

func refreshTokenForm(refreshToken string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testOAuthClient}, "resource": {testOAuthResource}}
}

func TestTenantIssuersPublishSeparateMetadata(t *testing.T) {
	fixture := newTenantIssuerFixture(t, "memory")
	client := fixture.browser(t)
	for tenant, scopes := range map[string][]string{
		testOAuthTenant:  {testOAuthScope},
		otherOAuthTenant: {testOAuthScope, otherOAuthScope},
	} {
		response := doRequest(t, client, http.MethodGet, fixture.origin+authorizationServerMetadataPath+"/"+tenant, nil)
		assertStatus(t, response, http.StatusOK)
		var metadata struct {
			Issuer                string   `json:"issuer"`
			AuthorizationEndpoint string   `json:"authorization_endpoint"`
			TokenEndpoint         string   `json:"token_endpoint"`
			RevocationEndpoint    string   `json:"revocation_endpoint"`
			JWKSURI               string   `json:"jwks_uri"`
			Scopes                []string `json:"scopes_supported"`
		}
		if err := json.Unmarshal([]byte(readBody(t, response)), &metadata); err != nil {
			t.Fatal(err)
		}
		issuer := fixture.issuer(tenant)
		if metadata.Issuer != issuer || metadata.AuthorizationEndpoint != issuer+"/oauth/authorize" || metadata.TokenEndpoint != issuer+"/oauth/token" ||
			metadata.RevocationEndpoint != issuer+"/oauth/revoke" || metadata.JWKSURI != fixture.origin+"/oauth/jwks" {
			t.Fatalf("unexpected metadata of tenant %s: %+v", tenant, metadata)
		}
		slices.Sort(scopes)
		if !slices.Equal(metadata.Scopes, scopes) {
			t.Fatalf("tenant %s publishes scopes %v, want %v", tenant, metadata.Scopes, scopes)
		}
	}
}

func TestSharedAndUnknownIssuersAreAbsent(t *testing.T) {
	fixture := newTenantIssuerFixture(t, "memory")
	client := fixture.browser(t)
	verifier := strings.Repeat("a", 43)
	for name, issuer := range map[string]string{"shared": fixture.origin, "unknown": fixture.issuer("unknown-tenant")} {
		t.Run(name, func(t *testing.T) {
			metadata := fixture.origin + authorizationServerMetadataPath + strings.TrimPrefix(issuer, fixture.origin)
			for _, address := range []string{metadata, authorizationURL(issuer, pkceChallenge(verifier), "state", testOAuthRedirect, testOAuthResource, testOAuthScope, testOAuthClient)} {
				response := doRequest(t, client, http.MethodGet, address, nil)
				assertStatus(t, response, http.StatusNotFound)
				readBody(t, response)
			}
			for endpoint, form := range map[string]url.Values{
				"token": codeTokenForm("unused-code", verifier), "revoke": {"token": {"unused-token"}, "client_id": {testOAuthClient}},
			} {
				response := doRequest(t, client, http.MethodPost, issuer+"/oauth/"+endpoint, strings.NewReader(form.Encode()))
				assertStatus(t, response, http.StatusNotFound)
				readBody(t, response)
			}
		})
	}
}

func TestTenantIssuersIsolateTheSameResource(t *testing.T) {
	for _, storage := range []string{"memory", "sqlite"} {
		t.Run(storage, func(t *testing.T) {
			fixture := newTenantIssuerFixture(t, storage)
			verifier := strings.Repeat("a", 43)
			for tenant, foreign := range map[string]string{testOAuthTenant: otherOAuthTenant, otherOAuthTenant: testOAuthTenant} {
				client := fixture.browser(t)
				denied := fixture.authorize(t, fixture.browser(t), tenant, verifier, "deny")
				if queryValue(t, denied, "iss") != fixture.issuer(tenant) || queryValue(t, denied, "error") != "access_denied" {
					t.Fatalf("unexpected denial: %s", denied)
				}
				callback := fixture.authorize(t, client, tenant, verifier, "approve")
				if queryValue(t, callback, "iss") != fixture.issuer(tenant) {
					t.Fatalf("unexpected callback issuer: %s", callback)
				}

				// A request to the other issuer fails and does not consume the code.
				codeForm := codeTokenForm(queryValue(t, callback, "code"), verifier)
				assertOAuthError(t, fixture.post(t, client, foreign, "token", codeForm), "invalid_grant")
				tokens := decodeTokenResponse(t, fixture.post(t, client, tenant, "token", codeForm))

				claims, err := newResourceValidator(t, fixture.issuer(tenant), fixture.jwks, time.Now).ValidateToken(t.Context(), tokens.AccessToken)
				if err != nil || claims.TenantID != tenant {
					t.Fatalf("validate the token of tenant %s: claims=%+v err=%v", tenant, claims, err)
				}
				for _, issuer := range []string{fixture.issuer(foreign), fixture.origin} {
					if _, err := newResourceValidator(t, issuer, fixture.jwks, time.Now).ValidateToken(t.Context(), tokens.AccessToken); err == nil {
						t.Fatalf("issuer %s accepted a token of tenant %s", issuer, tenant)
					}
				}

				// The other issuer cannot rotate or revoke the grant, and it does not end the token family.
				assertOAuthError(t, fixture.post(t, client, foreign, "token", refreshTokenForm(tokens.RefreshToken)), "invalid_grant")
				for _, token := range []string{tokens.RefreshToken, tokens.AccessToken} {
					response := fixture.post(t, client, foreign, "revoke", url.Values{"token": {token}, "client_id": {testOAuthClient}})
					assertStatus(t, response, http.StatusOK)
					readBody(t, response)
				}
				rotated := decodeTokenResponse(t, fixture.post(t, client, tenant, "token", refreshTokenForm(tokens.RefreshToken)))

				response := fixture.post(t, client, tenant, "revoke", url.Values{"token": {rotated.AccessToken}, "client_id": {testOAuthClient}})
				assertStatus(t, response, http.StatusOK)
				readBody(t, response)
				assertOAuthError(t, fixture.post(t, client, tenant, "token", refreshTokenForm(rotated.RefreshToken)), "invalid_grant")
			}
		})
	}
}
