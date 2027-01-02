package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testsupport"
)

const (
	namesEndpoint        = "https://names.example.com/mcp"
	githubCredentialsKey = "retained-github-credentials-key-0001"
)

// oauthProviderTenant changes one tenant's MCP endpoints through a scoped credential.
type oauthProviderTenant struct {
	consoleHTTP
	id, path string
	auth     []string
}

func namesResource(identifier string) map[string]any {
	return map[string]any{
		"identifier": identifier, "display_name": "Names",
		"scopes": []any{map[string]any{"identifier": testsupport.LLMProxyScope, "display_name": "Use Names", "description": "Run searches with your credits."}},
	}
}

func namesOAuth(resources ...any) map[string]any {
	return map[string]any{
		"enabled": true, "access_token_ttl": "5m", "refresh_token_ttl": "720h", "consent_ttl": "720h",
		"allow_client_metadata_documents": true, "resources": append([]any{}, resources...),
	}
}

// withOAuthProviderTenant activates a tenant that uses every sign-in provider and applies edit to it.
func withOAuthProviderTenant(t *testing.T, edit func(*tenants.FileTenant), scenario func(oauthProviderTenant)) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	withOAuthManagementService(t, func(owner consoleHTTP) {
		input := owner.tenantInput("Names")
		created, headers := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "names-tenant")
		id, path := created["id"].(string), headers.Get("Location")
		file := providerFile(owner, id)
		file.GoogleNativeClients = []tenants.FileNativeGoogleClient{
			{Platform: "ios", ClientID: "ios-fixture.apps.googleusercontent.com", RedirectURIs: []string{"com.example.names:/google"}},
			{Platform: "android", ClientID: file.GoogleWebClientID, AcquisitionFlow: tenants.NativeGoogleCredentialManager},
		}
		file.AppleOAuth = tenants.FileAppleOAuth{
			Enabled: true, ClientID: "com.example.names.web", NativeClientIDs: []string{"com.example.names"}, TeamID: "TEAMID", KeyID: "KEYID",
			PrivateKey:  strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))),
			RedirectURI: "https://auth.example.com/auth/apple/callback",
		}
		file.PasswordAuth = tenants.FilePasswordAuth{Enabled: true}
		file.AllowedUsers = []string{"member@example.com"}
		file.AccountManagement = tenants.FileAccountManagement{Enabled: true, EmailVerificationTTL: "45m", EmailDelivery: tenants.FileEmailDelivery{
			APIKey: "retained-delivery-key", EmailVerificationURL: "https://localhost:19091/verify",
			PasswordResetURL: "https://localhost:19091/reset", PasswordLinkURL: "https://localhost:19091/link",
		}}
		file.NonceTTL = "3m"
		edit(&file)
		encoded, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		store, err := controlplane.OpenExisting(context.Background(), owner.configuration.Server.DatabaseURL, owner.configuration.Server.TenantEncryptionKey)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		reference, err := controlplane.NewSecretReference(id, "configuration-1", "configuration")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SaveSecret(context.Background(), reference, encoded); err != nil {
			t.Fatal(err)
		}
		owner.request("POST", path+"/activations", map[string]any{"revision": 1}, 201, "If-Match", `"configuration-1"`, "Idempotency-Key", "names-initial")
		machine, auth, _ := providerCredential(owner, input["app_id"].(string), id, []string{"read", "configure", "activate"}, "names-credential")
		machine.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		scenario(oauthProviderTenant{machine, id, path, auth})
	})
}

func (tenant oauthProviderTenant) read() (map[string]any, http.Header) {
	tenant.t.Helper()
	return tenant.request("GET", tenant.path+"/configuration/providers", nil, 200, tenant.auth...)
}

func (tenant oauthProviderTenant) patch(oauth map[string]any, status int) (map[string]any, http.Header) {
	tenant.t.Helper()
	_, current := tenant.read()
	return tenant.request("PATCH", tenant.path+"/configuration/providers", map[string]any{"oauth": oauth}, status, append(tenant.auth, "If-Match", current.Get("ETag"))...)
}

func (tenant oauthProviderTenant) activate(draft map[string]any, headers http.Header) {
	tenant.t.Helper()
	tenant.request("POST", tenant.path+"/activations", map[string]any{"revision": draft["revision"]}, 201,
		append(tenant.auth, "If-Match", headers.Get("ETag"), "Idempotency-Key", fmt.Sprint("names-revision-", draft["revision"]))...)
}

func TestManagementProvidersAddMCPEndpointHTTP(t *testing.T) {
	withOAuthProviderTenant(t, func(*tenants.FileTenant) {}, func(tenant oauthProviderTenant) {
		before := providerFile(tenant.consoleHTTP, tenant.id)
		initial, _ := tenant.read()
		if !reflect.DeepEqual(initial["oauth"], map[string]any{
			"enabled": false, "access_token_ttl": "", "refresh_token_ttl": "", "consent_ttl": "",
			"allow_client_metadata_documents": false, "resources": []any{}, "client_ids": []any{},
		}) {
			t.Fatalf("initial MCP settings = %v", initial["oauth"])
		}
		tenant.checkOAuthTarget(tenant.id, namesEndpoint, http.StatusNotFound)

		draft, headers := tenant.patch(namesOAuth(namesResource(namesEndpoint)), 200)
		tenant.checkOAuthTarget(tenant.id, namesEndpoint, http.StatusNotFound)
		if !reflect.DeepEqual(providerFile(tenant.consoleHTTP, tenant.id), before) {
			t.Fatal("a draft changed the active configuration")
		}
		tenant.activate(draft, headers)
		tenant.checkOAuthTarget(tenant.id, namesEndpoint, http.StatusSeeOther)
		tenant.checkOAuthTarget(tenant.id, namesEndpoint+"/", http.StatusBadRequest)

		after := providerFile(tenant.consoleHTTP, tenant.id)
		if len(after.OAuth.Resources) != 1 || after.OAuth.Resources[0].Identifier != namesEndpoint {
			t.Fatalf("stored endpoints = %v", after.OAuth.Resources)
		}
		after.OAuth = before.OAuth
		if !reflect.DeepEqual(after, before) {
			t.Fatal("an MCP endpoint changed another tenant setting")
		}

		same, _ := tenant.patch(namesOAuth(namesResource(namesEndpoint)), 200)
		partial, _ := tenant.patch(map[string]any{"enabled": true}, 200)
		if same["revision"] != draft["revision"] || partial["revision"] != draft["revision"] {
			t.Fatal("unchanged MCP settings advanced the revision")
		}
		shorter, _ := tenant.patch(map[string]any{"access_token_ttl": "2m"}, 200)
		expected := draft["oauth"].(map[string]any)
		expected["access_token_ttl"] = "2m"
		if !reflect.DeepEqual(shorter["oauth"], expected) {
			t.Fatalf("a partial change replaced omitted settings: %v", shorter["oauth"])
		}

		removed, headers := tenant.patch(map[string]any{"enabled": false}, 200)
		tenant.activate(removed, headers)
		tenant.checkOAuthTarget(tenant.id, namesEndpoint, http.StatusNotFound)
		if !reflect.DeepEqual(providerFile(tenant.consoleHTTP, tenant.id), before) {
			t.Fatal("removal of the MCP settings did not restore the tenant")
		}
	})
}

func TestManagementProvidersRejectInvalidMCPSettingsHTTP(t *testing.T) {
	withOAuthProviderTenant(t, func(*tenants.FileTenant) {}, func(tenant oauthProviderTenant) {
		withCredential := namesResource(namesEndpoint)
		withCredential["github_credentials_key"] = githubCredentialsKey
		withoutEnabled := namesOAuth(namesResource(namesEndpoint))
		delete(withoutEnabled, "enabled")
		withoutClients := namesOAuth(namesResource(namesEndpoint))
		withoutClients["allow_client_metadata_documents"] = false
		withoutScope := namesResource(namesEndpoint)
		withoutScope["scopes"] = []any{}
		withoutGitHub := namesResource(namesEndpoint)
		withoutGitHub["scopes"].([]any)[0].(map[string]any)["identity_providers"] = []any{tenants.GitHubProvider}
		for name, scenario := range map[string]struct {
			oauth  map[string]any
			status int
		}{
			"null resources":              {map[string]any{"resources": nil}, 400},
			"unknown field":               {map[string]any{"clients": []any{}}, 400},
			"backend credential":          {namesOAuth(withCredential), 400},
			"settings without enabled":    {withoutEnabled, 422},
			"no permitted client":         {withoutClients, 422},
			"no endpoint":                 {namesOAuth(), 422},
			"endpoint without scope":      {namesOAuth(withoutScope), 422},
			"GitHub scope without GitHub": {namesOAuth(withoutGitHub), 422},
			"endpoint without HTTPS":      {namesOAuth(namesResource("http://names.example.com/mcp")), 422},
			"duplicate endpoint":          {namesOAuth(namesResource(namesEndpoint), namesResource(namesEndpoint)), 422},
			"disabled with new settings":  {map[string]any{"enabled": false, "access_token_ttl": "5m"}, 422},
		} {
			failure, _ := tenant.patch(scenario.oauth, scenario.status)
			if scenario.status == 422 && failure["code"] != "management.provider_configuration_invalid" {
				t.Errorf("%s: code = %v", name, failure["code"])
			}
		}
		if current, _ := tenant.read(); current["revision"] != float64(1) {
			t.Fatal("a rejected change created a revision")
		}
	})
}

func TestManagementProvidersKeepMCPClientsAndCredentialsHTTP(t *testing.T) {
	const origin = "https://code.example.com/mcp"
	disclosure := tenants.FileOAuthScope{Identifier: "code:read", DisplayName: "Read code", Description: "Read your repositories.", IdentityProviders: []string{tenants.GitHubProvider}}
	withOAuthProviderTenant(t, func(file *tenants.FileTenant) {
		file.OAuth = tenants.FileOAuthAuthorization{
			Enabled: true, AccessTokenTTL: "5m", RefreshTokenTTL: "720h", ConsentTTL: "720h", AllowClientMetadataDocuments: true,
			Resources: []tenants.FileOAuthResource{{Identifier: origin, DisplayName: "Code", GitHubCredentialsKey: githubCredentialsKey, Scopes: []tenants.FileOAuthScope{disclosure}}},
			Clients: []tenants.FileOAuthClient{{
				ID: "registered-client", DisplayName: "Registered client", ApplicationType: "web", RedirectURIs: []string{"https://client.example.com/callback"},
				Grants: []tenants.FileOAuthClientGrant{{Resource: origin, Scopes: []string{"code:read"}}},
			}},
		}
		file.GitHubOAuth = tenants.FileGitHubOAuth{Enabled: true, ClientID: "github-fixture", ClientSecret: "github-fixture-secret", RedirectURI: "https://auth.example.com" + tenants.GitHubCallbackPath,
			Scopes: strings.Fields(tenants.GitHubRepositoryScope), CredentialKey: strings.Repeat("k", 32)}
	}, func(tenant oauthProviderTenant) {
		before := providerFile(tenant.consoleHTTP, tenant.id)
		view, _ := tenant.read()
		encoded, _ := json.Marshal(view)
		if strings.Contains(string(encoded), githubCredentialsKey) {
			t.Fatal("the provider view disclosed a backend credential")
		}
		oauth := view["oauth"].(map[string]any)
		stored := oauth["resources"].([]any)[0].(map[string]any)
		if stored["github_credentials_key_configured"] != true || !reflect.DeepEqual(oauth["client_ids"], []any{"registered-client"}) {
			t.Fatalf("stored MCP settings = %v", oauth)
		}
		delete(stored, "github_credentials_key_configured")

		draft, headers := tenant.patch(map[string]any{"resources": []any{stored, namesResource(namesEndpoint)}}, 200)
		tenant.activate(draft, headers)
		tenant.checkOAuthTarget(tenant.id, namesEndpoint, http.StatusSeeOther)
		after := providerFile(tenant.consoleHTTP, tenant.id)
		after.OAuth.Resources = after.OAuth.Resources[:1]
		if !reflect.DeepEqual(after, before) {
			t.Fatal("a second MCP endpoint changed the existing settings")
		}

		// The registered client still uses the first endpoint, so neither change can remove it.
		tenant.patch(map[string]any{"resources": []any{namesResource(namesEndpoint)}}, 422)
		tenant.patch(map[string]any{"enabled": false}, 422)
	})
}
