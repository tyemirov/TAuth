package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/oauthserver"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testconfig"
	"github.com/tyemirov/tauth/internal/testsupport"
)

// llmProxyProvisioning changes the production LLM Proxy tenant through a scoped provisioning credential.
type llmProxyProvisioning struct {
	consoleHTTP
	owner        consoleHTTP
	contribution map[string]any
	path         string
	auth         []string
}

// withOAuthManagementService runs the OAuth issuer with the published client metadata responses.
func withOAuthManagementService(t *testing.T, scenario func(consoleHTTP)) {
	t.Helper()
	t.Setenv("TAUTH_PINGWIN_ADDRESS", testconfig.EmailDelivery.ServerAddress)
	t.Setenv("TAUTH_PINGWIN_KEY_SETUP_URL", managementKeySetupURL)
	previous := buildClientMetadataResolver
	buildClientMetadataResolver = func(policy appconfig.ClientMetadataPolicy) oauthserver.MetadataClientResolver {
		return oauthserver.NewClientMetadataResolverWithTransport(policy, testsupport.PublishedClientMetadata())
	}
	defer func() { buildClientMetadataResolver = previous }()
	service, err := appconfig.LoadConfig(managedServiceConfig)
	if err != nil {
		t.Fatal(err)
	}
	service.Server.DatabaseURL = ""
	withPreparedManagementService(t, testconfig.Prepare(t, *service), consoleGoogleValidator{}, func(owner consoleHTTP) {
		owner.request("PUT", controlplane.OwnerPath, nil, 201)
		scenario(owner)
	})
}

// withLLMProxyProvisioning creates the LLM Proxy tenant through a scoped provisioning credential.
func withLLMProxyProvisioning(t *testing.T, scenario func(*llmProxyProvisioning)) {
	t.Helper()
	payload, err := os.ReadFile("../../tests/fixtures/provisioning/llm-proxy.json")
	if err != nil {
		t.Fatal(err)
	}
	var contribution map[string]any
	if err := json.Unmarshal(payload, &contribution); err != nil {
		t.Fatal(err)
	}
	withOAuthManagementService(t, func(owner consoleHTTP) {
		credential, _ := owner.request("POST", controlplane.CredentialsPath, map[string]any{
			"app_id": owner.fixtureApp(), "name": "Resource provisioning", "operations": []string{"read", "configure", "activate"},
			"tenant_ids": []string{}, "allow_create": true,
		}, 201, "Idempotency-Key", "oauth-credential")
		machine := owner
		client := *owner.client
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		machine.client, machine.origin = &client, ""
		auth := []string{"Authorization", "Bearer " + credential["token"].(string)}
		_, created := machine.request("POST", controlplane.TenantsPath, map[string]any{
			"id": testsupport.LLMProxyTenant, "name": "LLM Proxy",
		}, 201, append(auth, "Idempotency-Key", testsupport.LLMProxyTenant)...)
		scenario(&llmProxyProvisioning{machine, owner, contribution, created.Get("Location"), auth})
	})
}

func (tenant *llmProxyProvisioning) save(generation int, resource string) (map[string]any, http.Header) {
	tenant.t.Helper()
	oauth := tenant.contribution["desired"].(map[string]any)["tenant"].(map[string]any)["oauth"].(map[string]any)
	oauth["resources"].([]any)[0].(map[string]any)["identifier"] = resource
	for _, client := range oauth["clients"].([]any) {
		client.(map[string]any)["grants"].([]any)[0].(map[string]any)["resource"] = resource
	}
	_, current := tenant.request("GET", tenant.path+"/configuration", nil, 200, tenant.auth...)
	body := map[string]any{"provisioning": map[string]any{"generation": generation, "contribution": tenant.contribution}}
	return tenant.request("PUT", tenant.path+"/configuration", body, 200, append(tenant.auth, "If-Match", current.Get("ETag"))...)
}

func (tenant *llmProxyProvisioning) activate(draft map[string]any, headers http.Header) {
	tenant.t.Helper()
	result, _ := tenant.request("POST", tenant.path+"/activations", map[string]any{"revision": draft["revision"]}, 201,
		append(tenant.auth, "If-Match", headers.Get("ETag"), "Idempotency-Key", fmt.Sprint("oauth-revision-", draft["revision"]))...)
	if result["state"] != "succeeded" || result["revision"] != draft["revision"] {
		tenant.t.Fatal("tenant activation did not publish the requested revision")
	}
}

func TestConsoleProvisioningMCPResourceActivation(t *testing.T) {
	const origin, endpoint = testsupport.LLMProxyOrigin, testsupport.LLMProxyMCPResource
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		tenant.activate(tenant.save(1, origin))
		previous := providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant)
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, origin, http.StatusSeeOther)
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, origin+"/", http.StatusBadRequest)
		draft, headers := tenant.save(2, endpoint)
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, origin, http.StatusSeeOther)
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, endpoint, http.StatusBadRequest)

		tenant.activate(draft, headers)
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, endpoint, http.StatusSeeOther)
		for _, other := range []string{origin, origin + "/", endpoint + "/"} {
			tenant.checkOAuthTarget(testsupport.LLMProxyTenant, other, http.StatusBadRequest)
		}
		previous.OAuth.Resources[0].Identifier = endpoint
		if !reflect.DeepEqual(providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant), previous) {
			t.Fatal("persisted tenant update must change only the resource identifier")
		}
	})
}

// TestConsoleProvisioningRegisteredClientActivation uses an invented client, because LLM Proxy registers none.
func TestConsoleProvisioningRegisteredClientActivation(t *testing.T) {
	const origin, endpoint = testsupport.LLMProxyOrigin, testsupport.LLMProxyMCPResource
	const clientID, redirect = "registered-client", "https://client.example.invalid/callback"
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		oauth := tenant.contribution["desired"].(map[string]any)["tenant"].(map[string]any)["oauth"].(map[string]any)
		oauth["clients"] = []any{map[string]any{
			"id": clientID, "display_name": "Registered client", "application_type": "web", "redirect_uris": []any{redirect},
			"grants": []any{map[string]any{"resource": origin, "scopes": []any{testsupport.LLMProxyScope}}},
		}}
		tenant.activate(tenant.save(1, origin))
		previous := providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant)
		tenant.checkClientTarget(testsupport.LLMProxyTenant, clientID, redirect, origin, http.StatusSeeOther)
		draft, headers := tenant.save(2, endpoint)
		tenant.checkClientTarget(testsupport.LLMProxyTenant, clientID, redirect, origin, http.StatusSeeOther)
		tenant.checkClientTarget(testsupport.LLMProxyTenant, clientID, redirect, endpoint, http.StatusBadRequest)

		tenant.activate(draft, headers)
		tenant.checkClientTarget(testsupport.LLMProxyTenant, clientID, redirect, endpoint, http.StatusSeeOther)
		tenant.checkClientTarget(testsupport.LLMProxyTenant, clientID, redirect, origin, http.StatusBadRequest)
		previous.OAuth.Resources[0].Identifier = endpoint
		previous.OAuth.Clients[0].Grants[0].Resource = endpoint
		if !reflect.DeepEqual(providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant), previous) {
			t.Fatal("persisted tenant update must change only the resource identifier and client grant")
		}
	})
}

// TestConsoleProvisioningPublishesTenantIssuer checks the public issuer of an activated tenant.
func TestConsoleProvisioningPublishesTenantIssuer(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		const metadataPath = "/.well-known/oauth-authorization-server"
		service := tenant.configuration.OAuthServer()
		issuer := service.TenantIssuer(testsupport.LLMProxyTenant)
		tenant.request("GET", metadataPath+"/"+testsupport.LLMProxyTenant, nil, http.StatusNotFound)
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		response, err := tenant.client.Get(tenant.base + metadataPath + "/" + testsupport.LLMProxyTenant)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var metadata map[string]any
		if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || metadata["issuer"] != issuer.Issuer() || !reflect.DeepEqual(metadata["scopes_supported"], []any{testsupport.LLMProxyScope}) {
			t.Fatalf("unexpected tenant metadata: %v", metadata)
		}
		tenant.request("GET", metadataPath, nil, http.StatusNotFound)

		tenantConfig, err := tenants.LoadConfigFromDocument(tenants.FileDocument{Tenants: []tenants.FileTenant{providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant)}})
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]struct{}{"/" + testsupport.LLMProxyTenant + "/oauth/authorize": {}, "/oauth/login": {}, "/oauth/consent": {}}
		if paths := oauthBrowserEndpointPaths(service, tenantConfig); !reflect.DeepEqual(paths, want) {
			t.Fatalf("paths without CORS = %v, want %v", paths, want)
		}
	})
}

// checkOAuthTarget sends the authorization requests of Claude Code and Codex for one resource to one tenant issuer.
func (machine consoleHTTP) checkOAuthTarget(tenantID, resource string, status int) {
	machine.t.Helper()
	for client, redirect := range map[string]string{
		testsupport.ClaudeCodeClient: "http://localhost:53682/callback",
		testsupport.CodexClient:      "http://127.0.0.1:51196/callback",
	} {
		machine.checkClientTarget(tenantID, client, redirect, resource, status)
	}
}

// checkClientTarget expects the login redirect, an invalid_target error, or an absent issuer for one client.
func (machine consoleHTTP) checkClientTarget(tenantID, client, redirect, resource string, status int) {
	t := machine.t
	t.Helper()
	query := url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect},
		"resource": {resource}, "scope": {testsupport.LLMProxyScope}, "state": {"test-state"},
		"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
	}
	response, err := machine.client.Get(machine.base + "/" + tenantID + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var failure struct{ Error string }
	if response.StatusCode == http.StatusBadRequest {
		err = json.NewDecoder(response.Body).Decode(&failure)
	}
	if err != nil || response.StatusCode != status {
		t.Fatalf("authorize %s for %s: status %d %s, want %d, decode error %v", resource, client, response.StatusCode, failure.Error, status, err)
	}
	if status == http.StatusSeeOther {
		if !strings.HasPrefix(response.Header.Get("Location"), machine.configuration.OAuthServer().LoginEndpoint()+"?request=") {
			t.Fatalf("authorize %s for %s did not reach login", resource, client)
		}
	} else if status == http.StatusBadRequest && failure.Error != "invalid_target" {
		t.Fatalf("authorize %s for %s: error %q", resource, client, failure.Error)
	}
}
