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
	"github.com/tyemirov/tauth/internal/testconfig"
)

func TestConsoleProvisioningMCPResourceActivation(t *testing.T) {
	const (
		origin   = "https://api.example.invalid"
		endpoint = origin + "/mcp"
	)
	t.Setenv("TAUTH_TRUSTED_PROXY_HOSTS", "")
	t.Setenv("TAUTH_TRUSTED_PROXY_LOOKUP_TIMEOUT", "")
	t.Setenv("TAUTH_PINGWIN_ADDRESS", testconfig.EmailDelivery.ServerAddress)
	t.Setenv("TAUTH_PINGWIN_KEY_SETUP_URL", managementKeySetupURL)
	service, err := appconfig.LoadConfig(managedServiceConfig)
	if err != nil {
		t.Fatal(err)
	}
	service.Server.DatabaseURL = ""
	config := testconfig.Prepare(t, *service)
	payload, err := os.ReadFile("../../tests/fixtures/provisioning/browser-demo.json")
	if err != nil {
		t.Fatal(err)
	}
	var contribution map[string]any
	if err := json.Unmarshal(payload, &contribution); err != nil {
		t.Fatal(err)
	}
	tenant := contribution["desired"].(map[string]any)["tenant"].(map[string]any)
	tenantID := tenant["id"].(string)
	withPreparedManagementService(t, config, consoleGoogleValidator{}, func(owner consoleHTTP) {
		owner.request("PUT", controlplane.OwnerPath, nil, 201)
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
			"id": tenantID, "name": tenant["display_name"],
		}, 201, append(auth, "Idempotency-Key", tenantID)...)
		path := created.Get("Location")
		save := func(generation int) (map[string]any, http.Header) {
			t.Helper()
			_, current := machine.request("GET", path+"/configuration", nil, 200, auth...)
			body := map[string]any{"provisioning": map[string]any{"generation": generation, "contribution": contribution}}
			return machine.request("PUT", path+"/configuration", body, 200, append(auth, "If-Match", current.Get("ETag"))...)
		}
		activate := func(draft map[string]any, headers http.Header) {
			t.Helper()
			result, _ := machine.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201,
				append(auth, "If-Match", headers.Get("ETag"), "Idempotency-Key", fmt.Sprint("oauth-revision-", draft["revision"]))...)
			if result["state"] != "succeeded" || result["revision"] != draft["revision"] {
				t.Fatal("tenant activation did not publish the requested revision")
			}
		}

		activate(save(1))
		previous := providerFile(owner, tenantID)
		machine.checkOAuthTarget(origin, http.StatusSeeOther)
		machine.checkOAuthTarget(origin+"/", http.StatusBadRequest)
		oauth := tenant["oauth"].(map[string]any)
		oauth["resources"].([]any)[0].(map[string]any)["identifier"] = endpoint
		registered := oauth["clients"].([]any)[0].(map[string]any)
		registered["grants"].([]any)[0].(map[string]any)["resource"] = endpoint
		draft, headers := save(2)
		machine.checkOAuthTarget(origin, http.StatusSeeOther)
		machine.checkOAuthTarget(endpoint, http.StatusBadRequest)

		activate(draft, headers)
		machine.checkOAuthTarget(endpoint, http.StatusSeeOther)
		for _, other := range []string{origin, origin + "/", endpoint + "/"} {
			machine.checkOAuthTarget(other, http.StatusBadRequest)
		}
		previous.OAuth.Resources[0].Identifier = endpoint
		previous.OAuth.Clients[0].Grants[0].Resource = endpoint
		if !reflect.DeepEqual(providerFile(owner, tenantID), previous) {
			t.Fatal("persisted tenant update must change only the resource identifier and client grant")
		}
	})
}

func (machine consoleHTTP) checkOAuthTarget(resource string, status int) {
	t := machine.t
	t.Helper()
	query := url.Values{
		"response_type": {"code"}, "client_id": {"example-client"}, "redirect_uri": {"https://ui.example.invalid/oauth/callback"},
		"resource": {resource}, "scope": {"example:use"}, "state": {"test-state"},
		"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
	}
	response, err := machine.client.Get(machine.base + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		t.Fatalf("authorize %s: status %d, want %d", resource, response.StatusCode, status)
	}
	if status == http.StatusSeeOther {
		if !strings.HasPrefix(response.Header.Get("Location"), machine.configuration.OAuthServer().LoginEndpoint()+"?request=") {
			t.Fatalf("authorize %s did not reach login", resource)
		}
		return
	}
	var failure struct{ Error string }
	if err := json.NewDecoder(response.Body).Decode(&failure); err != nil || failure.Error != "invalid_target" {
		t.Fatalf("authorize %s: error %q, decode error %v", resource, failure.Error, err)
	}
}
