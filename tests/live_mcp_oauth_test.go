//go:build live

package productionconfig_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var resourceMetadataParameter = regexp.MustCompile(`resource_metadata="([^"]+)"`)

// TestLiveMCPAuthorizationReachesLogin follows the discovery of an MCP client from each deployed endpoint to the
// TAuth login page. It reads the resource from the endpoint, so a tenant that registers another resource fails.
// It sends no credentials. Each run creates authorization requests that expire after five minutes.
func TestLiveMCPAuthorizationReachesLogin(t *testing.T) {
	endpoints := strings.Fields(os.Getenv("MCP_ENDPOINTS"))
	if len(endpoints) == 0 {
		t.Fatal("MCP_ENDPOINTS is required")
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(t *testing.T, address string, target any) {
		t.Helper()
		response, err := client.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", address, response.StatusCode)
		}
		if err := json.NewDecoder(response.Body).Decode(target); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint, func(t *testing.T) {
			response, err := client.Post(endpoint, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			challenge := resourceMetadataParameter.FindStringSubmatch(response.Header.Get("WWW-Authenticate"))
			if response.StatusCode != http.StatusUnauthorized || challenge == nil {
				t.Fatalf("unauthenticated MCP request: status %d without a metadata challenge", response.StatusCode)
			}
			var resource struct {
				Resource             string   `json:"resource"`
				AuthorizationServers []string `json:"authorization_servers"`
				ScopesSupported      []string `json:"scopes_supported"`
			}
			read(t, challenge[1], &resource)
			if resource.Resource != endpoint || len(resource.AuthorizationServers) != 1 || len(resource.ScopesSupported) == 0 {
				t.Fatalf("unexpected protected resource metadata: %+v", resource)
			}
			var server struct {
				Issuer                string   `json:"issuer"`
				AuthorizationEndpoint string   `json:"authorization_endpoint"`
				ScopesSupported       []string `json:"scopes_supported"`
			}
			issuer, err := url.Parse(resource.AuthorizationServers[0])
			if err != nil {
				t.Fatal(err)
			}
			origin := issuer.Scheme + "://" + issuer.Host
			read(t, origin+"/.well-known/oauth-authorization-server"+issuer.Path, &server)
			if server.Issuer != resource.AuthorizationServers[0] {
				t.Fatalf("issuer %s, want %s", server.Issuer, resource.AuthorizationServers[0])
			}
			for _, scope := range resource.ScopesSupported {
				if !slices.Contains(server.ScopesSupported, scope) {
					t.Fatalf("TAuth does not support scope %s", scope)
				}
			}
			for clientID, redirect := range map[string]string{
				"https://claude.ai/oauth/claude-code-client-metadata": "http://localhost:53682/callback",
				"https://chatgpt.com/oauth/codex/client.json":         "http://127.0.0.1:51196/callback",
			} {
				query := url.Values{
					"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
					"resource": {resource.Resource}, "scope": {strings.Join(resource.ScopesSupported, " ")}, "state": {"live-check"},
					"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
				}
				response, err := client.Get(server.AuthorizationEndpoint + "?" + query.Encode())
				if err != nil {
					t.Fatal(err)
				}
				var failure struct{ Error string }
				_ = json.NewDecoder(response.Body).Decode(&failure)
				response.Body.Close()
				if response.StatusCode != http.StatusSeeOther || !strings.HasPrefix(response.Header.Get("Location"), origin+"/oauth/login?request=") {
					t.Errorf("%s cannot authorize %s: status %d %s", clientID, resource.Resource, response.StatusCode, failure.Error)
				}
			}
		})
	}
}
