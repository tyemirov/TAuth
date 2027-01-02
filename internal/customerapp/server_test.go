package customerapp_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/customerapp"
)

func TestCustomerAPIConfigurationBoundary(t *testing.T) {
	config := customerapp.Config{UpstreamOrigin: "https://tauth.example", APIOrigin: "https://api.customer.example", FrontendOrigin: "https://app.customer.example", TenantID: "expected", SessionCookie: "session", SessionKeyBase64: base64.StdEncoding.EncodeToString([]byte("example-key-for-boundary-test-32-bytes"))}
	for _, scenario := range []struct {
		name, api, frontend string
		valid               bool
	}{
		{"same site", config.APIOrigin, config.FrontendOrigin, true},
		{"same origin", config.APIOrigin, config.APIOrigin, true},
		{"local ports", "http://localhost:8000", "http://localhost:9000", true},
		{"different sites", config.APIOrigin, "https://attacker.example", false},
		{"different schemes", config.APIOrigin, "http://app.customer.example", false},
		{"origin slash", config.APIOrigin + "/", config.FrontendOrigin, false},
		{"origin path", config.APIOrigin + "/path", config.FrontendOrigin, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			input := config
			input.APIOrigin = scenario.api
			input.FrontendOrigin = scenario.frontend
			handler, err := customerapp.New(input, http.DefaultTransport)
			if (err == nil) != scenario.valid {
				t.Fatalf("configuration result: %v", err)
			}
			if err != nil {
				return
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			for _, requestCase := range []struct {
				path, method, origin, tenant string
				status                       int
			}{
				{"/private", "GET", input.FrontendOrigin, "", 401},
				{"/private", "GET", "https://denied.example", "", 403},
				{"/private", "GET", input.FrontendOrigin, "wrong", 403},
				{"/auth/google", "GET", input.FrontendOrigin, "", 405},
				{"/auth/password", "POST", input.FrontendOrigin, "", 404},
				{"/private", "OPTIONS", input.FrontendOrigin, input.TenantID, 204},
			} {
				request, _ := http.NewRequest(requestCase.method, server.URL+requestCase.path, nil)
				request.Header.Set("Origin", requestCase.origin)
				request.Header.Set("X-TAuth-Tenant", requestCase.tenant)
				response, err := server.Client().Do(request)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != requestCase.status {
					t.Fatalf("%s %s = %d", requestCase.method, requestCase.path, response.StatusCode)
				}
			}
		})
	}
}

func TestProviderCookiesAreAlwaysSecure(t *testing.T) {
	for _, apiOrigin := range []string{"https://api.customer.example", "http://localhost:9000"} {
		upstream := roundTrip(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{"Set-Cookie": {"session=value; Path=/"}}, Body: http.NoBody, Request: request}, nil
		})
		frontend := strings.Replace(strings.Replace(apiOrigin, "api.", "app.", 1), "9000", "8000", 1)
		handler, err := customerapp.New(customerapp.Config{UpstreamOrigin: "https://tauth.example", APIOrigin: apiOrigin, FrontendOrigin: frontend, TenantID: "expected", SessionCookie: "session", SessionKeyBase64: base64.StdEncoding.EncodeToString([]byte("example-key-for-boundary-test-32-bytes"))}, upstream)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, apiOrigin+"/auth/nonce", nil)
		request.Header.Set("Origin", frontend)
		request.Header.Set("X-TAuth-Tenant", "expected")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		cookies := response.Result().Cookies()
		if response.Code != http.StatusNoContent || len(cookies) != 1 || !cookies[0].Secure {
			t.Errorf("%s: status %d, cookies %v", apiOrigin, response.Code, cookies)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (send roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return send(request) }
