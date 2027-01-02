package authkit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TAuth assumes HTTPS. It does not inspect TLS, forwarded headers, or the request host.
func TestLoginIgnoresTheRequestProtocol(t *testing.T) {
	gin.SetMode(gin.TestMode)
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, header, value, host string
		tls                       bool
	}{
		{name: "plain HTTP"},
		{name: "TLS", tls: true},
		{name: "forwarded as HTTP", header: "X-Forwarded-Proto", value: "http"},
		{name: "forwarded as HTTPS", header: "X-Forwarded-Proto", value: "https"},
		{name: "standard forwarded header", header: "Forwarded", value: "proto=http"},
		{name: "localhost", host: "localhost:8080"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			config := newTestServerConfig()
			config.PasswordAuthEnabled = true
			users, err := NewDatabaseUserStore(t.Context(), sqliteDatabaseURL(t))
			if err != nil {
				t.Fatal(err)
			}
			if err := users.UpsertPasswordCredential(t.Context(), config.TenantID, PasswordCredentialSeed{UserEmail: "protocol@example.com", DisplayName: "Protocol", PasswordHash: hash}); err != nil {
				t.Fatal(err)
			}
			if _, err := users.EnsurePasswordAccount(t.Context(), config.TenantID, "protocol@example.com"); err != nil {
				t.Fatal(err)
			}
			router := newApplicationSubjectRouter(t, NewSingleTenantRegistry(config), users, NewMemoryRefreshTokenStore())
			start := httptest.NewServer
			if scenario.tls {
				start = httptest.NewTLSServer
			}
			server := start(router)
			defer server.Close()
			request, err := http.NewRequest(http.MethodPost, server.URL+"/auth/password/login", strings.NewReader(`{"email":"protocol@example.com","password":"correct horse battery staple"}`))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			if scenario.header != "" {
				request.Header.Set(scenario.header, scenario.value)
			}
			if scenario.host != "" {
				request.Host = scenario.host
			}
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want 200", response.StatusCode)
			}
			if cookies := response.Cookies(); len(cookies) != 2 || !cookies[0].Secure || !cookies[1].Secure {
				t.Fatalf("cookies %v, want two Secure cookies", cookies)
			}
		})
	}
}
