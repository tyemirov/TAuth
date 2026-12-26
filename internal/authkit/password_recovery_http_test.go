package authkit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestPasswordRecoveryOnlyRoutes(t *testing.T) {
	const resetURL = "https://app.example/login?flow=reset"
	base := newTestServerConfig()
	base.AccountManagementEnabled, base.PasswordSignupEnabled, base.PasswordRecoveryEnabled = true, true, true
	const document = `tenants:
  - id: demo
    tenant_origins: ["https://app.example"]
    google_web_client_id: client-demo
    jwt_signing_key: test-signing-key-for-demo
    session_cookie_name: session_demo
    refresh_cookie_name: refresh_demo
    session_ttl: 15m
    refresh_ttl: 1440h
    password_auth:
      enabled: true
    account_management:
      password_reset_ttl: 12m
      email_delivery:
        api_key: fixture-key
        password_reset_url: https://app.example/login?flow=reset
`
	for _, test := range []struct {
		name, settings  string
		start, complete int
	}{
		{"enabled", "      password_recovery_enabled: true\n", http.StatusAccepted, http.StatusUnauthorized},
		{"URL alone", "", http.StatusNotFound, http.StatusNotFound},
		{"disabled", "      password_recovery_enabled: false\n", http.StatusNotFound, http.StatusNotFound},
		{"password paused", "      password_recovery_enabled: true\n    sign_in_policy:\n      password: false\n", http.StatusNotFound, http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := mustLoadTenantsConfigFromString(t, document+test.settings)
			registry, err := BuildTenantRegistry(base, config, NewSameSiteResolver(false))
			if err != nil {
				t.Fatal(err)
			}
			runtime := registry.DefaultConfig()
			if runtime.AccountManagementEnabled || runtime.PasswordSignupEnabled || !runtime.EmailDeliveryEnabled || runtime.PasswordResetURL != resetURL || runtime.PasswordResetTTL != 12*time.Minute {
				t.Fatal("unexpected runtime permissions or reset delivery")
			}
			router := gin.New()
			MountAuthRoutesWithPassword(router, registry, newTestUserStore(), NewMemoryRefreshTokenStore(), nil, NewMemoryPasswordCredentialStore(), newTestPasswordResetDispatcher(t), &recordingEmailChallengeSender{}, nil)
			server := httptest.NewTLSServer(router)
			defer server.Close()
			for _, route := range []struct {
				path, body string
				want       int
			}{
				{"/auth/password/reset/start", `{"email":"missing@example.com"}`, test.start},
				{"/auth/password/reset/complete", `{"token":"invalid","password":"fixture-password"}`, test.complete},
				{"/auth/password/signup", `{}`, http.StatusNotFound},
				{"/auth/password/verify-email", `{}`, http.StatusNotFound},
			} {
				if got := oneTimePost(t, server, route.path, route.body).StatusCode; got != route.want {
					t.Errorf("%s got %d, want %d", route.path, got, route.want)
				}
			}
		})
	}
}
