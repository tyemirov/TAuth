package authkit

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const (
	redirectOrigin      = "https://shop.example.com"
	redirectDestination = redirectOrigin + "/app/?plan=pro&next=checkout"
	redirectAPI         = "https://api.example.com"
)

func redirectHTTP(t *testing.T, router http.Handler, target, origin, form string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	method := http.MethodGet
	if form != "" {
		method = http.MethodPost
	}
	req := httptest.NewRequest(method, target, strings.NewReader(form))
	if form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	response := recorder.Result()
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func redirectStart(t *testing.T, router http.Handler, provider string) (url.Values, *http.Cookie) {
	t.Helper()
	response := redirectHTTP(t, router, redirectAPI+"/auth/"+provider+"/start?tenant_id=tenant-test&return_to="+url.QueryEscape(redirectDestination), "", "")
	location, err := response.Location()
	if response.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("start status = %d, redirect error = %v", response.StatusCode, err)
	}
	cookies := response.Cookies()
	mode := http.SameSiteLaxMode
	if provider == "apple" {
		mode = http.SameSiteNoneMode
	}
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != mode || cookies[0].MaxAge <= 0 || cookies[0].MaxAge > 300 {
		t.Fatal("expected one short-lived host-only browser credential")
	}
	return location.Query(), cookies[0]
}

func expectRedirectError(t *testing.T, response *http.Response, code string) {
	t.Helper()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != redirectOrigin+"/?auth_error="+code {
		t.Fatalf("wanted safe %s redirect, got status %d to %q", code, response.StatusCode, response.Header.Get("Location"))
	}
	for _, cookie := range response.Cookies() {
		if cookie.MaxAge >= 0 {
			t.Fatal("failed sign-in set a credential")
		}
	}
}

func newAppleRedirectFixture(t *testing.T) (*gin.Engine, TenantRegistry) {
	t.Helper()
	config := newTestServerConfig()
	config.AllowInsecureHTTP = false
	config.TenantOrigins = []string{redirectOrigin}
	config.AppleOAuth = AppleOAuthConfig{Enabled: true, ClientID: "com.example.shop", RedirectURI: redirectAPI + AppleCallbackPath, AuthorizationEndpoint: "https://appleid.apple.com/auth/authorize"}
	router := gin.New()
	registry := NewSingleTenantRegistry(config)
	MountAuthRoutes(router, registry, newTestUserStore(), NewMemoryRefreshTokenStore(), nil, NewMemoryPasswordCredentialStore(), newTestPasswordResetDispatcher(t))
	return router, registry
}

func TestAppleRedirectErrors(t *testing.T) {
	router, _ := newAppleRedirectFixture(t)
	for _, test := range []struct{ name, state, providerError, suffix, expected string }{
		{"cancel", "", "user_cancelled_authorize", "", "cancelled"},
		{"denied", "", "access_denied", "", "cancelled"},
		{"other provider error", "", "provider_error", "", "sign_in_failed"},
		{"invalid state", "untrusted", "access_denied", "", "invalid_state"},
		{"mixed result", "", "access_denied", "&code=forbidden", "invalid_state"},
		{"ambiguous state", "", "access_denied", "&state=forbidden", "invalid_state"},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, cookie := redirectStart(t, router, "apple")
			state := query.Get("state")
			if test.state != "" {
				state = test.state
			}
			form := url.Values{"state": {state}, "error": {test.providerError}, "error_description": {"sensitive text"}}.Encode() + test.suffix
			response := redirectHTTP(t, router, redirectAPI+AppleCallbackPath, "https://appleid.apple.com", form, cookie)
			expectRedirectError(t, response, test.expected)
		})
	}
}

func TestAppleRedirectBoundaries(t *testing.T) {
	router, registry := newAppleRedirectFixture(t)
	config := registry.DefaultConfig()
	start := redirectAPI + "/auth/apple/start?tenant_id=tenant-test&return_to=" + url.QueryEscape(redirectDestination)
	response := redirectHTTP(t, router, start, "https://wrong.example", "")
	if response.StatusCode != http.StatusBadRequest || len(response.Cookies()) != 0 {
		t.Fatal("Apple accepted a different initiating origin")
	}
	query, cookie := redirectStart(t, router, "apple")
	form := url.Values{"state": {query.Get("state")}, "error": {"access_denied"}}.Encode()
	for _, target := range []string{"https://other.example" + AppleCallbackPath, "http://api.example.com" + AppleCallbackPath} {
		response := redirectHTTP(t, router, target, "https://appleid.apple.com", form, cookie)
		if response.StatusCode < 400 || response.Header.Get("Location") != "" {
			t.Fatal("different Apple callback host or insecure request redirected")
		}
	}
	changed := config
	changed.AppleOAuth.ClientID = "other-service"
	registry.configs[config.TenantID] = changed
	response = redirectHTTP(t, router, redirectAPI+AppleCallbackPath, "https://appleid.apple.com", form, cookie)
	if response.StatusCode < 400 || response.Header.Get("Location") != "" {
		t.Fatal("Apple trusted a different web client")
	}
	registry.configs[config.TenantID] = config
	response = redirectHTTP(t, router, redirectAPI+AppleCallbackPath, "https://appleid.apple.com", form, cookie)
	expectRedirectError(t, response, redirectCancelled)
	response = redirectHTTP(t, router, redirectAPI+AppleCallbackPath, "https://appleid.apple.com", form, cookie)
	expectRedirectError(t, response, redirectInvalid)
}

func TestAppleRedirectStartHost(t *testing.T) {
	router, registry := newAppleRedirectFixture(t)
	config := registry.DefaultConfig()
	config.AllowInsecureHTTP = true
	registry.configs[config.TenantID] = config
	for _, origin := range []string{"https://other.example.com", "http://api.example.com"} {
		t.Run(origin, func(t *testing.T) {
			start := origin + "/auth/apple/start?tenant_id=tenant-test&return_to=" + url.QueryEscape(redirectDestination)
			response := redirectHTTP(t, router, start, redirectOrigin, "")
			if response.StatusCode != http.StatusBadRequest || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatal("Apple started a redirect outside its configured HTTPS callback host")
			}
		})
	}
}

func TestAppleRedirectCallbackOrigin(t *testing.T) {
	const authorized = "https://identity.example.com:8443"
	for _, test := range []struct{ name, state, suffix string }{
		{"valid state", "", ""},
		{"invalid state", "invalid", ""},
		{"malformed response", "", "&code=also-present"},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, registry := newAppleRedirectFixture(t)
			config := registry.DefaultConfig()
			config.AppleOAuth.AuthorizationEndpoint = authorized + "/authorize"
			registry.configs[config.TenantID] = config
			query, cookie := redirectStart(t, router, "apple")
			state := query.Get("state")
			if test.state != "" {
				state = test.state
			}
			form := url.Values{"state": {state}, "error": {"access_denied"}}.Encode() + test.suffix
			for _, foreign := range []string{"https://foreign.example", "https://identity.example.com", "null"} {
				response := redirectHTTP(t, router, redirectAPI+AppleCallbackPath, foreign, form, cookie)
				if response.StatusCode < 400 || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
					t.Fatal("a foreign Apple callback redirected or touched the pending browser credential")
				}
			}
			// A rejected POST must leave the original nonce usable.
			valid := url.Values{"state": {query.Get("state")}, "error": {"access_denied"}}.Encode()
			expectRedirectError(t, redirectHTTP(t, router, redirectAPI+AppleCallbackPath, authorized, valid, cookie), redirectCancelled)
		})
	}
}

func TestAppleRedirectStateSize(t *testing.T) {
	router, _ := newAppleRedirectFixture(t)
	const start = redirectAPI + "/auth/apple/start?tenant_id=tenant-test&return_to="
	const target = redirectOrigin + "/app/?next="
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			callback := func(state string, cookies ...*http.Cookie) *http.Response {
				values := url.Values{"state": {state}, "error": {"access_denied"}}.Encode()
				if method == http.MethodGet {
					return redirectHTTP(t, router, redirectAPI+AppleCallbackPath+"?"+values, "", "", cookies...)
				}
				return redirectHTTP(t, router, redirectAPI+AppleCallbackPath, appleIssuer, values, cookies...)
			}
			returnTo := target + strings.Repeat("a", 3200-len(target))
			response := redirectHTTP(t, router, start+url.QueryEscape(returnTo), redirectOrigin, "")
			location, err := response.Location()
			if err != nil || response.StatusCode != http.StatusFound || len(location.Query().Get("state")) <= 4096 {
				t.Fatal("expected Apple authorization with a signed state larger than its return URL")
			}
			expectRedirectError(t, callback(location.Query().Get("state"), response.Cookies()...), redirectCancelled)
			if oversized := callback(strings.Repeat("x", 8193)); oversized.StatusCode != http.StatusBadRequest {
				t.Fatalf("oversized callback returned HTTP %d", oversized.StatusCode)
			}
		})
	}
	// JSON encoding expands the ampersands before signing the state.
	expanded := target + strings.Repeat("&", 3000)
	rejected := redirectHTTP(t, router, start+url.QueryEscape(expanded), redirectOrigin, "")
	if rejected.StatusCode != http.StatusBadRequest || rejected.Header.Get("Location") != "" || len(rejected.Cookies()) != 0 {
		t.Fatal("start sent Apple a state larger than the callback accepts")
	}
}
