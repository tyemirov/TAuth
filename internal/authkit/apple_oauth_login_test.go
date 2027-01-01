package authkit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const appleLoginPage = redirectAPI + "/oauth/login?request=pending"

func newAppleLoginSessions(fixture *androidAppleFixture) *OAuthBrowserSessions {
	return NewOAuthBrowserSessions(fixture.registry, fixture.users, NewMemoryRefreshTokenStore(), fixture.nonces, fixture.users)
}

func TestAppleLoginAtRequiresTheCallbackOrigin(t *testing.T) {
	for _, scenario := range []struct {
		name, loginURL string
		methods        ProviderCapabilities
		available      bool
	}{
		{"callback on the login host", appleLoginPage, ProviderCapabilities{Apple: true, AppleCallbackOrigin: redirectAPI}, true},
		{"Apple disabled", appleLoginPage, ProviderCapabilities{AppleCallbackOrigin: redirectAPI}, false},
		{"callback on another host", appleLoginPage, ProviderCapabilities{Apple: true, AppleCallbackOrigin: "https://tenant.example.com"}, false},
		{"insecure login page", "http://localhost:8080/oauth/login?request=pending", ProviderCapabilities{Apple: true, AppleCallbackOrigin: "http://localhost:8080"}, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if available := scenario.methods.AppleLoginAt(scenario.loginURL); available != scenario.available {
				t.Fatalf("Apple login available = %v", available)
			}
		})
	}
}

func TestStartAppleLoginRejections(t *testing.T) {
	outage := errors.New("nonce storage is unavailable")
	for _, scenario := range []struct {
		name, tenantID, loginURL string
		issueErr, expected       error
	}{
		{"unknown tenant", "missing", appleLoginPage, nil, ErrOAuthBrowserLoginInvalid},
		{"another login host", "tenant-test", "https://other.example.com/oauth/login?request=pending", nil, ErrOAuthBrowserLoginInvalid},
		{"login capacity", "tenant-test", appleLoginPage, ErrTransientCapacity, ErrTransientCapacity},
		{"nonce storage", "tenant-test", appleLoginPage, outage, outage},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := newAndroidAppleFixture(t)
			fixture.nonces.issueErr = scenario.issueErr
			recorder := httptest.NewRecorder()
			destination, err := newAppleLoginSessions(fixture).StartAppleLogin(context.Background(), recorder, scenario.tenantID, scenario.loginURL)
			if !errors.Is(err, scenario.expected) || destination != "" || len(recorder.Result().Cookies()) != 0 {
				t.Fatalf("Apple start = %q, %v", destination, err)
			}
		})
	}
}

func TestAppleOAuthLoginCallbackAnswersItsOwnStart(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	start := func() (url.Values, *http.Cookie) {
		recorder := httptest.NewRecorder()
		destination, err := newAppleLoginSessions(fixture).StartAppleLogin(context.Background(), recorder, "tenant-test", appleLoginPage)
		if err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(destination)
		cookies := recorder.Result().Cookies()
		if err != nil || len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteNoneMode || cookies[0].Domain != "" {
			t.Fatalf("Apple start = %q with cookies %v, %v", destination, cookies, err)
		}
		return location.Query(), cookies[0]
	}

	sent, cookie := start()
	code := fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce"))
	response := fixture.finish(t, sent, url.Values{"code": {code}}, cookie)
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") || !strings.Contains(response.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("Apple completion = %d %v", response.StatusCode, response.Header)
	}

	sent, cookie = start()
	other, otherCookie := start()
	swapped := *cookie
	swapped.Value = otherCookie.Value
	if response := fixture.finish(t, sent, url.Values{"error": {"access_denied"}}, &swapped); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a credential from another start = %d", response.StatusCode)
	}
	for _, attempt := range []struct {
		sent   url.Values
		cookie *http.Cookie
	}{{sent, cookie}, {other, otherCookie}} {
		response := fixture.finish(t, attempt.sent, url.Values{"error": {"access_denied"}}, attempt.cookie)
		if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != appleLoginPage+"&auth_error=cancelled" {
			t.Fatalf("canceled sign-in = %d %q", response.StatusCode, response.Header.Get("Location"))
		}
	}
}

func TestAppleStartStorageFailures(t *testing.T) {
	outage := errors.New("nonce storage is unavailable")
	oversized := redirectOrigin + "/?next=" + strings.Repeat("&", 3000)
	for _, scenario := range []struct {
		name, returnTo       string
		issueErr, consumeErr error
		status               int
	}{
		{"login capacity", redirectDestination, ErrTransientCapacity, nil, http.StatusTooManyRequests},
		{"nonce storage", redirectDestination, outage, nil, http.StatusInternalServerError},
		{"nonce release for a rejected state", oversized, nil, outage, http.StatusInternalServerError},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := newAndroidAppleFixture(t)
			fixture.nonces.issueErr, fixture.nonces.consumeErr = scenario.issueErr, scenario.consumeErr
			response := redirectHTTP(t, fixture.router, redirectAPI+"/auth/apple/start?tenant_id=tenant-test&return_to="+url.QueryEscape(scenario.returnTo), "", "")
			if response.StatusCode != scenario.status || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatalf("Apple start = %d %q", response.StatusCode, response.Header.Get("Location"))
			}
		})
	}
}
