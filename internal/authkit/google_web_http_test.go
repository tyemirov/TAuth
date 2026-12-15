package authkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"google.golang.org/api/idtoken"
)

const (
	googleStart    = redirectAPI + "/auth/google/start"
	googleCallback = redirectAPI + "/auth/google/callback"
)

type googleWebFixture struct {
	router      *gin.Engine
	config      ServerConfig
	sessions    *OAuthBrowserSessions
	token       *idtoken.Payload
	challenge   string
	exchanges   int
	exchangeErr error
	status      int
}

func (fixture *googleWebFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	fixture.exchanges++
	if err := request.ParseForm(); err != nil {
		return nil, err
	}
	form := request.PostForm
	if request.Method != http.MethodPost || request.URL.String() != "https://oauth2.googleapis.com/token" ||
		form.Get("grant_type") != "authorization_code" || form.Get("code") != "fixture-code" ||
		form.Get("client_id") != fixture.config.GoogleWebClientID || form.Get("client_secret") != fixture.config.GoogleWebClientSecret ||
		form.Get("redirect_uri") != googleCallback || len(form.Get("code_verifier")) != 43 || hashOpaque(form.Get("code_verifier")) != fixture.challenge {
		return nil, errors.New("invalid code exchange or proof")
	}
	if fixture.exchangeErr != nil {
		return nil, fixture.exchangeErr
	}
	return &http.Response{StatusCode: fixture.status, Body: io.NopCloser(strings.NewReader(`{"id_token":"fixture-token","access_token":"discard-me"}`))}, nil
}

func newGoogleWebFixture(t *testing.T) *googleWebFixture {
	t.Helper()
	config := newTestServerConfig()
	config.TenantOrigins = []string{redirectOrigin}
	config.AllowInsecureHTTP = false
	config.GoogleWebClientSecret = "fixture-secret"
	config.GoogleWebRedirectURI = googleCallback
	config.AllowedUsers = map[string]struct{}{"member@example.com": {}}
	sessions := NewOAuthBrowserSessions(NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, NewMemoryPasswordCredentialStore())
	token := &idtoken.Payload{Audience: config.GoogleWebClientID, Expires: time.Now().Add(time.Minute).Unix(), Claims: map[string]any{
		"iss": "https://accounts.google.com", "sub": "subject", "email": "member@example.com", "email_verified": true,
	}}
	ProvideGoogleTokenValidator(&fakeGoogleValidator{results: map[string]validatorResult{"fixture-token": {payload: token, expectedAudience: config.GoogleWebClientID}}})
	t.Cleanup(func() { ProvideGoogleTokenValidator(nil) })
	fixture := &googleWebFixture{router: gin.New(), config: config, sessions: sessions, token: token, status: http.StatusOK}
	NewGoogleWebLogin(sessions, NewMemoryGitHubTransactionStore(), fixture).Mount(fixture.router)
	return fixture
}

func (fixture *googleWebFixture) start(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	query, cookie := redirectStart(t, fixture.router, "google")
	fixture.challenge = query.Get("code_challenge")
	fixture.token.Claims["nonce"] = query.Get("nonce")
	if query.Get("response_type") != "code" || query.Get("client_id") != fixture.config.GoogleWebClientID ||
		query.Get("redirect_uri") != googleCallback || query.Get("scope") != "openid email profile" ||
		len(query.Get("state")) != 43 || query.Get("code_challenge_method") != "S256" || len(fixture.challenge) != 43 ||
		query.Get("nonce") == "" || query.Get("nonce") == fixture.challenge || query.Get("nonce") == query.Get("state") ||
		query.Has("client_secret") || query.Has("code_verifier") {
		t.Fatal("invalid Google authorization request")
	}
	return query.Get("state"), cookie
}

func TestGoogleWebHTTPStartRejections(t *testing.T) {
	fixture := newGoogleWebFixture(t)
	target := url.QueryEscape(redirectDestination)
	start := googleStart + "?tenant_id=tenant-test&return_to=" + target
	for _, test := range []struct{ name, target, origin string }{
		{"unlisted origin", googleStart + "?tenant_id=tenant-test&return_to=https://attack.example/", ""},
		{"inconsistent origin", start, "https://attack.example"},
		{"absent tenant", googleStart + "?return_to=" + target, ""},
		{"unknown tenant", googleStart + "?tenant_id=other&return_to=" + target, ""},
		{"tenant conflict", start + "&tenant_id=tenant-test", ""},
		{"unsupported field", start + "&scope=email", ""},
		{"malformed query", start + "&dummy=%xy", ""},
		{"insecure", strings.Replace(start, "https://", "http://", 1), ""},
		{"other callback host", strings.Replace(start, "api.example.com", "other.example", 1), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := redirectHTTP(t, fixture.router, test.target, test.origin, "")
			if response.StatusCode < 400 || response.StatusCode >= 500 || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatalf("unexpected start status %d", response.StatusCode)
			}
		})
	}
}

func TestGoogleWebHTTPSuccessAndReplay(t *testing.T) {
	fixture := newGoogleWebFixture(t)
	state, cookie := fixture.start(t)
	target := googleCallback + "?state=" + state + "&code=fixture-code&scope=openid+email+profile&authuser=0&hd=example.com&prompt=consent&iss=https%3A%2F%2Faccounts.google.com"
	for _, cookies := range [][]*http.Cookie{nil, {{Name: cookie.Name, Value: "other-browser"}}, {cookie, cookie}} {
		response := redirectHTTP(t, fixture.router, target, "", "", cookies...)
		if response.StatusCode < 400 || response.Header.Get("Location") != "" || fixture.exchanges != 0 {
			t.Fatal("invalid browser could use a transaction")
		}
	}
	response := redirectHTTP(t, fixture.router, target, "", "", cookie)
	cookies := collectCookies(response.Cookies())
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != redirectDestination || fixture.exchanges != 1 ||
		cookies[cookie.Name] == nil || cookies[cookie.Name].MaxAge >= 0 || cookies[fixture.config.SessionCookieName] == nil || cookies[fixture.config.RefreshCookieName] == nil {
		t.Fatalf("expected ordinary session and exact return target after one exchange, got %d", response.StatusCode)
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, redirectAPI+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(cookies[fixture.config.SessionCookieName])
	if _, ok, err := fixture.sessions.Resolve(request, fixture.config.TenantID); err != nil || !ok {
		t.Fatalf("session did not resolve: %v", err)
	}
	replay := redirectHTTP(t, fixture.router, target, "", "", cookie)
	if fixture.exchanges != 1 || replay.Header.Get("Location") == redirectDestination {
		t.Fatal("replayed Google state")
	}
}

func TestGoogleWebHTTPFailureRedirects(t *testing.T) {
	for _, test := range []struct {
		name, result, expected string
		exchanges              int
		mutate                 func(*googleWebFixture)
	}{
		{"denied", "error=access_denied&error_description=private", "cancelled", 0, nil},
		{"provider error", "error=server_error", "sign_in_failed", 0, nil},
		{"mixed reply", "error=access_denied&code=fixture-code", "invalid_state", 0, nil},
		{"duplicate code", "code=fixture-code&code=other", "invalid_state", 0, nil},
		{"malformed encoding", "code=fixture-code&scope=%zz", "invalid_state", 0, nil},
		{"mixed provider error", "error=access_denied&authuser=0", "invalid_state", 0, nil},
		{"invalid utf8", "code=fixture-code&scope=%ff", "invalid_state", 0, nil},
		{"wrong authorized party", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Claims["azp"] = "other-client" }},
		{"wrong issuer parameter", "code=fixture-code&iss=https://untrusted.example", "invalid_state", 0, nil},
		{"unexpected parameter", "code=fixture-code&return_to=https://untrusted.example", "invalid_state", 0, nil},
		{"wrong verifier", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.challenge = "different" }},
		{"exchange failure", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.exchangeErr = errors.New("private-provider-error") }},
		{"unverified", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Claims["email_verified"] = false }},
		{"unlisted user", "code=fixture-code", "user_not_allowed", 1, func(f *googleWebFixture) { f.token.Claims["email"] = "other@example.com" }},
		{"wrong audience", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Audience = "native-client-id" }},
		{"expired", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Expires = 0 }},
		{"wrong nonce", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Claims["nonce"] = "other" }},
		{"wrong issuer", "code=fixture-code", "sign_in_failed", 1, func(f *googleWebFixture) { f.token.Claims["iss"] = "https://untrusted.example" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newGoogleWebFixture(t)
			state, cookie := fixture.start(t)
			if test.mutate != nil {
				test.mutate(fixture)
			}
			response := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&"+test.result, "", "", cookie)
			expectRedirectError(t, response, test.expected)
			if fixture.exchanges != test.exchanges {
				t.Fatalf("exchanges = %d", fixture.exchanges)
			}
		})
	}
}

func TestGoogleWebHTTPRejectsInvalidState(t *testing.T) {
	fixture := newGoogleWebFixture(t)
	_, cookie := fixture.start(t)
	_, secondCookie := fixture.start(t)
	target := googleCallback + "?state=untrusted&code=fixture-code"
	expectRedirectError(t, redirectHTTP(t, fixture.router, target, "", "", cookie), "invalid_state")
	for _, cookies := range [][]*http.Cookie{nil, {cookie, secondCookie}, {{Name: cookie.Name, Value: cookie.Value + "tampered"}}} {
		response := redirectHTTP(t, fixture.router, target, "", "", cookies...)
		if response.StatusCode < 400 || response.Header.Get("Location") != "" {
			t.Fatal("invalid state without a unique trusted origin redirected")
		}
	}
	if fixture.exchanges != 0 {
		t.Fatal("exchanged invalid state")
	}
}

func TestGoogleWebHTTPRechecksTenant(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*ServerConfig)
	}{
		{"removed", nil},
		{"policy disabled", func(c *ServerConfig) { c.GoogleWebClientID = "" }},
		{"other client", func(c *ServerConfig) { c.GoogleWebClientID = "changed" }},
		{"other callback", func(c *ServerConfig) { c.GoogleWebRedirectURI = "https://other.example/auth/google/callback" }},
		{"origin removed", func(c *ServerConfig) { c.TenantOrigins = []string{"https://other.example"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newGoogleWebFixture(t)
			state, cookie := fixture.start(t)
			config := fixture.config
			if test.mutate == nil {
				delete(fixture.sessions.registry.configs, config.TenantID)
			} else {
				test.mutate(&config)
				fixture.sessions.registry.configs[config.TenantID] = config
			}
			response := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", cookie)
			if response.StatusCode < 400 || response.Header.Get("Location") != "" || fixture.exchanges != 0 {
				t.Fatal("stale tenant configuration accepted")
			}
		})
	}
}

func TestGoogleWebHTTPRecoveryBoundary(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*googleWebFixture, *ServerConfig, *http.Cookie)
	}{
		{"expired", func(f *googleWebFixture, _ *ServerConfig, _ *http.Cookie) {
			f.sessions.clock = &controllableClock{current: time.Now().Add(6 * time.Minute)}
		}},
		{"client changed", func(_ *googleWebFixture, c *ServerConfig, _ *http.Cookie) { c.GoogleWebClientID = "replacement" }},
		{"callback changed", func(_ *googleWebFixture, c *ServerConfig, _ *http.Cookie) {
			c.GoogleWebRedirectURI = "https://other.example/auth/google/callback"
		}},
		{"origin no longer allowed", func(_ *googleWebFixture, c *ServerConfig, _ *http.Cookie) { c.TenantOrigins = nil }},
		{"credential removed", func(_ *googleWebFixture, c *ServerConfig, _ *http.Cookie) { c.GoogleWebClientSecret = "" }},
		{"tenant suspended", func(f *googleWebFixture, _ *ServerConfig, _ *http.Cookie) {
			f.sessions.registry = NewTenantRegistryFromMap("", nil)
		}},
		{"provider substitution", func(_ *googleWebFixture, _ *ServerConfig, cookie *http.Cookie) {
			cookie.Name = strings.Replace(cookie.Name, "google", "apple", 1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newGoogleWebFixture(t)
			_, cookie := f.start(t)
			config := f.config
			test.change(f, &config, cookie)
			if len(f.sessions.registry.configs) > 0 {
				f.sessions.registry.configs[config.TenantID] = config
			}
			response := redirectHTTP(t, f.router, googleCallback+"?error=access_denied&state=invalid", "", "", cookie)
			if response.StatusCode < 400 || response.Header.Get("Location") != "" || f.exchanges != 0 {
				t.Fatal("untrusted error return")
			}
		})
	}
}

func TestGoogleWebHTTPCallbackOrigin(t *testing.T) {
	for _, test := range []struct{ name, callback, origin string }{
		{"different host", "https://other.example/auth/google/callback", ""},
		{"insecure", "http://api.example.com/auth/google/callback", ""},
		{"foreign origin", googleCallback, "https://other.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newGoogleWebFixture(t)
			state, cookie := fixture.start(t)
			response := redirectHTTP(t, fixture.router, test.callback+"?state="+state+"&code=fixture-code", test.origin, "", cookie)
			if response.StatusCode < 400 || response.Header.Get("Location") != "" || fixture.exchanges != 0 {
				t.Fatal("untrusted callback origin accepted")
			}
		})
	}
}

func TestGoogleWebHTTPSharedStoreProviderIsolation(t *testing.T) {
	github := newGitHubHTTPFixture(t, true, false)
	fixture := newGoogleWebFixture(t)
	fixture.router = gin.New()
	NewGoogleWebLogin(fixture.sessions, github.login.transactions, fixture).Mount(fixture.router)
	target, err := url.Parse(github.callbackURL(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	state := target.Query().Get("state")
	githubCookie := collectCookies(github.client.Jar.Cookies(target))[githubBrowserCookie(state)]
	if githubCookie == nil {
		t.Fatal("missing GitHub browser binding")
	}
	githubCookie.Name = googleRedirect.cookieName(state)
	crossed := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", githubCookie)
	if crossed.StatusCode != http.StatusBadRequest || fixture.exchanges != 0 {
		t.Fatal("Google accepted GitHub state")
	}
	if status, _ := githubHTTPResponse(t, github.client, target.String()); status != http.StatusSeeOther {
		t.Fatal("Google consumed GitHub state")
	}
	state, cookie := fixture.start(t)
	denied := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&error=access_denied", "", "", cookie)
	expectRedirectError(t, denied, "cancelled")
	replay := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", cookie)
	if replay.Header.Get("Location") == redirectDestination || fixture.exchanges != 0 {
		t.Fatal("a denied transaction reached the token endpoint")
	}
}

type unavailableLoginTransactions struct{ GitHubTransactionStore }

func (unavailableLoginTransactions) claim(context.Context, string, string, int64) (githubTransaction, error) {
	return githubTransaction{}, errors.New("private transaction failure")
}

func TestGoogleWebHTTPUnavailableStore(t *testing.T) {
	fixture := newGoogleWebFixture(t)
	fixture.router = gin.New()
	NewGoogleWebLogin(fixture.sessions, unavailableLoginTransactions{NewMemoryGitHubTransactionStore()}, fixture).Mount(fixture.router)
	state, cookie := fixture.start(t)
	response := redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", cookie)
	expectRedirectError(t, response, redirectFailed)
	_, otherTab := fixture.start(t)
	response = redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", cookie, otherTab)
	expectRedirectError(t, response, redirectFailed)
	if cleared := response.Cookies(); len(cleared) != 1 || cleared[0].Name != cookie.Name {
		t.Fatal("recovery did not use the browser credential for the callback state")
	}
	if fixture.exchanges != 0 {
		t.Fatal("unclaimed transaction authorized a token exchange")
	}
}

type failingLoginTransactions struct{ GitHubTransactionStore }

func (failingLoginTransactions) create(context.Context, githubTransaction) error {
	return errors.New("transaction storage unavailable")
}

func TestGoogleWebHTTPFailureDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name, stage, detail string
		mutate              func(*googleWebFixture)
	}{
		{"transaction claim", "transaction_claim", "private transaction failure", func(f *googleWebFixture) {
			f.router = gin.New()
			NewGoogleWebLogin(f.sessions, unavailableLoginTransactions{NewMemoryGitHubTransactionStore()}, f).Mount(f.router)
		}},
		{"token transport", "exchange", "google_web.token_request", func(f *googleWebFixture) { f.exchangeErr = errors.New("private-provider-error") }},
		{"token status", "exchange", "google_web.token_status: status=401", func(f *googleWebFixture) { f.status = http.StatusUnauthorized }},
		{"ID token", "exchange", "google_web.id_token", func(f *googleWebFixture) { f.token.Claims["iss"] = "https://untrusted.example" }},
		{"ID token claims", "exchange", "google_web.id_token_claims", func(f *googleWebFixture) { f.token.Claims["nonce"] = "other" }},
		{"unverified identity", "exchange", "google_web.unverified_identity", func(f *googleWebFixture) { f.token.Claims["email_verified"] = false }},
		{"profile", "profile", "oauth.browser_login_user_store", func(f *googleWebFixture) { f.sessions.users = githubFailingUsers{f.sessions.users} }},
		{"session", "session_write", "oauth.browser_login_refresh", func(f *googleWebFixture) {
			f.sessions.refreshTokens = githubFailingRefresh{f.sessions.refreshTokens}
		}},
		{"tenant recheck", "tenant_recheck", "", func(f *googleWebFixture) {}},
	} {
		t.Run(test.name, func(t *testing.T) {
			logs, metrics := observeLoginFailures(t)
			fixture := newGoogleWebFixture(t)
			if test.name == "transaction claim" {
				test.mutate(fixture)
			}
			state, cookie := fixture.start(t)
			if test.name != "transaction claim" {
				test.mutate(fixture)
			}
			if test.stage == "tenant_recheck" {
				delete(fixture.sessions.registry.configs, fixture.config.TenantID)
			}
			redirectHTTP(t, fixture.router, googleCallback+"?state="+state+"&code=fixture-code", "", "", cookie)
			entries := logs.FilterField(zap.String("code", "auth.google.callback")).All()
			if len(entries) != 1 || metrics.Count(metricAuthLoginFailure) != 1 {
				t.Fatalf("diagnostics = %+v, login failures = %d", logs.All(), metrics.Count(metricAuthLoginFailure))
			}
			fields := entries[0].ContextMap()
			detail, _ := fields["error"].(string)
			if fields["stage"] != test.stage || fields["correlation_id"] != googleStateHash(state)[:16] || !strings.Contains(detail, test.detail) {
				t.Fatalf("diagnostic fields = %+v", fields)
			}
			for _, private := range []string{state, cookie.Value, "fixture-code", "fixture-token", "fixture-secret", "private-provider-error", "member@example.com"} {
				if strings.Contains(fmt.Sprint(entries), private) {
					t.Fatal("callback diagnostic disclosed private data")
				}
			}
		})
	}
	t.Run("transaction create", func(t *testing.T) {
		logs, metrics := observeLoginFailures(t)
		fixture := newGoogleWebFixture(t)
		fixture.router = gin.New()
		NewGoogleWebLogin(fixture.sessions, failingLoginTransactions{NewMemoryGitHubTransactionStore()}, fixture).Mount(fixture.router)
		response := redirectHTTP(t, fixture.router, googleStart+"?tenant_id=tenant-test&return_to="+url.QueryEscape(redirectDestination), "", "")
		entries := logs.FilterField(zap.String("code", "auth.google.start")).All()
		if response.StatusCode != http.StatusInternalServerError || len(entries) != 1 || entries[0].ContextMap()["stage"] != "transaction_create" || metrics.Count(metricAuthLoginFailure) != 1 {
			t.Fatalf("status = %d, diagnostics = %+v", response.StatusCode, logs.All())
		}
	})
	t.Run("invalid state", func(t *testing.T) {
		_, metrics := observeLoginFailures(t)
		redirectHTTP(t, newGoogleWebFixture(t).router, googleCallback+"?state=untrusted&code=fixture-code", "", "")
		if metrics.Count(metricAuthLoginFailure) != 1 {
			t.Fatal("an invalid callback was not counted as a failed sign-in")
		}
	})
}
