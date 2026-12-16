package authkit

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	androidRedirect    = "com.example.shop:/apple"
	androidClientState = "YW5kcm9pZC1jbGllbnQtc3RhdGUtb2YtMzItYnl0ZXM"
	androidVerifier    = "android-verifier-0123456789-0123456789-0123456789"
	androidSessions    = redirectAPI + "/auth/apple/native/sessions"
	androidSubject     = "stable-apple"
	androidEmail       = "parent@example.com"
)

type androidAppleFixture struct {
	router   *gin.Engine
	registry TenantRegistry
	users    *DatabaseUserStore
	nonces   *interruptibleNonceStore
	clock    *controllableClock
	key      *rsa.PrivateKey
}

// interruptibleNonceStore simulates a nonce storage outage for one operation.
type interruptibleNonceStore struct {
	NonceStore
	issueErr, consumeErr error
}

func (store *interruptibleNonceStore) Issue(ctx context.Context, tenantID string) (string, error) {
	if store.issueErr != nil {
		return "", store.issueErr
	}
	return store.NonceStore.Issue(ctx, tenantID)
}

func (store *interruptibleNonceStore) Consume(ctx context.Context, tenantID, token string) error {
	if store.consumeErr != nil {
		return store.consumeErr
	}
	return store.NonceStore.Consume(ctx, tenantID, token)
}

// newAndroidAppleFixture serves the real routes with a database account store and a
// fake Apple service. The fake returns the authorization code as the ID token.
func newAndroidAppleFixture(t *testing.T) *androidAppleFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/auth/token" {
			_ = request.ParseForm()
			_ = json.NewEncoder(response).Encode(map[string]string{"id_token": request.PostForm.Get("code"), "refresh_token": "fixture-refresh"})
			return
		}
		_ = json.NewEncoder(response).Encode(mockAppleJWKS(key, "apple-key"))
	}))
	t.Cleanup(provider.Close)
	ProvideAppleOAuthHTTPClient(provider.Client())
	t.Cleanup(func() { ProvideAppleOAuthHTTPClient(nil) })
	clock := &controllableClock{current: time.Now()}
	ProvideClock(clock)
	t.Cleanup(func() { ProvideClock(nil) })

	config := newTestServerConfig()
	config.AllowInsecureHTTP = false
	config.TenantOrigins = []string{redirectOrigin}
	config.AppleOAuth = AppleOAuthConfig{
		Enabled: true, ClientID: "com.example.shop.web", NativeClientIDs: []string{"com.example.shop.ios"},
		AndroidRedirectURIs: []string{androidRedirect}, RedirectURI: redirectAPI + AppleCallbackPath,
		AuthorizationEndpoint: appleIssuer + "/auth/authorize", TokenEndpoint: provider.URL + "/auth/token", JWKSURL: provider.URL + "/auth/keys",
		TeamID: "TEAM", KeyID: "KEY", PrivateKey: generateTestAppleClientPrivateKeyPEM(t),
	}
	registry := NewSingleTenantRegistry(config)
	databaseURL := sqliteDatabaseURL(t)
	users, err := NewDatabaseUserStore(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	users.SetProviderGrantCipher(newTestProviderGrantCipher(t))
	refresh, err := NewDatabaseRefreshTokenStore(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	nonces := &interruptibleNonceStore{NonceStore: NewMemoryNonceStore(config.NonceTTL)}
	router := gin.New()
	MountAuthRoutesWithPassword(router, registry, users, refresh, nonces, users, newTestPasswordResetDispatcher(t), nil, nil)
	return &androidAppleFixture{router: router, registry: registry, users: users, nonces: nonces, clock: clock, key: key}
}

func (fixture *androidAppleFixture) configure(change func(*ServerConfig)) {
	config := fixture.registry.DefaultConfig()
	change(&config)
	fixture.registry.configs[config.TenantID] = config
}

func androidStartQuery() url.Values {
	return url.Values{
		"tenant_id": {"tenant-test"}, "redirect_uri": {androidRedirect}, "state": {androidClientState},
		"code_challenge": {hashOpaque(androidVerifier)}, "code_challenge_method": {"S256"},
	}
}

func (fixture *androidAppleFixture) start(t *testing.T) (url.Values, *http.Cookie) {
	t.Helper()
	response := redirectHTTP(t, fixture.router, redirectAPI+"/auth/apple/start?"+androidStartQuery().Encode(), "", "")
	location, err := response.Location()
	if err != nil || response.StatusCode != http.StatusFound || !strings.HasPrefix(location.String(), appleIssuer) || len(response.Cookies()) != 1 {
		t.Fatalf("Android start = %d, %d cookies, %v", response.StatusCode, len(response.Cookies()), err)
	}
	sent := location.Query()
	if sent.Get("client_id") != "com.example.shop.web" || sent.Get("redirect_uri") != redirectAPI+AppleCallbackPath || sent.Has("code_challenge") {
		t.Fatalf("Apple received Android application values: %v", sent)
	}
	return sent, response.Cookies()[0]
}

func (fixture *androidAppleFixture) finish(t *testing.T, sent url.Values, result url.Values, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	result.Set("state", sent.Get("state"))
	return redirectHTTP(t, fixture.router, redirectAPI+AppleCallbackPath, appleIssuer, result.Encode(), cookies...)
}

func (fixture *androidAppleFixture) appleCode(t *testing.T, audience, nonce string) string {
	t.Helper()
	return mintMockAppleIDToken(t, fixture.key, "apple-key", audience, androidSubject, androidEmail, nonce)
}

// expectAndroidReturn checks the application redirect and returns its query.
func expectAndroidReturn(t *testing.T, response *http.Response, result string) url.Values {
	t.Helper()
	target, query, _ := strings.Cut(response.Header.Get("Location"), "?")
	values, err := url.ParseQuery(query)
	if response.StatusCode != http.StatusSeeOther || target != androidRedirect || err != nil || len(values) != 2 || values.Get("state") != androidClientState || values.Get(result) == "" {
		t.Fatalf("Android return = %d %q", response.StatusCode, response.Header.Get("Location"))
	}
	for _, cookie := range response.Cookies() {
		if cookie.MaxAge >= 0 {
			t.Fatalf("the browser received credential %s", cookie.Name)
		}
	}
	return values
}

func (fixture *androidAppleFixture) authorizationCode(t *testing.T) string {
	t.Helper()
	sent, cookie := fixture.start(t)
	response := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce"))}, "user": {`{"name":{"firstName":"Apple","lastName":"Parent"}}`}}, cookie)
	return expectAndroidReturn(t, response, "code").Get("code")
}

func (fixture *androidAppleFixture) post(t *testing.T, target string, body any) (*http.Response, map[string]any) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	fixture.router.ServeHTTP(recorder, request)
	response := recorder.Result()
	t.Cleanup(func() { response.Body.Close() })
	var result map[string]any
	_ = json.NewDecoder(response.Body).Decode(&result)
	return response, result
}

func androidExchange(code string) map[string]string {
	return map[string]string{"code": code, "code_verifier": androidVerifier, "redirect_uri": androidRedirect}
}

func (fixture *androidAppleFixture) expectExchange(t *testing.T, body any, status int, code string) {
	t.Helper()
	response, result := fixture.post(t, androidSessions, body)
	reported, _ := result["error"].(string)
	if response.StatusCode != status || reported != code || len(response.Cookies()) != 0 {
		t.Fatalf("exchange = %d %v with %d cookies, want %d %s", response.StatusCode, result, len(response.Cookies()), status, code)
	}
}

func TestAndroidAppleLoginCreatesTheSameAccountSession(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	code := fixture.authorizationCode(t)
	response, android := fixture.post(t, androidSessions, androidExchange(code))
	cookies := collectCookies(response.Cookies())
	if response.StatusCode != http.StatusOK || cookies["app_session"] == nil || cookies["app_refresh"] == nil || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("exchange = %d %v", response.StatusCode, android)
	}
	if android["user_email"] != androidEmail || android["display"] != "Apple Parent" {
		t.Fatalf("exchange profile = %v", android)
	}
	fixture.expectExchange(t, androidExchange(code), http.StatusUnauthorized, "invalid_authorization_code")

	session := httptest.NewRequest(http.MethodGet, redirectAPI+"/auth/session", nil)
	addCookies(session, cookies, "app_session")
	recorder := httptest.NewRecorder()
	fixture.router.ServeHTTP(recorder, session)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), android["user_id"].(string)) {
		t.Fatalf("Android session = %d", recorder.Code)
	}

	// iOS and the website must resolve the same public user ID.
	_, issued := fixture.post(t, redirectAPI+"/auth/nonce", map[string]string{})
	nonce := issued["nonce"].(string)
	token := fixture.appleCode(t, "com.example.shop.ios", nonce)
	if native, ios := fixture.post(t, redirectAPI+"/auth/apple/native", map[string]string{"apple_id_token": token, "authorization_code": token, "nonce_token": nonce}); native.StatusCode != http.StatusOK || ios["user_id"] != android["user_id"] {
		t.Fatalf("iOS login = %d %v, Android user = %v", native.StatusCode, ios, android["user_id"])
	}
	sent, cookie := redirectStart(t, fixture.router, "apple")
	web := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce"))}}, cookie)
	webSession := collectCookies(web.Cookies())["app_session"]
	if web.Header.Get("Location") != redirectDestination || webSession == nil {
		t.Fatalf("web login = %d %q", web.StatusCode, web.Header.Get("Location"))
	}
	request := httptest.NewRequest(http.MethodGet, redirectAPI+"/auth/session", nil)
	request.AddCookie(webSession)
	claims, err := validateSessionRequest(request, fixture.registry.DefaultConfig())
	if err != nil || claims.GetUserID() != android["user_id"] {
		t.Fatalf("web user differs from Android user: %v", err)
	}
}

// Apple posts the name once, outside its signed ID token.
func TestAppleBrowserSignInKeepsTheFirstName(t *testing.T) {
	signIns := map[string]func(*testing.T, *androidAppleFixture, url.Values){
		"Android": func(t *testing.T, fixture *androidAppleFixture, result url.Values) {
			sent, cookie := fixture.start(t)
			result.Set("code", fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce")))
			expectAndroidReturn(t, fixture.finish(t, sent, result, cookie), "code")
		},
		"website": func(t *testing.T, fixture *androidAppleFixture, result url.Values) {
			sent, cookie := redirectStart(t, fixture.router, "apple")
			result.Set("code", fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce")))
			if response := fixture.finish(t, sent, result, cookie); response.Header.Get("Location") != redirectDestination {
				t.Fatalf("website login = %d %q", response.StatusCode, response.Header.Get("Location"))
			}
		},
	}
	for name, signIn := range signIns {
		t.Run(name, func(t *testing.T) {
			fixture := newAndroidAppleFixture(t)
			expectName := func(user, want string) {
				t.Helper()
				result := url.Values{}
				if user != "" {
					result.Set("user", user)
				}
				signIn(t, fixture, result)
				account, found, err := fixture.users.AuthenticateProviderAccount(context.Background(), "tenant-test", AccountProviderIdentity{Provider: accountProviderApple, Subject: androidSubject, UserEmail: androidEmail})
				if err != nil || !found || account.DisplayName != want || account.UserEmail != androidEmail {
					t.Fatalf("account after user %q = %+v %v %v, want name %q", user, account, found, err, want)
				}
			}
			expectName(`{"name":{"firstName":" Ada ","lastName":"Lovelace"},"email":"unsigned@example.com"}`, "Ada Lovelace")
			for _, unusable := range []string{"", "{}", "not-json", `{"name":"Grace"}`, `{"name":{"firstName":" "}}`, `{"name":{"firstName":"Grace\u0000"}}`, `{"name":{"firstName":"` + strings.Repeat("a", accountDisplayNameLimit+1) + `"}}`} {
				expectName(unusable, "Ada Lovelace")
			}
			expectName(`{"name":{"lastName":"Byron"}}`, "Byron")
		})
	}
}

func TestAndroidAppleCodeHidesPrivateData(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	code := fixture.authorizationCode(t)
	sealed, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		t.Fatal(err)
	}
	account, found, err := fixture.users.AuthenticateProviderAccount(context.Background(), "tenant-test", AccountProviderIdentity{Provider: accountProviderApple, Subject: androidSubject, UserEmail: androidEmail})
	if err != nil || !found {
		t.Fatalf("account = %v %v", found, err)
	}
	for _, private := range []string{account.AccountID, account.UserID, androidEmail, androidSubject, testGrantKeyID} {
		if strings.Contains(code+string(sealed), private) {
			t.Fatal("the authorization code disclosed account data or the server key ID")
		}
	}
}

func TestAndroidAppleStartValidation(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	for _, test := range []struct {
		name   string
		target string
		change func(url.Values)
		status int
		code   string
	}{
		{"unregistered redirect", redirectAPI, func(query url.Values) { query.Set("redirect_uri", androidRedirect+"/other") }, 400, "invalid_redirect_uri"},
		{"empty redirect", redirectAPI, func(query url.Values) { query.Set("redirect_uri", "") }, 400, "invalid_redirect_uri"},
		{"missing redirect", redirectAPI, func(query url.Values) { query.Del("redirect_uri") }, 400, "invalid_request"},
		{"missing challenge", redirectAPI, func(query url.Values) { query.Del("code_challenge") }, 400, "invalid_request"},
		{"short challenge", redirectAPI, func(query url.Values) { query.Set("code_challenge", "short") }, 400, "invalid_request"},
		{"plain challenge", redirectAPI, func(query url.Values) { query.Set("code_challenge_method", "plain") }, 400, "invalid_request"},
		{"missing state", redirectAPI, func(query url.Values) { query.Del("state") }, 400, "invalid_request"},
		{"predictable state", redirectAPI, func(query url.Values) { query.Set("state", "1") }, 400, "invalid_request"},
		{"repeated state", redirectAPI, func(query url.Values) { query.Add("state", androidClientState) }, 400, "invalid_request"},
		{"web return", redirectAPI, func(query url.Values) { query.Set("return_to", redirectDestination) }, 400, "invalid_request"},
		{"other host", "https://other.example.com", func(url.Values) {}, 400, "invalid_callback_origin"},
		{"insecure host", "http://api.example.com", func(url.Values) {}, 400, "https_required"},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := androidStartQuery()
			test.change(query)
			response := redirectHTTP(t, fixture.router, test.target+"/auth/apple/start?"+query.Encode(), "", "")
			if response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatal("an invalid Android start reached Apple")
			}
			assertJSONErrorResponse(t, response, test.status, test.code)
		})
	}
}

func TestAndroidAppleCallbackErrors(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	for _, test := range []struct{ providerError, expected string }{
		{"user_cancelled_authorize", "cancelled"},
		{"access_denied", "cancelled"},
		{"provider_error", "sign_in_failed"},
	} {
		t.Run(test.providerError, func(t *testing.T) {
			sent, cookie := fixture.start(t)
			result := url.Values{"error": {test.providerError}, "error_description": {"sensitive text"}}
			if got := expectAndroidReturn(t, fixture.finish(t, sent, result, cookie), "error").Get("error"); got != test.expected {
				t.Fatalf("error = %s, want %s", got, test.expected)
			}
			assertJSONErrorResponse(t, fixture.finish(t, sent, result), http.StatusUnauthorized, "invalid_state")
		})
	}
	t.Run("rejected identity", func(t *testing.T) {
		sent, cookie := fixture.start(t)
		response := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.other", sent.Get("nonce"))}}, cookie)
		if got := expectAndroidReturn(t, response, "error").Get("error"); got != "sign_in_failed" {
			t.Fatalf("error = %s", got)
		}
	})
	t.Run("different nonce", func(t *testing.T) {
		sent, cookie := fixture.start(t)
		response := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.shop.web", "other")}}, cookie)
		if got := expectAndroidReturn(t, response, "error").Get("error"); got != "invalid_state" {
			t.Fatalf("error = %s", got)
		}
	})
	t.Run("user not allowed", func(t *testing.T) {
		fixture.configure(func(config *ServerConfig) { config.AllowedUsers = map[string]struct{}{"other@example.com": {}} })
		t.Cleanup(func() { fixture.configure(func(config *ServerConfig) { config.AllowedUsers = nil }) })
		sent, cookie := fixture.start(t)
		response := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce"))}}, cookie)
		if got := expectAndroidReturn(t, response, "error").Get("error"); got != "user_not_allowed" {
			t.Fatalf("error = %s", got)
		}
	})
}

func TestAndroidAppleCallbackBoundaries(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	sent, cookie := fixture.start(t)
	form := url.Values{"state": {sent.Get("state")}, "error": {"access_denied"}}.Encode()
	for _, test := range []struct {
		name, target, origin string
		cookies              []*http.Cookie
	}{
		{"foreign page", redirectAPI, "https://foreign.example", []*http.Cookie{cookie}},
		{"other host", "https://other.example.com", appleIssuer, []*http.Cookie{cookie}},
		{"other browser", redirectAPI, appleIssuer, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := redirectHTTP(t, fixture.router, test.target+AppleCallbackPath, test.origin, form, test.cookies...)
			if response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatal("an untrusted callback returned to the application or spent the browser credential")
			}
			assertJSONErrorResponse(t, response, http.StatusUnauthorized, "invalid_state")
		})
	}
	t.Run("removed redirect", func(t *testing.T) {
		fixture.configure(func(config *ServerConfig) { config.AppleOAuth.AndroidRedirectURIs = nil })
		t.Cleanup(func() {
			fixture.configure(func(config *ServerConfig) { config.AppleOAuth.AndroidRedirectURIs = []string{androidRedirect} })
		})
		response := redirectHTTP(t, fixture.router, redirectAPI+AppleCallbackPath, appleIssuer, form, cookie)
		if response.Header.Get("Location") != "" {
			t.Fatal("the callback returned to an address that is no longer registered")
		}
		assertJSONErrorResponse(t, response, http.StatusUnauthorized, "invalid_state")
	})
	// Rejected callbacks must leave the original login transaction usable.
	expectAndroidReturn(t, redirectHTTP(t, fixture.router, redirectAPI+AppleCallbackPath, appleIssuer, form, cookie), "error")
}

func TestAndroidAppleExchangeRejections(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	code := fixture.authorizationCode(t)
	const invalid = "invalid_authorization_code"
	for _, test := range []struct {
		name, field, value string
		status             int
		code               string
	}{
		{"different verifier", "code_verifier", strings.Repeat("x", 43), 401, invalid},
		{"short verifier", "code_verifier", "short", 400, "invalid_request"},
		{"verifier characters", "code_verifier", strings.Repeat("/", 43), 400, "invalid_request"},
		{"different redirect", "redirect_uri", androidRedirect + "/other", 400, "invalid_redirect_uri"},
		{"altered code", "code", code[:len(code)-4] + "AAAA", 401, invalid},
		{"malformed code", "code", "not a code", 401, invalid},
		{"missing code", "code", "", 400, "invalid_request"},
		{"unknown field", "tenant", "tenant-test", 400, "invalid_json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := androidExchange(code)
			body[test.field] = test.value
			fixture.expectExchange(t, body, test.status, test.code)
		})
	}
	// Rejected attempts must not spend the application's code.
	if response, result := fixture.post(t, androidSessions, androidExchange(code)); response.StatusCode != http.StatusOK {
		t.Fatalf("exchange after rejected attempts = %d %v", response.StatusCode, result)
	}

	t.Run("expired", func(t *testing.T) {
		expired := fixture.authorizationCode(t)
		fixture.clock.Advance(androidAppleCodeLifetime)
		fixture.expectExchange(t, androidExchange(expired), http.StatusUnauthorized, invalid)
	})
	t.Run("other tenant", func(t *testing.T) {
		foreign := fixture.authorizationCode(t)
		config := fixture.registry.DefaultConfig()
		config.TenantID = "tenant-other"
		other := &androidAppleFixture{router: newApplicationSubjectRouter(t, NewSingleTenantRegistry(config), fixture.users, NewMemoryRefreshTokenStore())}
		other.expectExchange(t, androidExchange(foreign), http.StatusUnauthorized, invalid)
	})
	t.Run("disabled account", func(t *testing.T) {
		pending := fixture.authorizationCode(t)
		account, _, err := fixture.users.AuthenticateProviderAccount(context.Background(), "tenant-test", AccountProviderIdentity{Provider: accountProviderApple, Subject: androidSubject, UserEmail: androidEmail})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.users.BeginAccountDisable(context.Background(), "tenant-test", account.AccountID); err != nil {
			t.Fatal(err)
		}
		fixture.expectExchange(t, androidExchange(pending), http.StatusForbidden, errorAccountNotActive)
	})
	t.Run("not configured", func(t *testing.T) {
		fixture.configure(func(config *ServerConfig) { config.AppleOAuth.AndroidRedirectURIs = nil })
		fixture.expectExchange(t, androidExchange(code), http.StatusNotFound, errorNativeAppleLoginNotConfigured)
	})
}

func TestAndroidAppleStorageFailures(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	outage := errors.New("nonce storage unavailable")
	code := fixture.authorizationCode(t)

	fixture.nonces.consumeErr = outage
	fixture.expectExchange(t, androidExchange(code), http.StatusServiceUnavailable, "")
	fixture.nonces.consumeErr = nil

	sent, cookie := fixture.start(t)
	fixture.nonces.issueErr = outage
	response := fixture.finish(t, sent, url.Values{"code": {fixture.appleCode(t, "com.example.shop.web", sent.Get("nonce"))}}, cookie)
	if got := expectAndroidReturn(t, response, "error").Get("error"); got != "sign_in_failed" {
		t.Fatalf("error = %s", got)
	}
	fixture.nonces.issueErr = nil

	fixture.users.SetProviderGrantCipher(unavailableGrantCipher{})
	if _, err := (androidAppleCodes{accounts: fixture.users, nonces: fixture.nonces, clock: fixture.clock}).issue(context.Background(), "tenant-test", "account", androidAppleAuthorization{}); !errors.Is(err, errUnavailableGrantCipher) {
		t.Fatalf("issue with a failed cipher = %v", err)
	}
	// The client sees an invalid code, and the operator's log keeps the cause.
	if _, err := (androidAppleCodes{accounts: fixture.users, nonces: fixture.nonces, clock: fixture.clock}).redeem(context.Background(), "tenant-test", androidAppleExchange{Code: code, CodeVerifier: androidVerifier, RedirectURI: androidRedirect}); !errors.Is(err, errAndroidAppleCodeInvalid) || !errors.Is(err, errUnavailableGrantCipher) {
		t.Fatalf("redeem with a failed cipher = %v", err)
	}
	fixture.users.SetProviderGrantCipher(nil)
	fixture.expectExchange(t, androidExchange(code), http.StatusServiceUnavailable, "")
	if _, err := (androidAppleCodes{accounts: fixture.users}).issue(context.Background(), "tenant-test", "account", androidAppleAuthorization{}); !errors.Is(err, errAndroidAppleCodeCipher) {
		t.Fatalf("issue without a cipher = %v", err)
	}

	fixture.registry.configs["tenant-other"] = fixture.registry.DefaultConfig()
	fixture.expectExchange(t, androidExchange(code), http.StatusInternalServerError, "")
}

var errUnavailableGrantCipher = errors.New("grant cipher unavailable")

type unavailableGrantCipher struct{}

func (unavailableGrantCipher) SealProviderGrant(string, []byte) ([]byte, error) {
	return nil, errUnavailableGrantCipher
}

func (unavailableGrantCipher) OpenProviderGrant(string, []byte) ([]byte, error) {
	return nil, errUnavailableGrantCipher
}

func (unavailableGrantCipher) SealAuthorizationCode(string, []byte) ([]byte, error) {
	return nil, errUnavailableGrantCipher
}

func (unavailableGrantCipher) OpenAuthorizationCode(string, []byte) ([]byte, error) {
	return nil, errUnavailableGrantCipher
}

func TestAndroidAppleDiscovery(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	discover := func(platform string) (int, map[string]any) {
		response := redirectHTTP(t, fixture.router, redirectAPI+"/auth/apple/native/config"+platform, "", "")
		var result map[string]any
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, result
	}
	status, android := discover("?platform=android")
	expected := map[string]any{
		"platform": "android", "redirect_uris": []any{androidRedirect}, "authorization_endpoint": redirectAPI + "/auth/apple/start",
		"pkce_required": true, "code_challenge_methods_supported": []any{"S256"},
	}
	if encoded, want := mustJSON(t, android), mustJSON(t, expected); status != http.StatusOK || encoded != want {
		t.Fatalf("Android discovery = %d %s, want %s", status, encoded, want)
	}
	if status, mixedCase := discover("?platform=Android"); status != http.StatusOK || mixedCase["platform"] != "android" {
		t.Fatalf("mixed-case Android discovery = %d %v", status, mixedCase)
	}
	for _, platform := range []string{"", "?platform=", "?platform=ios", "?platform=iOS"} {
		if status, ios := discover(platform); status != http.StatusOK || ios["platform"] != "ios" || ios["client_id"] != "com.example.shop.ios" {
			t.Fatalf("iOS discovery %q = %d %v", platform, status, ios)
		}
	}
	if status, result := discover("?platform=desktop"); status != http.StatusNotFound || result["error"] != errorNativeAppleLoginNotConfigured {
		t.Fatalf("unknown platform = %d %v", status, result)
	}
	fixture.configure(func(config *ServerConfig) { config.AppleOAuth.NativeClientIDs = nil })
	if status, _ := discover("?platform=android"); status != http.StatusOK {
		t.Fatalf("Android discovery without iOS = %d", status)
	}
	if status, _ := discover(""); status != http.StatusNotFound {
		t.Fatalf("iOS discovery without iOS = %d", status)
	}
	fixture.configure(func(config *ServerConfig) { config.AppleOAuth.SignInDisabled = true })
	if status, _ := discover("?platform=android"); status != http.StatusNotFound {
		t.Fatalf("disabled Android discovery = %d", status)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
