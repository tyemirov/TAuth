package oauthserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testsupport"
)

const (
	testAppleServicesID = "com.example.web"
	testAppleOrigin     = "https://appleid.apple.com"
	testAppleSubject    = "apple-only-person"
	testAppleEmail      = "person@privaterelay.appleid.com"
	testAppleWebsite    = testsupport.LLMProxyWebsite
	testAppleControl    = "Continue with Apple"
)

type appleOAuthFixture struct {
	*githubOAuthFixture
	apple *testsupport.Apple
}

func newAppleOAuthFixture(t *testing.T, configure ...func(*tenants.FileDocument)) *appleOAuthFixture {
	t.Helper()
	return newAppleOAuthHostFixture(t, "auth.example.com", configure...)
}

func newAppleOAuthHostFixture(t *testing.T, host string, configure ...func(*tenants.FileDocument)) *appleOAuthFixture {
	t.Helper()
	apple, err := testsupport.NewApple()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(apple.Server.Close)
	authkit.ProvideAppleOAuthHTTPClient(apple.Server.Client())
	t.Cleanup(func() { authkit.ProvideAppleOAuthHTTPClient(nil) })
	options := append([]func(*tenants.FileDocument){func(document *tenants.FileDocument) {
		tenant := &document.Tenants[0]
		tenant.TenantOrigins = []string{testAppleWebsite}
		issuer := strings.TrimSuffix(tenant.GitHubOAuth.RedirectURI, tenants.GitHubCallbackPath)
		tenant.AppleOAuth = tenants.FileAppleOAuth{
			Enabled: true, ClientID: testAppleServicesID, TeamID: "TEAMID1234", KeyID: "KEYID12345", PrivateKey: apple.ClientPrivateKey,
			RedirectURI: issuer + authkit.AppleCallbackPath, TokenEndpoint: apple.Server.URL + "/auth/token", JWKSURL: apple.Server.URL + "/auth/keys",
		}
	}}, configure...)
	fixture := &appleOAuthFixture{newGitHubOAuthHostFixture(t, host, "sqlite", false, options...), apple}
	cipher, err := testsupport.NewGrantCipher()
	if err != nil {
		t.Fatal(err)
	}
	fixture.accounts.(*authkit.DatabaseUserStore).SetProviderGrantCipher(cipher)
	return fixture
}

// newBrowser returns a client without any TAuth session.
func (fixture *appleOAuthFixture) newBrowser(t *testing.T) *http.Client {
	t.Helper()
	browser := *fixture.client
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser.Jar = jar
	return &browser
}

func (fixture *appleOAuthFixture) loginURL(t *testing.T, browser *http.Client, verifier string) string {
	t.Helper()
	authorize := authorizationURL(tenantIssuer(fixture.issuer), pkceChallenge(verifier), "client-state", testOAuthRedirect, testOAuthResource, testOAuthScope, testOAuthClient)
	response := doRequest(t, browser, http.MethodGet, authorize, nil)
	response.Body.Close()
	assertStatus(t, response, http.StatusSeeOther)
	return response.Header.Get("Location")
}

func readPage(t *testing.T, browser *http.Client, address string, status int) string {
	t.Helper()
	response := doRequest(t, browser, http.MethodGet, address, nil)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		t.Fatalf("GET %s = %d %s, want %d", address, response.StatusCode, body, status)
	}
	return string(body)
}

// startApple selects the Apple control on the login page and returns the request that Apple receives.
func (fixture *appleOAuthFixture) startApple(t *testing.T, browser *http.Client, loginURL string) url.Values {
	t.Helper()
	page := readPage(t, browser, loginURL, http.StatusOK)
	control := regexp.MustCompile(`href="([^"]+)">` + testAppleControl).FindStringSubmatch(page)
	if len(control) != 2 {
		t.Fatal("the OAuth login page has no Apple control")
	}
	login, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	start, err := login.Parse(html.UnescapeString(control[1]))
	if err != nil {
		t.Fatal(err)
	}
	response := doRequest(t, browser, http.MethodGet, start.String(), nil)
	response.Body.Close()
	assertStatus(t, response, http.StatusSeeOther)
	location, err := response.Location()
	if err != nil || !strings.HasPrefix(location.String(), testAppleOrigin+"/auth/authorize?") {
		t.Fatalf("Apple start redirected to %q", response.Header.Get("Location"))
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Apple start headers = %v", response.Header)
	}
	return location.Query()
}

func (fixture *appleOAuthFixture) postCallback(t *testing.T, browser *http.Client, origin string, result url.Values) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, fixture.issuer+authkit.AppleCallbackPath, strings.NewReader(result.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func (fixture *appleOAuthFixture) approveAtApple(t *testing.T, browser *http.Client, sent url.Values, email string) *http.Response {
	t.Helper()
	code, err := fixture.apple.AuthorizationCode(testAppleServicesID, testAppleSubject, email, sent.Get("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	return fixture.postCallback(t, browser, testAppleOrigin, url.Values{"state": {sent.Get("state")}, "code": {code}})
}

func sessionCookies(response *http.Response) int {
	count := 0
	for _, cookie := range response.Cookies() {
		if strings.HasPrefix(cookie.Name, "app_") && cookie.Value != "" {
			count++
		}
	}
	return count
}

// websiteUserID signs in through the tenant website's Apple flow and returns the session user ID.
func (fixture *appleOAuthFixture) websiteUserID(t *testing.T) string {
	t.Helper()
	browser := fixture.newBrowser(t)
	start := fixture.issuer + "/auth/apple/start?" + url.Values{"tenant_id": {testOAuthTenant}, "return_to": {testAppleWebsite + "/home"}}.Encode()
	response := doRequest(t, browser, http.MethodGet, start, nil)
	response.Body.Close()
	assertStatus(t, response, http.StatusFound)
	location, err := response.Location()
	if err != nil {
		t.Fatal(err)
	}
	returned := fixture.approveAtApple(t, browser, location.Query(), testAppleEmail)
	if returned.StatusCode != http.StatusSeeOther || returned.Header.Get("Location") != testAppleWebsite+"/home" {
		t.Fatalf("website Apple return = %d %q", returned.StatusCode, returned.Header.Get("Location"))
	}
	var session struct {
		UserID string `json:"user_id"`
	}
	request, err := http.NewRequest(http.MethodGet, fixture.issuer+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", testAppleWebsite)
	current, err := browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Body.Close()
	if err := json.NewDecoder(current.Body).Decode(&session); err != nil || session.UserID == "" {
		t.Fatalf("website session = %d %+v %v", current.StatusCode, session, err)
	}
	return session.UserID
}

// authorize completes consent and the token exchange after Apple sign-in and returns the token subject.
func (fixture *appleOAuthFixture) authorize(t *testing.T, browser *http.Client, completion *http.Response, loginURL, verifier string) string {
	t.Helper()
	body, err := io.ReadAll(completion.Body)
	if err != nil {
		t.Fatal(err)
	}
	destination := regexp.MustCompile(`id="oauth-continue" href="([^"]+)"`).FindSubmatch(body)
	if completion.StatusCode != http.StatusOK || len(destination) != 2 || sessionCookies(completion) != 2 {
		t.Fatalf("Apple completion = %d with %d session cookies: %s", completion.StatusCode, sessionCookies(completion), body)
	}
	if html.UnescapeString(string(destination[1])) != loginURL {
		t.Fatalf("Apple continued to %s, want the pending request at %s", destination[1], loginURL)
	}
	continued := doRequest(t, browser, http.MethodGet, loginURL, nil)
	continued.Body.Close()
	assertStatus(t, continued, http.StatusSeeOther)
	consent := continued.Header.Get("Location")
	if queryValue(t, consent, "request") != queryValue(t, loginURL, "request") {
		t.Fatal("Apple sign-in selected another authorization request")
	}
	readPage(t, browser, consent, http.StatusOK)
	approving := *fixture.githubOAuthFixture
	approving.client = browser
	code := queryValue(t, approving.approve(t, consent), "code")
	exchanged := doRequest(t, browser, http.MethodPost, tenantIssuer(fixture.issuer)+"/oauth/token", strings.NewReader(codeTokenForm(code, verifier).Encode()))
	assertStatus(t, exchanged, http.StatusOK)
	claims, err := fixture.signer.ParseAccessToken(decodeTokenResponse(t, exchanged).AccessToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return claims.Subject
}

func TestAppleOAuthLoginKeepsTheWebsiteSubject(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	websiteUser := fixture.websiteUserID(t)
	verifier := strings.Repeat("a", 43)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, verifier)
	sent := fixture.startApple(t, browser, loginURL)
	if sent.Get("client_id") != testAppleServicesID || sent.Get("redirect_uri") != fixture.issuer+authkit.AppleCallbackPath || sent.Get("response_mode") != "form_post" {
		t.Fatalf("Apple request = %v", sent)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(sent.Get("state"), ".")[1])
	if err != nil || strings.Contains(string(payload), queryValue(t, loginURL, "request")) {
		t.Fatalf("Apple received the pending request handle: %s %v", payload, err)
	}
	completion := fixture.approveAtApple(t, browser, sent, testAppleEmail)
	if subject := fixture.authorize(t, browser, completion, loginURL, verifier); subject != websiteUser {
		t.Fatalf("token subject %q differs from the website user %q", subject, websiteUser)
	}
}

func TestAppleOAuthLoginCreatesTheWebsiteAccount(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	verifier := strings.Repeat("n", 43)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, verifier)
	completion := fixture.approveAtApple(t, browser, fixture.startApple(t, browser, loginURL), testAppleEmail)
	subject := fixture.authorize(t, browser, completion, loginURL, verifier)
	if websiteUser := fixture.websiteUserID(t); subject == "" || websiteUser != subject {
		t.Fatalf("website user %q differs from the first token subject %q", websiteUser, subject)
	}
}

func TestAppleOAuthLoginControlAvailability(t *testing.T) {
	disabled := false
	for _, scenario := range []struct {
		name      string
		configure func(*tenants.FileTenant)
	}{
		{"Apple not configured", func(tenant *tenants.FileTenant) { tenant.AppleOAuth = tenants.FileAppleOAuth{} }},
		{"Apple sign-in paused", func(tenant *tenants.FileTenant) { tenant.SignInPolicy.Apple = &disabled }},
		{"callback on another host", func(tenant *tenants.FileTenant) {
			tenant.AppleOAuth.RedirectURI = "https://api.example.com" + authkit.AppleCallbackPath
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := newAppleOAuthFixture(t, func(document *tenants.FileDocument) { scenario.configure(&document.Tenants[0]) })
			browser := fixture.newBrowser(t)
			loginURL := fixture.loginURL(t, browser, strings.Repeat("u", 43))
			page := readPage(t, browser, loginURL, http.StatusOK)
			if strings.Contains(page, "Apple") || !strings.Contains(page, "Continue with GitHub") {
				t.Fatalf("login page controls are wrong: %s", page)
			}
			if body := readPage(t, browser, loginURL+"&provider=apple", http.StatusBadRequest); !strings.Contains(body, "invalid_request") {
				t.Fatalf("direct Apple start = %s", body)
			}
		})
	}
}

func TestAppleOAuthLoginFailuresKeepThePendingRequest(t *testing.T) {
	fixture := newAppleOAuthFixture(t, func(document *tenants.FileDocument) {
		document.Tenants[0].AllowedUsers = []string{testAppleEmail}
	})
	verifier := strings.Repeat("r", 43)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, verifier)
	for _, scenario := range []struct {
		name, code, message string
		result              func(sent url.Values) *http.Response
	}{
		{"canceled", "cancelled", "Sign-in was canceled.", func(sent url.Values) *http.Response {
			return fixture.postCallback(t, browser, testAppleOrigin, url.Values{"state": {sent.Get("state")}, "error": {"user_cancelled_authorize"}})
		}},
		{"rejected code", "sign_in_failed", "Authentication was not accepted.", func(sent url.Values) *http.Response {
			return fixture.postCallback(t, browser, testAppleOrigin, url.Values{"state": {sent.Get("state")}, "code": {"not-a-token"}})
		}},
		{"email outside the allowlist", "user_not_allowed", "Authentication was not accepted.", func(sent url.Values) *http.Response {
			return fixture.approveAtApple(t, browser, sent, "stranger@example.com")
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			response := scenario.result(fixture.startApple(t, browser, loginURL))
			if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != loginURL+"&auth_error="+scenario.code || sessionCookies(response) != 0 {
				t.Fatalf("failed Apple sign-in = %d %q", response.StatusCode, response.Header.Get("Location"))
			}
			if page := readPage(t, browser, response.Header.Get("Location"), http.StatusOK); !strings.Contains(page, scenario.message) || !strings.Contains(page, testAppleControl) {
				t.Fatalf("login page does not offer another attempt: %s", page)
			}
		})
	}
	completion := fixture.approveAtApple(t, browser, fixture.startApple(t, browser, loginURL), testAppleEmail)
	if fixture.authorize(t, browser, completion, loginURL, verifier) == "" {
		t.Fatal("a retry after failed attempts returned no subject")
	}
}

func TestAppleOAuthLoginCallbackBoundaries(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	verifier := strings.Repeat("b", 43)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, verifier)
	sent := fixture.startApple(t, browser, loginURL)
	code, err := fixture.apple.AuthorizationCode(testAppleServicesID, testAppleSubject, testAppleEmail, sent.Get("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	result := url.Values{"state": {sent.Get("state")}, "code": {code}}
	for name, attempt := range map[string]func() *http.Response{
		"foreign origin":  func() *http.Response { return fixture.postCallback(t, browser, "https://attacker.example", result) },
		"another browser": func() *http.Response { return fixture.postCallback(t, fixture.newBrowser(t), testAppleOrigin, result) },
	} {
		response := attempt()
		if response.StatusCode != http.StatusUnauthorized || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" {
			t.Fatalf("%s: callback = %d %q with %d cookies", name, response.StatusCode, response.Header.Get("Location"), len(response.Cookies()))
		}
	}
	completion := fixture.postCallback(t, browser, testAppleOrigin, result)
	if fixture.authorize(t, browser, completion, loginURL, verifier) == "" {
		t.Fatal("rejected callbacks spent the original sign-in")
	}
	if replay := fixture.postCallback(t, browser, testAppleOrigin, result); replay.StatusCode != http.StatusUnauthorized || sessionCookies(replay) != 0 {
		t.Fatalf("replayed callback = %d", replay.StatusCode)
	}
}

func TestAppleOAuthLoginRejectsADisabledAccount(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	user := fixture.websiteUserID(t)
	account, err := fixture.accounts.ResolveAccountForUser(context.Background(), testOAuthTenant, user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.accounts.BeginAccountDisable(context.Background(), testOAuthTenant, account.AccountID); err != nil {
		t.Fatal(err)
	}
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, strings.Repeat("d", 43))
	response := fixture.approveAtApple(t, browser, fixture.startApple(t, browser, loginURL), testAppleEmail)
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != loginURL+"&auth_error=sign_in_failed" || sessionCookies(response) != 0 {
		t.Fatalf("disabled Apple account = %d %q", response.StatusCode, response.Header.Get("Location"))
	}
}

func TestOAuthLoginRejectsInvalidStartParameters(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, strings.Repeat("i", 43))
	for _, query := range []string{"&provider=google", "&provider=", "&provider=apple&provider=apple"} {
		if body := readPage(t, browser, loginURL+query, http.StatusBadRequest); !strings.Contains(body, "invalid_request") {
			t.Fatalf("%s = %s", query, body)
		}
	}
	if body := readPage(t, browser, fixture.issuer+"/oauth/login?request=unknown&provider=apple", http.StatusBadRequest); !strings.Contains(body, "invalid_request") {
		t.Fatalf("unknown pending request = %s", body)
	}
}

type failingAppleSessions struct {
	BrowserSessions
	err error
}

func (sessions failingAppleSessions) StartAppleLogin(context.Context, http.ResponseWriter, string, string) (string, error) {
	return "", sessions.err
}

func TestAppleOAuthLoginStartFailures(t *testing.T) {
	fixture := newAppleOAuthFixture(t)
	browser := fixture.newBrowser(t)
	loginURL := fixture.loginURL(t, browser, strings.Repeat("s", 43))
	sessions := fixture.server.browserSessions
	for _, scenario := range []struct {
		err    error
		status int
		code   string
	}{
		{authkit.ErrTransientCapacity, http.StatusTooManyRequests, "temporarily_unavailable"},
		{errors.New("nonce storage is unavailable"), http.StatusInternalServerError, "server_error"},
	} {
		fixture.server.browserSessions = failingAppleSessions{sessions, scenario.err}
		if body := readPage(t, browser, loginURL+"&provider=apple", scenario.status); !strings.Contains(body, scenario.code) {
			t.Fatalf("Apple start after %v = %s", scenario.err, body)
		}
	}
}
