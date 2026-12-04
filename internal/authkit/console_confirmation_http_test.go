package authkit

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

const testConsoleConfirmationID = "AaEjRWeJq83vEDJUdpi63A"

func TestConsolePasswordConfirmationUsesLinkedIdentity(t *testing.T) {
	config := newTestServerConfig()
	config.TenantID = tenants.ConsoleTenantID
	config.TenantOrigins = []string{"https://console.example.com"}
	config.AccountManagementEnabled = true
	config.PasswordAuthEnabled = true
	accounts := NewMemoryPasswordCredentialStore()
	owner, err := accounts.UpsertProviderAccount(context.Background(), config.TenantID, AccountProviderIdentity{
		Provider: accountProviderGoogle, Subject: "owner", UserEmail: "owner@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	input := AccountPasswordRequest{UserEmail: "linked@example.com", Password: "fixture-password"}
	challenge, err := accounts.CreatePasswordLink(context.Background(), config.TenantID, owner.AccountID, input, time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.VerifyPasswordLink(context.Background(), config.TenantID, owner.AccountID, challenge.Token); err != nil {
		t.Fatal(err)
	}
	jwt, _, err := MintAppJWT(NewSystemClock(), config.TenantID, owner.UserID, owner.UserEmail, "", "", nil, config.AppJWTIssuer, config.AppJWTSigningKey, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, accounts, newTestPasswordResetDispatcher(t), nil, nil)
	started := time.Now()
	inputJSON := `{"reauthentication_id":"` + testConsoleConfirmationID + `","email":"linked@example.com","password":"fixture-password"}`
	request := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+ConsolePasswordConfirmationsPath, strings.NewReader(inputJSON))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", config.TenantOrigins[0])
	request.Header.Set("X-TAuth-CSRF", "1")
	request.AddCookie(&http.Cookie{Name: config.SessionCookieName, Value: jwt})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("password confirmation returned %d", response.Code)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Domain != "" ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != consoleConfirmationCookiePath ||
		cookies[0].Name == config.SessionCookieName || cookies[0].Name == config.RefreshCookieName {
		t.Fatal("same-site password confirmation must set only a secure host-only Strict proof")
	}
	proofRequest := httptest.NewRequest(http.MethodPost, "https://auth.example.com/api/management/tenants/tenant/key-exports", nil)
	proofRequest.AddCookie(cookies[0])
	proof, err := ReadConsoleConfirmation(proofRequest, config, owner.UserID, testConsoleConfirmationID, started, time.Now())
	if err != nil || proof.Method != "password" || !proof.MatchesIdentity(AccountIdentity{Provider: accountProviderPassword, ProviderID: input.UserEmail}) || proof.MatchesIdentity(AccountIdentity{Provider: accountProviderPassword, ProviderID: owner.UserEmail}) {
		t.Fatal("proof must attest to the exact linked password identity")
	}
	for _, scenario := range []struct {
		name, subject, id string
		created, now      time.Time
	}{
		{"different owner", "other-owner", testConsoleConfirmationID, started, time.Now()},
		{"different challenge", owner.UserID, "AAAAAAAAAAAAAAAAAAAAAA", started, time.Now()},
		{"challenge created after confirmation", owner.UserID, testConsoleConfirmationID, proof.ConfirmedAt.Add(time.Millisecond), time.Now()},
		{"expired proof", owner.UserID, testConsoleConfirmationID, started, time.Now().Add(consoleProofLifetime)},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := ReadConsoleConfirmation(proofRequest, config, scenario.subject, scenario.id, scenario.created, scenario.now); !errors.Is(err, ErrConsoleConfirmationInvalid) {
				t.Fatalf("accepted proof with changed authority: %v", err)
			}
		})
	}
	for _, scenario := range []struct {
		name, origin, csrf, body string
		status                   int
	}{
		{"different origin", "https://sibling.example.com", "1", inputJSON, http.StatusForbidden},
		{"missing CSRF header", config.TenantOrigins[0], "", inputJSON, http.StatusForbidden},
		{"unlinked email", config.TenantOrigins[0], "1", strings.Replace(inputJSON, "linked@example.com", "owner@example.com", 1), http.StatusUnauthorized},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+ConsolePasswordConfirmationsPath, strings.NewReader(scenario.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", scenario.origin)
			request.Header.Set(ConsoleCSRFHeader, scenario.csrf)
			request.AddCookie(&http.Cookie{Name: config.SessionCookieName, Value: jwt})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != scenario.status || len(response.Result().Cookies()) != 0 {
				t.Fatalf("rejected confirmation returned %d or set cookies", response.Code)
			}
		})
	}
}

func TestConsoleAppleAuthorizationKeepsAndConfirmsOwner(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/auth/keys":
			_ = json.NewEncoder(response).Encode(mockAppleJWKS(key, "fixture-key"))
		case "/auth/token":
			if err := request.ParseForm(); err != nil {
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(response).Encode(map[string]string{"id_token": request.Form.Get("code"), "refresh_token": "fixture-apple-refresh"})
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(provider.Close)
	ProvideAppleOAuthHTTPClient(provider.Client())
	t.Cleanup(func() { ProvideAppleOAuthHTTPClient(nil) })
	config := newTestServerConfig()
	config.TenantID = tenants.ConsoleTenantID
	config.TenantOrigins = []string{"https://console.example.org"}
	config.AllowInsecureHTTP = false
	config.SameSiteMode = NewSameSiteResolver(true)(config.AllowInsecureHTTP)
	config.AccountManagementEnabled = true
	config.PasswordAuthEnabled = true
	config.AppleOAuth = AppleOAuthConfig{
		Enabled: true, ClientID: "com.example.console", TeamID: "TEAM", KeyID: "KEY", PrivateKey: generateTestAppleClientPrivateKeyPEM(t),
		RedirectURI: "https://auth.example.com" + AppleCallbackPath, AuthorizationEndpoint: provider.URL + "/auth/authorize",
		TokenEndpoint: provider.URL + "/auth/token", JWKSURL: provider.URL + "/auth/keys",
	}
	accounts := newAppleHTTPUserStore(t)
	ownerSession := func(subject, email string) (AccountProfile, *http.Cookie) {
		t.Helper()
		owner, err := accounts.UpsertProviderAccount(context.Background(), config.TenantID, AccountProviderIdentity{
			Provider: accountProviderGoogle, Subject: subject, UserEmail: email,
		})
		if err != nil {
			t.Fatal(err)
		}
		session, _, err := MintAppJWT(NewSystemClock(), config.TenantID, owner.UserID, owner.UserEmail, "", "", nil, config.AppJWTIssuer, config.AppJWTSigningKey, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return owner, &http.Cookie{Name: config.SessionCookieName, Value: session}
	}
	owner, session := ownerSession("owner", "owner@example.com")
	other, otherSession := ownerSession("other", "other@example.com")
	const password = "fixture console password"
	passwordLink, err := accounts.CreatePasswordLink(context.Background(), config.TenantID, owner.AccountID, AccountPasswordRequest{
		UserEmail: owner.UserEmail, Password: password,
	}, time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.VerifyPasswordLink(context.Background(), config.TenantID, owner.AccountID, passwordLink.Token); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), accounts, NewMemoryRefreshTokenStore(), nil, accounts, newTestPasswordResetDispatcher(t), nil, nil)
	request := func(path, body, contentType string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+path, strings.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		if path == AppleCallbackPath {
			request.Header.Set("Origin", appleIssuer)
		} else {
			request.Header.Set("Origin", config.TenantOrigins[0])
			request.Header.Set(ConsoleCSRFHeader, "1")
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		result := httptest.NewRecorder()
		router.ServeHTTP(result, request)
		return result
	}
	returnTo := config.TenantOrigins[0] + "/app/#tenant=fixture&section=configuration"
	unapprovedLink, err := json.Marshal(map[string]string{"purpose": "link", "return_to": returnTo})
	if err != nil {
		t.Fatal(err)
	}
	if result := request(ConsoleAppleAuthorizationsPath, string(unapprovedLink), "application/json", session); result.Code != http.StatusForbidden {
		t.Fatalf("Apple link without fresh proof returned %d, want %d", result.Code, http.StatusForbidden)
	}
	start := func(purpose, challengeID, provider string) (*url.URL, *http.Cookie) {
		t.Helper()
		input, err := json.Marshal(map[string]string{"purpose": purpose, "reauthentication_id": challengeID, "return_to": returnTo, "provider": provider})
		if err != nil {
			t.Fatal(err)
		}
		requestCookies := []*http.Cookie{session}
		if purpose == "link" {
			confirmation, err := json.Marshal(map[string]string{"provider": "apple", "method": "password", "email": owner.UserEmail, "password": password})
			if err != nil {
				t.Fatal(err)
			}
			approval := request(ConsoleLinkAuthorizationsPath, string(confirmation), "application/json", session)
			cookies := approval.Result().Cookies()
			if approval.Code != http.StatusNoContent || len(cookies) != 1 {
				t.Fatalf("linked password approval returned %d with %d cookies", approval.Code, len(cookies))
			}
			requestCookies = append(requestCookies, cookies[0])
		}
		result := request(ConsoleAppleAuthorizationsPath, string(input), "application/json", requestCookies...)
		if result.Code != http.StatusOK {
			t.Fatalf("Apple %s authorization: %d", purpose, result.Code)
		}
		var output struct {
			URL string `json:"authorization_url"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(output.URL)
		if err != nil || location.Query().Get("state") == "" || location.Query().Get("nonce") == "" {
			t.Fatalf("invalid Apple authorization redirect: %v", err)
		}
		cookie := collectCookies(result.Result().Cookies())[appleBrowserCookie(location.Query().Get("state"))]
		if cookie == nil || cookie.SameSite != http.SameSiteNoneMode || !cookie.HttpOnly || !cookie.Secure {
			t.Fatal("Apple authorization must bind the signed redirect to the browser")
		}
		return location, cookie
	}
	callback := func(location *url.URL, browserCookie *http.Cookie, subject, providerError, status string) (url.Values, []*http.Cookie) {
		t.Helper()
		form := url.Values{"state": {location.Query().Get("state")}}
		if providerError == "" {
			form.Set("code", mintMockAppleIDToken(t, key, "fixture-key", config.AppleOAuth.ClientID, subject, "other@example.com", "", location.Query().Get("nonce")))
		} else {
			form.Set("error", providerError)
		}
		result := request(AppleCallbackPath, form.Encode(), "application/x-www-form-urlencoded", browserCookie)
		returned, err := url.Parse(result.Header().Get("Location"))
		if result.Code != http.StatusSeeOther || err != nil || returned.Scheme+"://"+returned.Host != config.TenantOrigins[0] || returned.Path != "/app/" || returned.Fragment != "tenant=fixture&section=configuration" || returned.Query().Get("apple_status") != status {
			t.Fatalf("Apple callback must report %s to the exact console route, HTTP %d", status, result.Code)
		}
		cookies := result.Result().Cookies()
		for _, cookie := range cookies {
			if cookie.Name == config.SessionCookieName || cookie.Name == config.RefreshCookieName {
				t.Fatal("Apple account action issued a session")
			}
		}
		return returned.Query(), cookies
	}
	appleSubject := "fixture-apple-account"
	appleIdentity := AccountProviderIdentity{Provider: accountProviderApple, Subject: appleSubject, UserEmail: "other@example.com"}
	location, browser := start("link", "", "")
	query, cookies := callback(location, browser, appleSubject, "", "success")
	linkID := query.Get("apple_link_id")
	if linkID == "" || query.Get("apple_return") != "link" || len(cookies) != 2 {
		t.Fatal("successful callback must stage one encrypted link proof")
	}
	link := cookies[1]
	if !link.HttpOnly || !link.Secure || link.Domain != "" || link.SameSite != http.SameSiteNoneMode || link.Path != ConsoleAppleLinksPath || strings.Contains(link.Value, "fixture-apple-refresh") {
		t.Fatalf("cross-site console link requires a secure host-only SameSite=None proof, got SameSite=%d", link.SameSite)
	}
	if _, found, err := accounts.AuthenticateProviderAccount(context.Background(), config.TenantID, appleIdentity); err != nil || found {
		t.Fatal("cross-site callback attached an identity before same-site completion")
	}
	input := `{"link_id":"` + linkID + `"}`
	if result := request(ConsoleAppleLinksPath, input, "application/json", otherSession, link); result.Code != http.StatusUnauthorized {
		t.Fatal("link completion accepted a different account")
	}
	if result := request(ConsoleAppleLinksPath, input, "application/json", session, link); result.Code != http.StatusNoContent {
		t.Fatalf("link completion returned %d", result.Code)
	} else if cleared := result.Result().Cookies(); len(cleared) != 1 || cleared[0].SameSite != http.SameSiteNoneMode || cleared[0].MaxAge >= 0 {
		t.Fatal("completion must clear the proof with the resolved console cookie policy")
	}
	if result := request(ConsoleAppleLinksPath, input, "application/json", session, link); result.Code != http.StatusUnauthorized {
		t.Fatal("consumed link proof was accepted again")
	}
	if matched, found, err := accounts.AuthenticateProviderAccount(context.Background(), config.TenantID, appleIdentity); err != nil || !found || matched.AccountID != owner.AccountID || matched.UserEmail != owner.UserEmail {
		t.Fatal("link must retain the initiating account and ignore the matching email of another account")
	}
	var grant databaseAppleGrant
	if err := accounts.db.Where(&databaseAppleGrant{TenantID: config.TenantID, AccountID: owner.AccountID, Audience: config.AppleOAuth.ClientID, SubjectHash: hashOpaque(appleSubject)}).Take(&grant).Error; err != nil || len(grant.Ciphertext) == 0 || strings.Contains(string(grant.Ciphertext), "fixture-apple-refresh") {
		t.Fatal("Apple link must persist its encrypted grant")
	}
	started := time.Now()
	location, browser = start("confirmation", testConsoleConfirmationID, "")
	query, cookies = callback(location, browser, appleSubject, "", "success")
	if query.Get("apple_return") != "confirmation" || query.Get("apple_link_id") != "" || len(cookies) != 2 {
		t.Fatal("Apple confirmation must write only its scoped proof")
	}
	if confirmation := cookies[1]; !confirmation.HttpOnly || !confirmation.Secure || confirmation.Domain != "" || confirmation.SameSite != http.SameSiteNoneMode || confirmation.Path != consoleConfirmationCookiePath {
		t.Fatalf("cross-site console confirmation requires a secure host-only SameSite=None proof, got SameSite=%d", confirmation.SameSite)
	}
	proofRequest := httptest.NewRequest(http.MethodPost, "https://auth.example.com/api/management/tenants/tenant/key-exports", nil)
	proofRequest.AddCookie(cookies[1])
	proof, err := ReadConsoleConfirmation(proofRequest, config, owner.UserID, testConsoleConfirmationID, started, time.Now())
	if err != nil || proof.Method != "apple" || !proof.MatchesIdentity(AccountIdentity{Provider: accountProviderApple, ProviderID: appleSubject}) {
		t.Fatal("confirmation must attest to the linked Apple identity")
	}
	for _, scenario := range []struct {
		name         string
		update       func(*AppleOAuthConfig)
		confirmation error
	}{
		{"rotated Services ID", func(apple *AppleOAuthConfig) { apple.ClientID = "com.example.console.replacement" }, ErrConsoleConfirmationInvalid},
		{"rotated Team ID", func(apple *AppleOAuthConfig) { apple.TeamID = "REPLACEMENT" }, ErrConsoleConfirmationInvalid},
		{"rotated signing key", func(apple *AppleOAuthConfig) { apple.KeyID = "REPLACEMENT" }, nil},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			rotated := config
			scenario.update(&rotated.AppleOAuth)
			_, err := ReadConsoleConfirmation(proofRequest, rotated, owner.UserID, testConsoleConfirmationID, started, time.Now())
			if !errors.Is(err, scenario.confirmation) {
				t.Fatalf("expected %v, got %v", scenario.confirmation, err)
			}
		})
	}
	location, browser = start("confirmation", testConsoleConfirmationID, "")
	_, cookies = callback(location, browser, "unlinked-apple-account", "", "failed")
	if len(cookies) != 1 {
		t.Fatal("unlinked Apple identity received a confirmation proof")
	}
	occupied := AccountProviderIdentity{Provider: accountProviderApple, Subject: "already-linked-apple-account", UserEmail: owner.UserEmail}
	if _, err := accounts.LinkProviderIdentity(context.Background(), config.TenantID, other.AccountID, occupied); err != nil {
		t.Fatal(err)
	}
	location, browser = start("link", "", "")
	query, cookies = callback(location, browser, occupied.Subject, "", "success")
	occupiedLink := `{"link_id":"` + query.Get("apple_link_id") + `"}`
	if result := request(ConsoleAppleLinksPath, occupiedLink, "application/json", session, cookies[1]); result.Code != http.StatusConflict {
		t.Fatalf("existing provider binding must prevent linking, got %d", result.Code)
	}
	if matched, found, err := accounts.AuthenticateProviderAccount(context.Background(), config.TenantID, occupied); err != nil || !found || matched.AccountID != other.AccountID {
		t.Fatal("failed link changed the original provider association")
	}
	var incorrectGrants int64
	if err := accounts.db.Model(&databaseAppleGrant{}).Where(&databaseAppleGrant{TenantID: config.TenantID, AccountID: owner.AccountID, SubjectHash: hashOpaque(occupied.Subject)}).Count(&incorrectGrants).Error; err != nil || incorrectGrants != 0 {
		t.Fatal("a failed identity link left an Apple grant")
	}
	location, browser = start("link", "", "")
	query, cookies = callback(location, browser, "", "user_cancelled_authorize", "cancelled")
	if len(cookies) != 1 || query.Get("apple_link_id") != "" {
		t.Fatal("cancelled callback left a link proof")
	}
	location, browser = start("link-confirmation", "", "password")
	query, cookies = callback(location, browser, appleSubject, "", "success")
	if query.Get("apple_return") != "link-confirmation" || query.Get("apple_provider") != "password" || query.Get("apple_link_id") != "" || len(cookies) != 2 {
		t.Fatal("linked Apple identity must return a password link authorization")
	}
	passwordInput := `{"email":"new-password@example.com","password":"a distinct new password"}`
	if result := request("/auth/account/password/link/start", passwordInput, "application/json", session, cookies[1]); result.Code != http.StatusAccepted {
		t.Fatalf("linked Apple approval for password returned %d", result.Code)
	}
	location, browser = start("link-confirmation", "", "password")
	_, cookies = callback(location, browser, occupied.Subject, "", "failed")
	if len(cookies) != 1 {
		t.Fatal("another owner's Apple identity received a link authorization")
	}
	legacyState, err := signAppleOAuthState(NewSystemClock(), config, appleOAuthState{
		TenantID: config.TenantID, Nonce: "unconsumed-nonce", ReturnTo: returnTo, BrowserHash: "browser-hash",
		Console: consoleAppleAuthorization{Purpose: consoleAppleLink, Subject: owner.UserID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateAppleOAuthState(NewSingleTenantRegistry(config), legacyState); !errors.Is(err, errAppleOAuthInvalidState) {
		t.Fatalf("accepted an Apple link started before proof was required: %v", err)
	}
}
