package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/testsupport"
)

const (
	allowedOwnerSubject = "mailbox-owner"
	otherUserSubject    = "another-user"

	oauthCallback     = "http://localhost:53682/callback"
	oauthCodeVerifier = "provisioned-verifier-0123456789-0123456789-01"
)

// oauthBrowser is one browser that started an OAuth authorization request.
// It keeps the session cookies itself, because a cookie jar withholds secure cookies from the test server.
type oauthBrowser struct {
	tenant  *llmProxyProvisioning
	client  *http.Client
	request string
	session []*http.Cookie
}

// allowUsers saves the allowed users in the owner configuration.
func (tenant *llmProxyProvisioning) allowUsers(emails any) {
	tenant.t.Helper()
	saved, headers := tenant.owner.request("GET", tenant.path+"/configuration", nil, 200)
	body := passwordPolicyConfigurationInput(saved)
	body["allowed_users"] = emails
	tenant.owner.request("PUT", tenant.path+"/configuration", body, 200, "If-Match", headers.Get("ETag"))
}

// TestConsoleProvisioningKeepsAllowedUsers saves each list as the owner and signs in two users on the
// OAuth login page before and after the next contribution.
func TestConsoleProvisioningKeepsAllowedUsers(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		ownerEmail := allowedOwnerSubject + "@example.com"
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		for index, step := range []struct {
			name         string
			emails       any
			stored       []string
			ownerAllowed bool
			otherAllowed bool
		}{
			{"listed", []string{ownerEmail}, []string{ownerEmail}, true, false},
			{"empty", []string{}, []string{}, false, false},
			{"no list", nil, nil, true, true},
		} {
			check := func(stage string) {
				t.Helper()
				if stored := providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant).AllowedUsers; !reflect.DeepEqual(stored, step.stored) {
					t.Fatalf("%s, %s: stored allowed users = %#v, want %#v", step.name, stage, stored, step.stored)
				}
				if accepted := tenant.oauthGoogleLogin(allowedOwnerSubject); accepted != step.ownerAllowed {
					t.Fatalf("%s, %s: owner sign-in accepted = %t, want %t", step.name, stage, accepted, step.ownerAllowed)
				}
				if accepted := tenant.oauthGoogleLogin(otherUserSubject); accepted != step.otherAllowed {
					t.Fatalf("%s, %s: other user sign-in accepted = %t, want %t", step.name, stage, accepted, step.otherAllowed)
				}
			}
			tenant.allowUsers(step.emails)
			check("owner edit")
			tenant.activate(tenant.save(index+2, testsupport.LLMProxyMCPResource))
			check("next contribution")
		}
	})
}

// TestConsoleProvisioningRejectsAllowedUsers verifies that only the owner configuration can set the list.
func TestConsoleProvisioningRejectsAllowedUsers(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		tenant.allowUsers([]string{allowedOwnerSubject + "@example.com"})
		settings := tenant.contribution["desired"].(map[string]any)["tenant"].(map[string]any)
		for _, emails := range []any{[]string{otherUserSubject + "@example.com"}, []string{}, nil} {
			settings["allowed_users"] = emails
			_, current := tenant.request("GET", tenant.path+"/configuration", nil, 200, tenant.auth...)
			failure, _ := tenant.request("PUT", tenant.path+"/configuration", map[string]any{
				"provisioning": map[string]any{"generation": 2, "contribution": tenant.contribution},
			}, http.StatusUnprocessableEntity, append(tenant.auth, "If-Match", current.Get("ETag"))...)
			if failure["code"] != "management.contribution_invalid" {
				t.Fatalf("allowed users %v: code = %v", emails, failure["code"])
			}
		}
		if !tenant.oauthGoogleLogin(allowedOwnerSubject) || tenant.oauthGoogleLogin(otherUserSubject) {
			t.Fatal("a refused contribution changed the allowed users")
		}
	})
}

// TestConsoleAllowedUsersEndExistingAccess saves a list after two users signed in and authorized a client.
// The listed user keeps all access. The other user loses it although no credential has expired.
func TestConsoleAllowedUsersEndExistingAccess(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		type access struct {
			signedIn, undecided oauthBrowser
			refreshToken, code  string
		}
		existing := map[string]access{}
		for _, subject := range []string{allowedOwnerSubject, otherUserSubject} {
			var user access
			var accepted bool
			if user.undecided, accepted = tenant.oauthSignIn(subject); !accepted {
				t.Fatalf("%s: sign-in refused before the list", subject)
			}
			if user.signedIn, accepted = tenant.oauthSignIn(subject); !accepted {
				t.Fatalf("%s: sign-in refused before the list", subject)
			}
			status, tokens := user.signedIn.exchange(url.Values{"grant_type": {"authorization_code"}, "code": {user.signedIn.approve().Query().Get("code")}, "code_verifier": {oauthCodeVerifier}})
			if status != http.StatusOK {
				t.Fatalf("%s: code exchange = %d %v", subject, status, tokens)
			}
			user.refreshToken = tokens["refresh_token"].(string)
			user.code = user.signedIn.authorize().Query().Get("code")
			if user.code == "" {
				t.Fatalf("%s: existing consent issued no code", subject)
			}
			existing[subject] = user
		}
		tenant.allowUsers([]string{allowedOwnerSubject + "@example.com"})

		for subject, allowed := range map[string]bool{allowedOwnerSubject: true, otherUserSubject: false} {
			user := existing[subject]
			for step, destination := range map[string]*url.URL{"authorization": user.signedIn.authorize(), "consent approval": user.undecided.approve()} {
				if issued := destination.Query().Has("code"); issued != allowed {
					t.Errorf("%s: %s issued a code = %t, want %t", subject, step, issued, allowed)
				}
				if !allowed && destination.Path != "/oauth/login" {
					t.Errorf("%s: %s continued at %s", subject, step, destination.Path)
				}
			}
			for grant, form := range map[string]url.Values{
				"outstanding code": {"grant_type": {"authorization_code"}, "code": {user.code}, "code_verifier": {oauthCodeVerifier}},
				"refresh token":    {"grant_type": {"refresh_token"}, "refresh_token": {user.refreshToken}},
			} {
				status, result := user.signedIn.exchange(form)
				if allowed && status != http.StatusOK || !allowed && (status != http.StatusBadRequest || result["error"] != "invalid_grant") {
					t.Errorf("%s: %s exchange = %d %v", subject, grant, status, result["error"])
				}
			}
			profileStatus, sessionStatus := http.StatusOK, http.StatusNoContent
			if !allowed {
				profileStatus, sessionStatus = http.StatusForbidden, http.StatusUnauthorized
			}
			if status := user.undecided.status(http.MethodGet, "/me"); status != profileStatus {
				t.Errorf("%s: profile status = %d, want %d", subject, status, profileStatus)
			}
			if status := user.signedIn.status(http.MethodPost, "/auth/refresh"); status != sessionStatus {
				t.Errorf("%s: session refresh status = %d, want %d", subject, status, sessionStatus)
			}
		}
	})
}

// authorize sends an authorization request and returns the destination of the browser.
func (browser oauthBrowser) authorize() *url.URL {
	t := browser.tenant.t
	t.Helper()
	challenge := sha256.Sum256([]byte(oauthCodeVerifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {testsupport.ClaudeCodeClient}, "redirect_uri": {oauthCallback},
		"resource": {testsupport.LLMProxyMCPResource}, "scope": {testsupport.LLMProxyScope}, "state": {"test-state"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	request, err := http.NewRequest(http.MethodGet, browser.tenant.base+"/"+testsupport.LLMProxyTenant+"/oauth/authorize?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return browser.destination(browser.send(request))
}

// approve accepts the consent of the pending request and returns the destination of the browser.
func (browser oauthBrowser) approve() *url.URL {
	browser.tenant.t.Helper()
	return browser.destination(browser.post("/oauth/consent", browser.tenant.configuration.OAuth.Issuer, url.Values{"request": {browser.request}, "decision": {"approve"}}))
}

// exchange sends a token request of the OAuth client.
func (browser oauthBrowser) exchange(form url.Values) (int, map[string]any) {
	t := browser.tenant.t
	t.Helper()
	form.Set("client_id", testsupport.ClaudeCodeClient)
	form.Set("resource", testsupport.LLMProxyMCPResource)
	response := browser.post("/"+testsupport.LLMProxyTenant+"/oauth/token", "", form)
	defer response.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("OAuth token response %d: %v", response.StatusCode, err)
	}
	return response.StatusCode, result
}

// status sends an application request with the session cookies of the browser.
func (browser oauthBrowser) status(method, path string) int {
	t := browser.tenant.t
	t.Helper()
	request, err := http.NewRequest(method, browser.tenant.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", testsupport.LLMProxyWebsite)
	request.Header.Set("X-TAuth-Tenant", testsupport.LLMProxyTenant)
	response := browser.send(request)
	response.Body.Close()
	return response.StatusCode
}

// post submits a form. A native client sends no origin.
func (browser oauthBrowser) post(path, origin string, form url.Values) *http.Response {
	t := browser.tenant.t
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, browser.tenant.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	return browser.send(request)
}

func (browser oauthBrowser) send(request *http.Request) *http.Response {
	t := browser.tenant.t
	t.Helper()
	for _, cookie := range browser.session {
		request.AddCookie(cookie)
	}
	response, err := browser.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func (browser oauthBrowser) destination(response *http.Response) *url.URL {
	t := browser.tenant.t
	t.Helper()
	response.Body.Close()
	destination, err := url.Parse(response.Header.Get("Location"))
	if err != nil || response.StatusCode != http.StatusSeeOther {
		t.Fatalf("OAuth page: status %d, location error %v", response.StatusCode, err)
	}
	return destination
}

// oauthGoogleLogin reports whether the OAuth login page accepts a Google identity.
func (tenant *llmProxyProvisioning) oauthGoogleLogin(subject string) bool {
	tenant.t.Helper()
	_, accepted := tenant.oauthSignIn(subject)
	return accepted
}

// oauthSignIn signs in with Google on the OAuth login page in a new browser and reports the result.
func (tenant *llmProxyProvisioning) oauthSignIn(subject string) (oauthBrowser, bool) {
	t := tenant.t
	t.Helper()
	client := *tenant.client
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	browser := oauthBrowser{tenant: tenant, client: &client}
	browser.request = browser.authorize().Query().Get("request")
	application := tenant.consoleHTTP
	application.client, application.origin, application.tenant = &client, testsupport.LLMProxyWebsite, testsupport.LLMProxyTenant
	nonce, _ := application.request("POST", "/auth/nonce", nil, http.StatusOK)
	audience := tenant.contribution["outputs"].(map[string]any)["google-web-client-id"].(map[string]any)["value"]
	identity, err := json.Marshal(map[string]any{
		"aud": audience, "iss": "https://accounts.google.com", "sub": subject, "email": subject + "@example.com",
		"email_verified": true, "nonce": nonce["nonce"], "name": subject,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := browser.post("/oauth/login", browser.tenant.configuration.OAuth.Issuer, url.Values{
		"request": {browser.request}, "provider": {"google"},
		"google_id_token": {string(identity)}, "nonce_token": {nonce["nonce"].(string)},
	})
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusSeeOther:
		browser.session = response.Cookies()
		return browser, true
	case http.StatusUnauthorized:
		if len(response.Cookies()) != 0 {
			t.Fatal("a refused sign-in set cookies")
		}
		return browser, false
	}
	body, _ := io.ReadAll(response.Body)
	t.Fatalf("OAuth login: unexpected status %d: %s", response.StatusCode, body)
	return browser, false
}
