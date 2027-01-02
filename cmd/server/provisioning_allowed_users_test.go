package main

import (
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
)

// TestConsoleProvisioningAllowedUsers changes the sign-in restriction of one tenant through contributions
// and signs in two users on the OAuth login page after each activation.
func TestConsoleProvisioningAllowedUsers(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		settings := tenant.contribution["desired"].(map[string]any)["tenant"].(map[string]any)
		ownerEmail := allowedOwnerSubject + "@example.com"
		for index, step := range []struct {
			name         string
			change       func()
			stored       []string
			ownerAllowed bool
			otherAllowed bool
		}{
			{"absent on a new tenant", func() {}, nil, true, true},
			{"listed", func() { settings["allowed_users"] = []string{"Mailbox-Owner@Example.com"} }, []string{"Mailbox-Owner@Example.com"}, true, false},
			{"absent keeps the list", func() { delete(settings, "allowed_users") }, []string{"Mailbox-Owner@Example.com"}, true, false},
			{"empty", func() { settings["allowed_users"] = []string{} }, []string{}, false, false},
			{"listed again", func() { settings["allowed_users"] = []string{ownerEmail} }, []string{ownerEmail}, true, false},
			{"null removes the list", func() { settings["allowed_users"] = nil }, nil, true, true},
		} {
			step.change()
			tenant.activate(tenant.save(index+1, testsupport.LLMProxyMCPResource))
			if stored := providerFile(tenant.consoleHTTP, testsupport.LLMProxyTenant).AllowedUsers; !reflect.DeepEqual(stored, step.stored) {
				t.Fatalf("%s: stored allowed users = %#v, want %#v", step.name, stored, step.stored)
			}
			if accepted := tenant.oauthGoogleLogin(allowedOwnerSubject); accepted != step.ownerAllowed {
				t.Fatalf("%s: owner sign-in accepted = %t, want %t", step.name, accepted, step.ownerAllowed)
			}
			if accepted := tenant.oauthGoogleLogin(otherUserSubject); accepted != step.otherAllowed {
				t.Fatalf("%s: other user sign-in accepted = %t, want %t", step.name, accepted, step.otherAllowed)
			}
		}
	})
}

// oauthGoogleLogin signs in with Google on the OAuth login page in a new browser and reports the result.
func (tenant *llmProxyProvisioning) oauthGoogleLogin(subject string) bool {
	t := tenant.t
	t.Helper()
	browser := *tenant.client
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser.Jar = jar
	query := url.Values{
		"response_type": {"code"}, "client_id": {testsupport.ClaudeCodeClient}, "redirect_uri": {"http://localhost:53682/callback"},
		"resource": {testsupport.LLMProxyMCPResource}, "scope": {testsupport.LLMProxyScope}, "state": {"test-state"},
		"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
	}
	authorization, err := browser.Get(tenant.base + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	authorization.Body.Close()
	login, err := url.Parse(authorization.Header.Get("Location"))
	if err != nil || authorization.StatusCode != http.StatusSeeOther {
		t.Fatalf("authorize: status %d, location error %v", authorization.StatusCode, err)
	}
	application := tenant.consoleHTTP
	application.client, application.origin, application.tenant = &browser, testsupport.LLMProxyWebsite, testsupport.LLMProxyTenant
	nonce, _ := application.request("POST", "/auth/nonce", nil, http.StatusOK)
	audience := tenant.contribution["outputs"].(map[string]any)["google-web-client-id"].(map[string]any)["value"]
	identity, err := json.Marshal(map[string]any{
		"aud": audience, "iss": "https://accounts.google.com", "sub": subject, "email": subject + "@example.com",
		"email_verified": true, "nonce": nonce["nonce"], "name": subject,
	})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"request": {login.Query().Get("request")}, "provider": {"google"},
		"google_id_token": {string(identity)}, "nonce_token": {nonce["nonce"].(string)},
	}
	request, err := http.NewRequest(http.MethodPost, tenant.base+"/oauth/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", login.Scheme+"://"+login.Host)
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusSeeOther:
		return true
	case http.StatusUnauthorized:
		if len(response.Cookies()) != 0 {
			t.Fatal("a refused sign-in set cookies")
		}
		return false
	}
	body, _ := io.ReadAll(response.Body)
	t.Fatalf("OAuth login: unexpected status %d: %s", response.StatusCode, body)
	return false
}
