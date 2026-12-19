package authkit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const expectedUserTestPassword = "correct horse battery staple"

func expectedUserRequest(t *testing.T, fixture *erasureHTTPFixture, method, path, body string, expectedUsers ...string) (*http.Response, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, fixture.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	for _, expectedUser := range expectedUsers {
		request.Header.Add(ExpectedUserHeader, expectedUser)
	}
	response, err := fixture.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{}
	if len(content) > 0 {
		if err := json.Unmarshal(content, &payload); err != nil {
			t.Fatalf("%s %s: %s", method, path, content)
		}
	}
	return response, payload
}

// switchBrowserUser signs another account in through the same cookie jar, as a second tab does.
func switchBrowserUser(t *testing.T, fixture *erasureHTTPFixture) AccountProfile {
	t.Helper()
	challenge, err := fixture.accounts.CreatePasswordSignup(context.Background(), fixture.config.TenantID, AccountPasswordRequest{UserEmail: "other@example.com", DisplayName: "Other", Password: expectedUserTestPassword}, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	profile, err := fixture.accounts.VerifyEmailChallenge(context.Background(), fixture.config.TenantID, challenge.Token)
	if err != nil {
		t.Fatal(err)
	}
	response, payload := expectedUserRequest(t, fixture, http.MethodPost, "/auth/password/login", `{"email":"other@example.com","password":"`+expectedUserTestPassword+`"}`)
	if response.StatusCode != http.StatusOK || payload["user_id"] != profile.UserID {
		t.Fatalf("second sign-in: %d %v", response.StatusCode, payload)
	}
	return profile
}

func accountTables(t *testing.T, fixture *erasureHTTPFixture) map[string][]map[string]any {
	t.Helper()
	tables, err := fixture.accounts.db.Migrator().GetTables()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := make(map[string][]map[string]any, len(tables))
	for _, table := range tables {
		var rows []map[string]any
		if err := fixture.accounts.db.Table(table).Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		snapshot[table] = rows
	}
	return snapshot
}

func TestExpectedUserMismatchChangesNoAccount(t *testing.T) {
	fixture := newErasureHTTPFixture(t)
	current := switchBrowserUser(t, fixture)
	before := accountTables(t, fixture)
	for _, scenario := range []struct{ name, method, path, body string }{
		{"password change", http.MethodPost, "/auth/account/password/change", `{"current_password":"` + expectedUserTestPassword + `","new_password":"replacement password"}`},
		{"unlink", http.MethodPost, "/auth/account/unlink", `{"provider":"password","provider_id":"other@example.com"}`},
		{"disable", http.MethodPost, "/auth/account/disable", ""},
		{"password link start", http.MethodPost, "/auth/account/password/link/start", `{"email":"third@example.com","password":"replacement password"}`},
		{"password link verify", http.MethodPost, "/auth/account/password/link/verify", `{"token":"unused"}`},
		{"google link", http.MethodPost, "/auth/account/google/link", `{"google_id_token":"token","nonce_token":"nonce"}`},
		{"display name", http.MethodPatch, "/auth/account", `{"display_name":"Changed"}`},
		{"erasure", http.MethodDelete, "/auth/account", `{"status_key":"` + newErasureStatusKey(t) + `"}`},
	} {
		for label, expected := range map[string][]string{
			"another user": {fixture.profile.UserID},
			"empty":        {""},
			"repeated":     {current.UserID, fixture.profile.UserID},
		} {
			t.Run(scenario.name+"/"+label, func(t *testing.T) {
				response, payload := expectedUserRequest(t, fixture, scenario.method, scenario.path, scenario.body, expected...)
				if response.StatusCode != http.StatusPreconditionFailed || payload["error"] != "expected_user_mismatch" || len(payload) != 1 {
					t.Errorf("response: %d %v", response.StatusCode, payload)
				}
				if cookies := response.Cookies(); len(cookies) != 0 {
					t.Errorf("rejection changed cookies: %v", cookies)
				}
				if after := accountTables(t, fixture); !reflect.DeepEqual(after, before) {
					t.Errorf("rejection changed stored data")
				}
			})
		}
	}
}

func TestExpectedUserMatchPermitsAccountActions(t *testing.T) {
	for _, withHeader := range []bool{true, false} {
		name := "header absent"
		if withHeader {
			name = "header matches"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newErasureHTTPFixture(t)
			if _, err := fixture.accounts.LinkProviderIdentity(context.Background(), fixture.config.TenantID, fixture.profile.AccountID, AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "google-subject", UserEmail: "parent@example.com", DisplayName: "Parent"}); err != nil {
				t.Fatal(err)
			}
			var expected []string
			if withHeader {
				expected = []string{fixture.profile.UserID}
			}
			for _, action := range []struct {
				method, path, body string
				status             int
			}{
				{http.MethodPatch, "/auth/account", `{"display_name":"Changed"}`, http.StatusOK},
				{http.MethodPost, "/auth/account/password/change", `{"current_password":"` + expectedUserTestPassword + `","new_password":"replacement password"}`, http.StatusOK},
				{http.MethodPost, "/auth/account/unlink", `{"provider":"google","provider_id":"google-subject"}`, http.StatusOK},
				{http.MethodPost, "/auth/account/disable", "", http.StatusNoContent},
			} {
				if response, payload := expectedUserRequest(t, fixture, action.method, action.path, action.body, expected...); response.StatusCode != action.status {
					t.Fatalf("%s %s: %d %v", action.method, action.path, response.StatusCode, payload)
				}
			}
		})
	}
}

func TestExpectedUserErasure(t *testing.T) {
	fixture := newErasureHTTPFixture(t)
	body := `{"status_key":"` + newErasureStatusKey(t) + `"}`
	response, created := expectedUserRequest(t, fixture, http.MethodDelete, "/auth/account", body, fixture.profile.UserID)
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("erasure: %d %v", response.StatusCode, created)
	}
	// The status key recovers its own operation after the browser changes users.
	switchBrowserUser(t, fixture)
	response, recovered := expectedUserRequest(t, fixture, http.MethodDelete, "/auth/account", body, fixture.profile.UserID)
	if response.StatusCode != http.StatusAccepted || recovered["operation_id"] != created["operation_id"] {
		t.Fatalf("recovery: %d %v", response.StatusCode, recovered)
	}
}

func TestExpectedUserRequiresSession(t *testing.T) {
	fixture := newErasureHTTPFixture(t)
	fixture.client.Jar = nil
	for _, action := range []struct{ method, path, body string }{
		{http.MethodPost, "/auth/account/disable", ""},
		{http.MethodDelete, "/auth/account", `{"status_key":"` + newErasureStatusKey(t) + `"}`},
	} {
		if response, _ := expectedUserRequest(t, fixture, action.method, action.path, action.body, fixture.profile.UserID); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", action.path, response.StatusCode)
		}
	}
}
