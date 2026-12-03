package authkit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

func TestHTTPPasswordPolicyAndDelay(t *testing.T) {
	for _, backend := range []string{"memory", "database"} {
		t.Run(backend, func(t *testing.T) {
			config := newTestServerConfig()
			config.PasswordAuthEnabled, config.AccountManagementEnabled = true, true
			config.PasswordSignupEnabled = true
			sender := enableTestChallengeDelivery(&config)
			now := time.Now()
			var credentials PasswordCredentialStore
			if backend == "memory" {
				store := NewMemoryPasswordCredentialStore()
				store.now = func() time.Time { return now }
				credentials = store
			} else {
				store, err := NewDatabaseUserStore(context.Background(), sqliteDatabaseURL(t))
				if err != nil {
					t.Fatal(err)
				}
				store.now = func() time.Time { return now }
				credentials = store
			}
			router := gin.New()
			MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, credentials, newTestPasswordResetDispatcher(t), sender, nil)
			server := httptest.NewTLSServer(router)
			defer server.Close()
			t.Run("blank policy", func(t *testing.T) {
				response := oneTimePost(t, server, "/auth/password/signup", `{"email":"new@example.com","password":"x"}`)
				if response.StatusCode != http.StatusAccepted {
					t.Fatalf("signup rejected a nonempty password: %d", response.StatusCode)
				}
			})
			t.Run("delay", func(t *testing.T) {
				response := oneTimePost(t, server, "/auth/password/login", `{"email":"missing@example.com","password":"wrong"}`)
				if response.StatusCode != http.StatusUnauthorized {
					t.Fatalf("first guess: %d", response.StatusCode)
				}
				response = oneTimePost(t, server, "/auth/password/login", `{"email":"missing@example.com","password":"wrong"}`)
				if response.StatusCode != http.StatusTooManyRequests || response.Header.Get("Retry-After") != "1" {
					t.Fatalf("delay response: %d %s", response.StatusCode, response.Header.Get("Retry-After"))
				}
			})
		})
	}
}

func advancePasswordTestClock(credentials PasswordCredentialStore, elapsed time.Duration) {
	switch store := credentials.(type) {
	case *MemoryPasswordCredentialStore:
		now := store.now().Add(elapsed)
		store.now = func() time.Time { return now }
	case *DatabaseUserStore:
		now := store.now().Add(elapsed)
		store.now = func() time.Time { return now }
	}
}

func TestHTTPPasswordCreationBoundaries(t *testing.T) {
	for _, backend := range []string{"memory", "database"} {
		t.Run(backend, func(t *testing.T) {
			config := newTestServerConfig()
			config.PasswordAuthEnabled, config.AccountManagementEnabled, config.PasswordSignupEnabled = true, true, true
			config.PasswordPolicy = tenants.PasswordPolicy{MinimumLength: 15, RequireCharacterMix: true}
			config.PasswordInvitationURL = "https://app.example/invitation"
			sender := enableTestChallengeDelivery(&config)
			var credentials PasswordCredentialStore
			if backend == "memory" {
				credentials = NewMemoryPasswordCredentialStore()
			} else {
				store, err := NewDatabaseUserStore(context.Background(), sqliteDatabaseURL(t))
				if err != nil {
					t.Fatal(err)
				}
				credentials = store
			}
			accounts := credentials.(AccountManagementStore)
			challenge, err := accounts.CreatePasswordSignup(context.Background(), config.TenantID, AccountPasswordRequest{UserEmail: "owner@example.com", Password: "  "}, time.Now().Add(time.Hour).Unix())
			if err != nil {
				t.Fatal(err)
			}
			profile, err := accounts.VerifyEmailChallenge(context.Background(), config.TenantID, challenge.Token)
			if err != nil {
				t.Fatal(err)
			}
			reset, err := accounts.StartPasswordReset(context.Background(), config.TenantID, "owner@example.com", time.Now().Add(time.Hour).Unix())
			if err != nil {
				t.Fatal(err)
			}
			invitation, err := credentials.(PasswordInvitationStore).IssuePasswordInvitation(context.Background(), config.TenantID, "owner", "invite", "invitee@example.com", time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			session, _, err := MintAppJWT(NewSystemClock(), config.TenantID, profile.UserID, profile.UserEmail, profile.DisplayName, "", profile.Roles, config.AppJWTIssuer, config.AppJWTSigningKey, config.SessionTTL)
			if err != nil {
				t.Fatal(err)
			}
			router := gin.New()
			MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, credentials, newTestPasswordResetDispatcher(t), sender, nil)
			server := httptest.NewTLSServer(router)
			defer server.Close()
			post := func(path, body string, wantStatus int) {
				t.Helper()
				request, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.AddCookie(&http.Cookie{Name: config.SessionCookieName, Value: session})
				response, err := server.Client().Do(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != wantStatus {
					t.Fatalf("%s status=%d want=%d", path, response.StatusCode, wantStatus)
				}
				if wantStatus == http.StatusBadRequest {
					var payload map[string]string
					if err := json.NewDecoder(response.Body).Decode(&payload); err != nil || payload["error"] != "invalid_json" || len(response.Cookies()) != 0 {
						t.Fatalf("%s did not reject unsupported JSON: %v %v", path, payload, err)
					}
				}
				if wantStatus == http.StatusUnprocessableEntity {
					var payload struct {
						Error   string                 `json:"error"`
						Message string                 `json:"message"`
						Details tenants.PasswordPolicy `json:"details"`
					}
					if err := json.NewDecoder(response.Body).Decode(&payload); err != nil || payload.Error != errorPasswordPolicyViolation || payload.Message == "" || payload.Details != config.PasswordPolicy {
						t.Fatalf("%s did not return the policy violation: %+v %v", path, payload, err)
					}
				}
			}
			creationRequests := func(password string) []struct{ path, body string } {
				return []struct{ path, body string }{
					{"/auth/password/signup", fmt.Sprintf(`{"email":"new@example.com","password":%q}`, password)},
					{"/auth/password/reset/complete", fmt.Sprintf(`{"token":%q,"password":%q}`, reset.Token, password)},
					{"/auth/password/invitation-acceptances", fmt.Sprintf(`{"token":%q,"password":%q}`, invitation.Token, password)},
					{"/auth/account/password/change", fmt.Sprintf(`{"current_password":"  ","new_password":%q}`, password)},
					{"/auth/account/password/link/start", fmt.Sprintf(`{"email":"link@example.com","password":%q}`, password)},
				}
			}
			for _, request := range creationRequests("ab") {
				post(request.path, strings.TrimSuffix(request.body, "}")+`,"password_policy":{}}`, http.StatusBadRequest)
			}
			post("/auth/password/login", `{"email":"owner@example.com","password":"  ","password_policy":{}}`, http.StatusBadRequest)
			post("/auth/password/login", `{"email":"owner@example.com","password":"  "}`, http.StatusOK)
			for _, password := range []string{"Aa0!", strings.Repeat("界", 15)} {
				for _, request := range creationRequests(password) {
					post(request.path, request.body, http.StatusUnprocessableEntity)
				}
			}
			exactMinimum := strings.Repeat("界", 11) + "Éé٣！"
			long := strings.Repeat("界", 30) + "Aa1!"
			post("/auth/password/signup", fmt.Sprintf(`{"email":"new@example.com","password":%q}`, exactMinimum), http.StatusAccepted)
			post("/auth/password/invitation-acceptances", fmt.Sprintf(`{"token":%q,"password":%q}`, invitation.Token, long), http.StatusOK)
			post("/auth/account/password/change", fmt.Sprintf(`{"current_password":"  ","new_password":%q}`, exactMinimum), http.StatusOK)
			post("/auth/password/reset/complete", fmt.Sprintf(`{"token":%q,"password":%q}`, reset.Token, long), http.StatusOK)
			post("/auth/account/password/link/start", fmt.Sprintf(`{"email":"link@example.com","password":%q}`, exactMinimum), http.StatusAccepted)
		})
	}
}
