package authkit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	restrictedEmail    = "removed@example.com"
	restrictedPassword = "correct horse battery staple"
)

// restrictedTenant serves the authentication routes of one tenant whose allowed users can change.
type restrictedTenant struct {
	router   *gin.Engine
	config   ServerConfig
	accounts AccountManagementStore
	sender   *recordingEmailChallengeSender
}

func newRestrictedTenant(t *testing.T, storage string) *restrictedTenant {
	t.Helper()
	gin.SetMode(gin.TestMode)
	config := newTestServerConfig()
	config.PasswordAuthEnabled, config.AccountManagementEnabled, config.PasswordSignupEnabled = true, true, true
	config.AllowedUsers = map[string]struct{}{restrictedEmail: {}}
	tenant := &restrictedTenant{router: gin.New(), config: config}
	tenant.sender = enableTestChallengeDelivery(&tenant.config)
	var users UserStore
	var credentials PasswordCredentialStore
	if storage == "memory" {
		memory := NewMemoryPasswordCredentialStore()
		users, credentials, tenant.accounts = newTestUserStore(), memory, memory
	} else {
		database, err := NewDatabaseUserStore(context.Background(), sqliteDatabaseURL(t))
		if err != nil {
			t.Fatal(err)
		}
		users, credentials, tenant.accounts = database, database, database
	}
	passwordHash, err := HashPassword(restrictedPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := credentials.UpsertPasswordCredential(context.Background(), config.TenantID, PasswordCredentialSeed{UserEmail: restrictedEmail, DisplayName: "Member", PasswordHash: passwordHash}); err != nil {
		t.Fatal(err)
	}
	MountAuthRoutesWithPassword(tenant.router, singleTenantRegistry(tenant.config), users, NewMemoryRefreshTokenStore(), nil, credentials, newTestPasswordResetDispatcher(t), tenant.sender, nil)
	return tenant
}

// allow replaces the listed emails. The registry shares the map with the fixture.
func (tenant *restrictedTenant) allow(emails ...string) {
	clear(tenant.config.AllowedUsers)
	for _, email := range emails {
		tenant.config.AllowedUsers[email] = struct{}{}
	}
}

func (tenant *restrictedTenant) send(method, path, body string, cookies map[string]*http.Cookie, names ...string) *http.Response {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	addCookies(request, cookies, names...)
	recorder := httptest.NewRecorder()
	tenant.router.ServeHTTP(recorder, request)
	return recorder.Result()
}

func (tenant *restrictedTenant) login(t *testing.T, email string) map[string]*http.Cookie {
	t.Helper()
	response := tenant.send(http.MethodPost, "/auth/password/login", `{"email":"`+email+`","password":"`+restrictedPassword+`"}`, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", response.StatusCode)
	}
	return collectCookies(response.Cookies())
}

func TestExistingSessionRequiresAllowedUser(t *testing.T) {
	session, refresh := newTestServerConfig().SessionCookieName, newTestServerConfig().RefreshCookieName
	for _, storage := range []string{"memory", "database"} {
		for _, test := range []struct {
			name, method, path, body string
			cookie                   string
			allowed, refused         int
			clears                   bool
		}{
			{"refresh", http.MethodPost, "/auth/refresh", "", refresh, http.StatusNoContent, http.StatusUnauthorized, true},
			{"session from session cookie", http.MethodGet, "/auth/session", "", session, http.StatusOK, http.StatusNoContent, true},
			{"session from refresh cookie", http.MethodGet, "/auth/session", "", refresh, http.StatusOK, http.StatusNoContent, true},
			{"profile", http.MethodGet, "/me", "", session, http.StatusOK, http.StatusForbidden, true},
			{"sign-in methods", http.MethodGet, accountProfilePath, "", session, http.StatusOK, http.StatusForbidden, false},
			{"display name", http.MethodPatch, accountProfilePath, `{"display_name":"Renamed"}`, session, http.StatusOK, http.StatusForbidden, false},
			{"password change", http.MethodPost, "/auth/account/password/change", `{"current_password":"` + restrictedPassword + `","new_password":"another correct horse battery"}`, session, http.StatusOK, http.StatusForbidden, false},
			{"disable own account", http.MethodPost, "/auth/account/disable", "", session, http.StatusNoContent, http.StatusNoContent, true},
		} {
			for _, listed := range []bool{true, false} {
				name, status := storage+"/"+test.name+"/listed", test.allowed
				if !listed {
					name, status = storage+"/"+test.name+"/removed", test.refused
				}
				t.Run(name, func(t *testing.T) {
					tenant := newRestrictedTenant(t, storage)
					cookies := tenant.login(t, restrictedEmail)
					if !listed {
						tenant.allow("other@example.com")
					}
					response := tenant.send(test.method, test.path, test.body, cookies, test.cookie)
					if response.StatusCode != status {
						t.Fatalf("status = %d, want %d", response.StatusCode, status)
					}
					if listed {
						return
					}
					if status == http.StatusForbidden {
						assertJSONErrorResponse(t, response, http.StatusForbidden, errorUserNotAllowed)
					}
					cleared := collectCookies(response.Cookies())
					for _, cookie := range cleared {
						if cookie.MaxAge >= 0 {
							t.Fatalf("a removed user received credential %s", cookie.Name)
						}
					}
					if (len(cleared) == 2) != test.clears {
						t.Fatalf("cleared cookies = %d", len(cleared))
					}
				})
			}
		}
	}
}

func TestExistingSessionResumesForRestoredUser(t *testing.T) {
	tenant := newRestrictedTenant(t, "database")
	cookies := tenant.login(t, restrictedEmail)
	refresh := func() int {
		return tenant.send(http.MethodPost, "/auth/refresh", "", cookies, tenant.config.RefreshCookieName).StatusCode
	}
	tenant.allow()
	if status := refresh(); status != http.StatusUnauthorized {
		t.Fatalf("empty list: status = %d", status)
	}
	tenant.allow(restrictedEmail)
	if status := refresh(); status != http.StatusNoContent {
		t.Fatalf("restored user: status = %d", status)
	}
}

// A linked password can have a different email from the account. Sign-in accepts a listed password email,
// so the session that it creates must stay usable.
func TestExistingSessionAcceptsListedPasswordEmail(t *testing.T) {
	const linkedEmail = "linked@example.com"
	for _, storage := range []string{"memory", "database"} {
		t.Run(storage, func(t *testing.T) {
			tenant := newRestrictedTenant(t, storage)
			account, err := tenant.accounts.UpsertProviderAccount(context.Background(), tenant.config.TenantID, AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "google-member", UserEmail: "google@example.com", DisplayName: "Member"})
			if err != nil {
				t.Fatal(err)
			}
			challenge, err := tenant.accounts.CreatePasswordLink(context.Background(), tenant.config.TenantID, account.AccountID, AccountPasswordRequest{UserEmail: linkedEmail, Password: restrictedPassword}, time.Now().Add(time.Hour).Unix())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tenant.accounts.VerifyPasswordLink(context.Background(), tenant.config.TenantID, account.AccountID, challenge.Token); err != nil {
				t.Fatal(err)
			}
			tenant.allow(linkedEmail)
			cookies := tenant.login(t, linkedEmail)
			if status := tenant.send(http.MethodGet, "/auth/session", "", cookies, tenant.config.SessionCookieName).StatusCode; status != http.StatusOK {
				t.Fatalf("listed password email: status = %d", status)
			}
			tenant.allow(restrictedEmail)
			if status := tenant.send(http.MethodGet, "/auth/session", "", cookies, tenant.config.SessionCookieName).StatusCode; status != http.StatusNoContent {
				t.Fatalf("removed password email: status = %d", status)
			}
		})
	}
}

func TestEmailVerificationRequiresAllowedUser(t *testing.T) {
	const signupEmail = "new@example.com"
	tenant := newRestrictedTenant(t, "database")
	tenant.allow(signupEmail)
	signup := tenant.send(http.MethodPost, "/auth/password/signup", `{"email":"`+signupEmail+`","password":"`+restrictedPassword+`"}`, nil)
	if signup.StatusCode != http.StatusAccepted {
		t.Fatalf("signup status = %d", signup.StatusCode)
	}
	requests := tenant.sender.Snapshot()
	token := challengeTokenFromDeliveryURL(t, requests[len(requests)-1], EmailChallengeKindVerification)
	tenant.allow(restrictedEmail)
	response := tenant.send(http.MethodPost, "/auth/password/verify-email", `{"token":"`+token+`"}`, nil)
	assertJSONErrorResponse(t, response, http.StatusForbidden, errorUserNotAllowed)
	if len(response.Cookies()) != 0 {
		t.Fatal("a removed user received a session")
	}
}

func TestAndroidAppleExchangeRequiresAllowedUser(t *testing.T) {
	fixture := newAndroidAppleFixture(t)
	code := fixture.authorizationCode(t)
	fixture.configure(func(config *ServerConfig) { config.AllowedUsers = map[string]struct{}{"other@example.com": {}} })
	fixture.expectExchange(t, androidExchange(code), http.StatusForbidden, errorUserNotAllowed)
}
