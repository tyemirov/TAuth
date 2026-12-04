package authkit

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

func TestSignInPolicyEnforcesApplicationRoutes(t *testing.T) {
	base := newTestServerConfig()
	file := tenants.FileTenant{
		ID: base.TenantID, TenantOrigins: []string{"https://app.example"},
		GoogleWebClientID: base.GoogleWebClientID, GoogleNativeClientID: base.GoogleNativeClientID,
		JWTSigningKey: string(base.AppJWTSigningKey), SessionCookieName: base.SessionCookieName,
		RefreshCookieName: base.RefreshCookieName, SessionTTL: "1m", RefreshTTL: "15m",
		AppleOAuth: tenants.FileAppleOAuth{
			Enabled: true, ClientID: "com.example.web", NativeClientIDs: []string{"com.example.ios"},
			TeamID: "TEAMID1234", KeyID: "KEYID12345", PrivateKey: generateTestAppleClientPrivateKeyPEM(t),
			RedirectURI: "https://tauth.example.com/auth/apple/callback",
		},
		PasswordAuth: tenants.FilePasswordAuth{Enabled: true},
		AccountManagement: tenants.FileAccountManagement{
			Enabled: true, PasswordSignup: tenants.FilePasswordSignup{Enabled: true},
			EmailDelivery: tenants.FileEmailDelivery{
				ServerAddress: "localhost:50051", APIKey: "fixture",
				EmailVerificationURL: "https://app.example/verify", PasswordResetURL: "https://app.example/reset",
				PasswordLinkURL: "https://app.example/link", PasswordInvitationURL: "https://app.example/invite",
				ConnectionTimeoutSeconds: 1, OperationTimeoutSeconds: 1,
			},
		},
	}
	credentials := NewMemoryPasswordCredentialStore()
	refreshTokens := NewMemoryRefreshTokenStore()
	nonces := NewMemoryNonceStore(time.Minute)
	users := newTestUserStore()
	ctx := context.Background()
	profile, err := credentials.UpsertProviderAccount(ctx, file.ID, AccountProviderIdentity{
		Provider: accountProviderGoogle, Subject: "fixture-account", UserEmail: "member@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := MintAppJWT(NewSystemClock(), file.ID, profile.UserID, profile.UserEmail, "", "", nil, base.AppJWTIssuer, base.AppJWTSigningKey, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, refresh, err := refreshTokens.Issue(ctx, file.ID, profile.UserID, time.Now().Add(time.Hour).Unix(), "")
	if err != nil {
		t.Fatal(err)
	}
	cookies := []*http.Cookie{{Name: file.SessionCookieName, Value: session}, {Name: file.RefreshCookieName, Value: refresh}}

	mount := func(policy tenants.SignInPolicy) (*gin.Engine, TenantRegistry) {
		t.Helper()
		selected := file
		selected.SignInPolicy = policy
		config, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{selected}})
		if err != nil {
			t.Fatal(err)
		}
		registry, err := BuildTenantRegistry(base, config, NewSameSiteResolver(false))
		if err != nil {
			t.Fatal(err)
		}
		router := gin.New()
		MountAuthRoutesWithPassword(router, registry, users, refreshTokens, nonces, credentials, newTestPasswordResetDispatcher(t), &recordingEmailChallengeSender{}, nil)
		return router, registry
	}
	request := func(router *gin.Engine, method, path, body string, cookies []*http.Cookie, expected int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://tauth.example.com"+path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		result := httptest.NewRecorder()
		router.ServeHTTP(result, request)
		if result.Code != expected {
			t.Fatalf("%s %s returned %d, expected %d", method, strings.SplitN(path, "?", 2)[0], result.Code, expected)
		}
		return result
	}

	enabled, _ := mount(tenants.SignInPolicy{})
	redirect := request(enabled, http.MethodGet, "/auth/apple/start", "", nil, http.StatusFound)
	destination, err := url.Parse(redirect.Header().Get("Location"))
	if err != nil || destination.Query().Get("state") == "" {
		t.Fatal("Apple sign-in did not produce state")
	}
	callback := AppleCallbackPath + "?" + url.Values{"code": {"fixture-code"}, "state": {destination.Query().Get("state")}}.Encode()

	off := false
	restricted, registry := mount(tenants.SignInPolicy{Google: &off, Apple: &off})
	sessions := NewOAuthBrowserSessions(registry, users, refreshTokens, nonces, credentials)
	methods, err := sessions.LoginMethods(file.ID)
	if err != nil || methods.GoogleClientID != "" || methods.Apple || !methods.Password {
		t.Fatalf("unexpected browser sign-in methods: %+v %v", methods, err)
	}
	if apple := registry.DefaultConfig().AppleOAuth; !apple.Enabled || apple.PrivateKey == "" {
		t.Fatal("Apple provider lifecycle settings did not survive disabling sign-in")
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/auth/google"},
		{http.MethodGet, "/auth/google/native/config"},
		{http.MethodPost, "/auth/google/native"},
		{http.MethodPost, "/auth/account/google/link"},
		{http.MethodGet, "/auth/apple/start"},
		{http.MethodGet, "/auth/apple/native/config"},
		{http.MethodPost, "/auth/apple/native"},
	} {
		request(restricted, route.method, route.path, `{}`, cookies, http.StatusNotFound)
	}
	request(restricted, http.MethodGet, callback, "", redirect.Result().Cookies(), http.StatusNotFound)
	request(restricted, http.MethodPost, "/auth/nonce", `{}`, nil, http.StatusOK)
	request(restricted, http.MethodGet, "/auth/session", "", cookies, http.StatusOK)
	request(restricted, http.MethodPost, "/auth/refresh", `{}`, cookies, http.StatusNoContent)

	restricted, _ = mount(tenants.SignInPolicy{Password: &off})
	invitation, err := credentials.IssuePasswordInvitation(ctx, file.ID, "owner", "fixture-invite", "recipient@example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/auth/password/login", "/auth/password/signup", "/auth/password/verify-email",
		"/auth/password/reset/start", "/auth/password/reset/complete", "/auth/password/invitation-previews",
		"/auth/account/password/change", "/auth/account/password/link/start", "/auth/account/password/link/verify",
	} {
		request(restricted, http.MethodPost, path, `{}`, cookies, http.StatusNotFound)
	}
	acceptanceBody := fmt.Sprintf(`{"token":%q,"password":"fixture-password"}`, invitation.Token)
	acceptancePath := "/auth/password/invitation-acceptances"
	request(restricted, http.MethodPost, acceptancePath, acceptanceBody, nil, http.StatusNotFound)
	request(enabled, http.MethodPost, acceptancePath, acceptanceBody, nil, http.StatusOK)
}
