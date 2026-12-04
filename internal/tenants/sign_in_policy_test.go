package tenants

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSignInPolicySelectsRuntimeMethods(t *testing.T) {
	file := buildTestTenant("demo", []string{"https://demo.example.com"}, "", "demo_session", "demo_refresh", "demo-key")
	file.GoogleNativeClientID = "demo-native.apps.googleusercontent.com"
	file.AppleOAuth = FileAppleOAuth{
		Enabled: true, ClientID: "com.example.web", NativeClientIDs: []string{"com.example.ios"},
		TeamID: "TEAMID1234", KeyID: "KEYID12345", PrivateKey: generateTestApplePrivateKeyPEM(t),
		RedirectURI: "https://tauth.example.com/auth/apple/callback",
	}
	if err := json.Unmarshal([]byte(`{"sign_in_policy":{"google":false,"apple":false,"password":true}}`), &file); err != nil {
		t.Fatal(err)
	}
	config, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
	if err != nil {
		t.Fatal(err)
	}
	demo, _ := config.TenantByID("demo")
	if !demo.PasswordAuthEnabled() || demo.GoogleWebClientID() != "" || demo.GoogleNativeClientID() != "" || len(demo.NativeGoogleClients()) != 0 {
		t.Fatal("resolved sign-in methods must follow the owner's policy")
	}
	if apple := demo.AppleOAuth(); !apple.Enabled() || apple.SignInEnabled() || apple.PrivateKey() != strings.TrimSpace(file.AppleOAuth.PrivateKey) {
		t.Fatal("Apple settings must remain available for provider lifecycle operations")
	}
	if err := json.Unmarshal([]byte(`{"sign_in_policy":{"google":true,"apple":true,"password":false}}`), &file); err != nil {
		t.Fatal(err)
	}
	config, err = LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
	if err != nil {
		t.Fatal(err)
	}
	demo, _ = config.TenantByID("demo")
	if demo.GoogleWebClientID() != file.GoogleWebClientID || demo.GoogleNativeClientID() != file.GoogleNativeClientID || !demo.AppleOAuth().SignInEnabled() || demo.PasswordAuthEnabled() {
		t.Fatal("re-enabling Google must use the existing web and native client configuration")
	}
}

func TestSignInPolicyRejectsUnavailableMethods(t *testing.T) {
	for _, scenario := range []struct {
		name, options, errorCode string
	}{
		{"last configured method disabled", `{"sign_in_policy":{"google":false}}`, "tenant.missing_auth_provider"},
		{"unconfigured Apple enabled", `{"sign_in_policy":{"apple":true}}`, "tenant.sign_in_provider_not_configured"},
		{"unconfigured Google enabled", `{"google_web_client_id":"","sign_in_policy":{"google":true,"password":true}}`, "tenant.sign_in_provider_not_configured"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			file := buildTestTenant("demo", []string{"https://demo.example.com"}, "", "demo_session", "demo_refresh", "demo-key")
			if err := json.Unmarshal([]byte(scenario.options), &file); err != nil {
				t.Fatal(err)
			}
			_, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
			if !errors.Is(err, ErrInvalidTenantConfig) || !containsStableCode(err, scenario.errorCode) {
				t.Fatalf("expected %s, got %v", scenario.errorCode, err)
			}
		})
	}
}

func TestSignInPolicyPreservesAudienceOwnership(t *testing.T) {
	alpha := buildTestTenant("alpha", []string{"https://alpha.example.com"}, "", "alpha_session", "alpha_refresh", "alpha-key")
	beta := buildTestTenant("beta", []string{"https://beta.example.com"}, "", "beta_session", "beta_refresh", "beta-key")
	alpha.GoogleNativeClientID = "native.apps.googleusercontent.com"
	beta.GoogleNativeClientID = alpha.GoogleNativeClientID
	off, on := false, true
	alpha.SignInPolicy = SignInPolicy{Google: &off, Password: &on}
	_, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{alpha, beta}})
	if !containsStableCode(err, errorCodeDuplicateNativeGoogleID) {
		t.Fatalf("configured native audiences must remain exclusive while disabled, got %v", err)
	}
}

func TestSignInPolicyRequiresHostedOAuthMethod(t *testing.T) {
	file := validOAuthTenantForTest()
	file.GoogleNativeClientID = "native.apps.googleusercontent.com"
	off := false
	file.SignInPolicy = SignInPolicy{Password: &off}
	file.GoogleWebClientID = ""
	_, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
	if !errors.Is(err, ErrOAuthSignInProviderRequired) {
		t.Fatalf("expected a hosted OAuth sign-in requirement, got %v", err)
	}
}
