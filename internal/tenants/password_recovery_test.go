package tenants

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestPasswordRecoveryDelivery(t *testing.T) {
	const origin = "https://app.example"
	const resetURL = origin + "/login?flow=reset"
	const invitationURL = origin + "/login?flow=invitation"
	for _, test := range []struct {
		name                              string
		reset, invitation                 string
		disabled, missingKey, httpOrigins bool
		wantError                         string
	}{
		{name: "reset only", reset: resetURL},
		{name: "combined", reset: resetURL, invitation: invitationURL},
		{name: "invitation only", disabled: true, invitation: invitationURL},
		{name: "saved reset", disabled: true, reset: resetURL},
		{name: "saved reset with invitations", disabled: true, reset: resetURL, invitation: invitationURL},
		{name: "missing key", missingKey: true, reset: resetURL, wantError: errorCodeInvalidEmailDelivery},
		{name: "missing reset URL", wantError: errorCodeInvalidPasswordResetURL},
		{name: "invitation cannot replace reset", invitation: invitationURL, wantError: errorCodeInvalidPasswordResetURL},
		{name: "other tenant", reset: "https://other.example/login", wantError: errorCodeInvalidPasswordResetURL},
		{name: "other port", reset: origin + ":8443/login", wantError: errorCodeInvalidPasswordResetURL},
		{name: "fragment", reset: resetURL + "#token", wantError: errorCodeInvalidPasswordResetURL},
		{name: "empty fragment", reset: resetURL + "#", wantError: errorCodeInvalidPasswordResetURL},
		{name: "userinfo", reset: "https://user@app.example/login", wantError: errorCodeInvalidPasswordResetURL},
		{name: "insecure remote", reset: "http://app.example/login", httpOrigins: true, wantError: errorCodeInvalidPasswordResetURL},
		{name: "plaintext loopback", reset: "http://localhost:3000/login", httpOrigins: true, wantError: errorCodeInvalidPasswordResetURL},
		{name: "loopback", reset: "https://localhost:3000/login"},
		{name: "unlisted loopback", reset: "https://localhost:3001/login", wantError: errorCodeInvalidPasswordResetURL},
		{name: "invalid invitation", reset: resetURL, invitation: "https://other.example/invite", wantError: "tenant.invalid_password_invitation_url"},
	} {
		t.Run(test.name, func(t *testing.T) {
			tenant := buildTestTenant("demo", []string{origin, "https://localhost:3000"}, "", "app_session", "app_refresh", "demo-key")
			tenant.PasswordAuth.Enabled = true
			if test.httpOrigins {
				tenant.TenantOrigins = []string{"http://app.example", "http://localhost:3000"}
			}
			if !test.disabled {
				if err := json.Unmarshal([]byte(`{"password_recovery_enabled":true}`), &tenant.AccountManagement); err != nil {
					t.Fatal(err)
				}
			}
			delivery := &tenant.AccountManagement.EmailDelivery
			if !test.missingKey {
				delivery.APIKey = "fixture"
			}
			delivery.PasswordResetURL, delivery.PasswordInvitationURL = test.reset, test.invitation
			config, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{tenant}})
			if test.wantError != "" {
				if !errors.Is(err, ErrInvalidTenantConfig) || !containsStableCode(err, test.wantError) {
					t.Fatalf("want %s, got %v", test.wantError, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			loaded, ok := config.TenantByID("demo")
			settings := loaded.AccountManagement()
			if !ok || settings.Enabled() || settings.PasswordSignupEnabled() || settings.PasswordRecoveryEnabled() != !test.disabled {
				t.Fatal("unexpected account management permissions")
			}
			mail := settings.EmailDelivery()
			if !mail.Enabled() || mail.PasswordResetURL() != test.reset || mail.PasswordInvitationURL() != test.invitation || mail.PasswordLinkURL() != "" || mail.EmailVerificationURL() != "" {
				t.Fatal("unexpected challenge delivery settings")
			}
		})
	}
}

func TestPasswordRecoverySavedDelivery(t *testing.T) {
	tenant := buildTestTenant("demo", []string{"https://app.example"}, "", "app_session", "app_refresh", "demo-key")
	tenant.PasswordAuth.Enabled = true
	tenant.AccountManagement.EmailDelivery = FileEmailDelivery{
		APIKey: "fixture", EmailVerificationURL: "https://ui.example/verify",
		PasswordResetURL: "https://ui.example/reset", PasswordLinkURL: "https://ui.example/link",
	}
	for _, managed := range []yamlBool{true, false} {
		tenant.AccountManagement.Enabled = managed
		config, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{tenant}})
		if err != nil {
			t.Fatal(err)
		}
		loaded, ok := config.TenantByID("demo")
		if !ok || loaded.AccountManagement().PasswordRecoveryEnabled() != bool(managed) {
			t.Fatalf("unexpected recovery access with account management %v", managed)
		}
	}
	tenant.AccountManagement.PasswordRecoveryEnabled = true
	_, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{tenant}})
	if !errors.Is(err, ErrInvalidTenantConfig) || !containsStableCode(err, errorCodeInvalidPasswordResetURL) {
		t.Fatalf("saved reset URL outside tenant origins must not activate: %v", err)
	}
}
