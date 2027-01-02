package tenants

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTenantFileRejectsTheInsecureHTTPSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenants.yaml")
	if err := os.WriteFile(path, []byte("tenants:\n  - id: demo\n    allow_insecure_http: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "allow_insecure_http not found") {
		t.Fatalf("LoadConfig() = %v, want an unknown field error", err)
	}
}

func TestAccountPagesUseHTTPSOrALocalTenantOrigin(t *testing.T) {
	load := func(page func(*FileEmailDelivery)) error {
		tenant := buildTestTenant("demo", []string{"https://localhost:3000", "http://localhost:8000", "http://app.example.com"}, "", "app_session", "app_refresh", "demo-key")
		delivery := FileEmailDelivery{
			APIKey: "fixture", EmailVerificationURL: "https://localhost:3000/verify",
			PasswordResetURL: "https://localhost:3000/reset", PasswordLinkURL: "https://localhost:3000/link",
		}
		page(&delivery)
		tenant.AccountManagement = FileAccountManagement{Enabled: true, EmailDelivery: delivery}
		_, err := LoadConfigFromDocument(FileDocument{Tenants: []FileTenant{tenant}})
		return err
	}
	if err := load(func(*FileEmailDelivery) {}); err != nil {
		t.Fatalf("account pages on a local tenant origin: %v", err)
	}
	for _, field := range []struct {
		code string
		set  func(*FileEmailDelivery, string)
	}{
		{errorCodeInvalidEmailVerificationURL, func(delivery *FileEmailDelivery, page string) { delivery.EmailVerificationURL = page }},
		{errorCodeInvalidPasswordResetURL, func(delivery *FileEmailDelivery, page string) { delivery.PasswordResetURL = page }},
		{errorCodeInvalidPasswordLinkURL, func(delivery *FileEmailDelivery, page string) { delivery.PasswordLinkURL = page }},
	} {
		for _, page := range []string{"https://accounts.example.com/page", "http://localhost:8000/page"} {
			if err := load(func(delivery *FileEmailDelivery) { field.set(delivery, page) }); err != nil {
				t.Errorf("%s: %s = %v", field.code, page, err)
			}
		}
		for _, page := range []string{"http://app.example.com/page", "http://accounts.example.com/page", "http://localhost:8001/page", "https://localhost:3001/page", "https://127.0.0.1:3000/page"} {
			err := load(func(delivery *FileEmailDelivery) { field.set(delivery, page) })
			if err == nil || !containsStableCode(err, field.code) {
				t.Errorf("%s: %s = %v", field.code, page, err)
			}
		}
	}
}

func TestAppleCallbackRequiresHTTPSOnAPublicDomain(t *testing.T) {
	for _, callback := range []string{"http://localhost:3000/auth/apple/callback", "https://localhost:3000/auth/apple/callback", "https://127.0.0.1/auth/apple/callback", "http://auth.example.com/auth/apple/callback"} {
		tenant := buildTestTenant("demo", []string{"https://localhost:3000"}, "", "app_session", "app_refresh", "demo-key")
		tenant.AppleOAuth = FileAppleOAuth{Enabled: true, ClientID: "com.example.web", TeamID: "TEAMID1234", KeyID: "KEYID12345", PrivateKey: generateTestApplePrivateKeyPEM(t), RedirectURI: callback}
		_, err := LoadConfigFromDocument(FileDocument{Tenants: []FileTenant{tenant}})
		if err == nil || !containsStableCode(err, errorCodeInvalidAppleRedirectURI) {
			t.Errorf("%s = %v", callback, err)
		}
	}
}
