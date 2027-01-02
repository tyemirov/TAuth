package deploymentconfig

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
)

type fixtureObject = map[string]any

// browserContribution returns the complete browser fixture as the selected tenant kind.
func browserContribution(t *testing.T, kind string) fixtureObject {
	t.Helper()
	payload, err := os.ReadFile("../../tests/fixtures/provisioning/browser-demo.json")
	if err != nil {
		t.Fatal(err)
	}
	var contribution fixtureObject
	if err := json.Unmarshal(payload, &contribution); err != nil {
		t.Fatal(err)
	}
	contribution["kind"] = kind
	contribution["desired"].(fixtureObject)["kind"] = kind
	if kind == resourceKindGitHubTenant {
		fixtureTenant(contribution)["github_oauth"] = fixtureObject{
			"enabled":       true,
			"client_id":     fixtureObject{"resource": "private", "output": "github-client-id"},
			"client_secret": fixtureObject{"resource": "private", "output": "github-client-secret"},
			"redirect_uri":  "https://auth.example.invalid/auth/github/callback",
			"scopes":        []string{"read:user", "user:email"},
		}
		outputs := contribution["outputs"].(fixtureObject)
		outputs["github-client-id"] = fixtureObject{"value": "fixture-github-client"}
		outputs["github-client-secret"] = fixtureObject{"value": "fixture-github-secret"}
	}
	return contribution
}

func fixtureTenant(contribution fixtureObject) fixtureObject {
	return contribution["desired"].(fixtureObject)["tenant"].(fixtureObject)
}

func resolveFixture(t *testing.T, contribution fixtureObject) (ProvisioningConfiguration, error) {
	t.Helper()
	payload, err := json.Marshal(contribution)
	if err != nil {
		t.Fatal(err)
	}
	return ResolveContribution(payload)
}

func TestContributionRejections(t *testing.T) {
	accountSettings := func(settings fixtureObject) func(fixtureObject) {
		return func(contribution fixtureObject) { fixtureTenant(contribution)["account_management"] = settings }
	}
	withoutOutput := func(name string) func(fixtureObject) {
		return func(contribution fixtureObject) { delete(contribution["outputs"].(fixtureObject), name) }
	}
	for _, test := range []struct {
		name, kind string
		change     func(fixtureObject)
		expected   []string
	}{
		{"unknown envelope field", resourceKindTenant, func(contribution fixtureObject) { contribution["unknown"] = true }, []string{`unknown field "unknown"`}},
		{"unknown tenant field", resourceKindTenant, func(contribution fixtureObject) { fixtureTenant(contribution)["unknown"] = true }, []string{errInvalidRequest.Error(), `unknown field "unknown"`}},
		{"unsupported kind", resourceKindTenant, func(contribution fixtureObject) { contribution["kind"] = "tauth_authorization_server" }, []string{errInvalidRequest.Error()}},
		{"missing Google output", resourceKindTenant, withoutOutput(googleWebClientOutput), []string{errInvalidOutput.Error(), googleWebClientOutput}},
		{"missing signing key output", resourceKindTenant, withoutOutput(jwtSigningKeyOutput), []string{errInvalidOutput.Error(), jwtSigningKeyOutput}},
		{"signup without account management", resourceKindTenant, accountSettings(fixtureObject{"enabled": false, "password_signup": fixtureObject{"enabled": true}}), []string{"tenant.account_management_disabled"}},
		{"invalid verification lifetime", resourceKindTenant, accountSettings(fixtureObject{"enabled": false, "email_verification_ttl": "invalid"}), []string{"tenant.invalid_email_verification_ttl"}},
		{"invalid reset lifetime", resourceKindTenant, accountSettings(fixtureObject{"enabled": false, "password_reset_ttl": "0s"}), []string{"tenant.invalid_password_reset_ttl"}},
		{"GitHub kind without GitHub login", resourceKindGitHubTenant, func(contribution fixtureObject) { delete(fixtureTenant(contribution), "github_oauth") }, []string{errInvalidRequest.Error()}},
		{"GitHub kind with disabled GitHub login", resourceKindGitHubTenant, func(contribution fixtureObject) {
			fixtureTenant(contribution)["github_oauth"] = fixtureObject{"enabled": false}
		}, []string{errInvalidRequest.Error()}},
		{"GitHub envelope with another desired kind", resourceKindGitHubTenant, func(contribution fixtureObject) {
			contribution["desired"].(fixtureObject)["kind"] = resourceKindTenant
		}, []string{errInvalidRequest.Error()}},
		{"GitHub desired kind with another envelope", resourceKindGitHubTenant, func(contribution fixtureObject) { contribution["kind"] = resourceKindTenant }, []string{errInvalidRequest.Error()}},
		{"missing GitHub client output", resourceKindGitHubTenant, withoutOutput("github-client-id"), []string{errInvalidOutput.Error(), "github-client-id"}},
		{"missing GitHub secret output", resourceKindGitHubTenant, withoutOutput("github-client-secret"), []string{errInvalidOutput.Error(), "github-client-secret"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			contribution := browserContribution(t, test.kind)
			test.change(contribution)
			_, err := resolveFixture(t, contribution)
			if err == nil {
				t.Fatal("invalid contribution was accepted")
			}
			for _, expected := range test.expected {
				if !strings.Contains(err.Error(), expected) {
					t.Fatalf("expected %q, got %v", expected, err)
				}
			}
			for name, output := range contribution["outputs"].(fixtureObject) {
				if strings.Contains(err.Error(), output.(fixtureObject)["value"].(string)) {
					t.Fatalf("diagnostics include the value of output %s", name)
				}
			}
		})
	}
}

func TestContributionDisabledAccountManagement(t *testing.T) {
	contribution := browserContribution(t, resourceKindTenant)
	fixtureTenant(contribution)["account_management"] = fixtureObject{
		"enabled": false, "password_signup": fixtureObject{"enabled": false}, "email_verification_ttl": "40m", "password_reset_ttl": "20m",
	}
	if _, err := resolveFixture(t, contribution); err != nil {
		t.Fatalf("disabled account management: %v", err)
	}
}

func TestContributionOptionalAppleNotifications(t *testing.T) {
	const audienceField = "notification_audience"
	const configuredAudience = "com.example.browserdemo.primary"
	for _, resourceKind := range []string{resourceKindTenant, resourceKindGitHubTenant} {
		t.Run(resourceKind, func(t *testing.T) {
			for _, scenario := range []struct {
				name             string
				appleSettings    fixtureObject
				expectedAudience string
				expectedError    string
			}{
				{name: "omitted", appleSettings: fixtureObject{}},
				{name: "empty", appleSettings: fixtureObject{audienceField: ""}},
				{name: "whitespace", appleSettings: fixtureObject{audienceField: "  "}},
				{name: "malformed", appleSettings: fixtureObject{audienceField: "https://apple.example.test"}, expectedError: "tenant.invalid_apple_notification_audience"},
				{name: "invalid separator", appleSettings: fixtureObject{audienceField: "com..example"}, expectedError: "tenant.invalid_apple_notification_audience"},
				{name: "inner whitespace", appleSettings: fixtureObject{audienceField: "com.example app"}, expectedError: "tenant.invalid_apple_notification_audience"},
				{name: "configured", appleSettings: fixtureObject{audienceField: configuredAudience}, expectedAudience: configuredAudience},
				{name: "unknown field", appleSettings: fixtureObject{"unexpected_notification_setting": true}, expectedError: `unknown field "unexpected_notification_setting"`},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					projection, err := resolveFixture(t, appleContribution(t, resourceKind, scenario.appleSettings))
					if scenario.expectedError != "" {
						if err == nil || !strings.Contains(err.Error(), scenario.expectedError) {
							t.Fatalf("expected %q, got %v", scenario.expectedError, err)
						}
						return
					}
					if err != nil {
						t.Fatalf("resolve contribution: %v", err)
					}
					configuration, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{projection.Tenant}})
					if err != nil {
						t.Fatal(err)
					}
					apple := configuration.Tenants()[0].AppleOAuth()
					if !apple.Enabled() || apple.ClientID() != "com.example.browser-demo.web" {
						t.Fatal("notification settings changed Apple login configuration")
					}
					if actual := apple.NotificationAudience(); actual != scenario.expectedAudience {
						t.Fatalf("notification audience = %q, want %q", actual, scenario.expectedAudience)
					}
				})
			}
		})
	}
}

func TestContributionAndroidAppleRedirectURIs(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		settings fixtureObject
		expected []string
	}{
		{"omitted", fixtureObject{}, nil},
		{"configured", fixtureObject{"android_redirect_uris": []string{"com.example.android:/apple"}}, []string{"com.example.android:/apple"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			projection, err := resolveFixture(t, appleContribution(t, resourceKindTenant, scenario.settings))
			if err != nil {
				t.Fatal(err)
			}
			if actual := projection.Tenant.AppleOAuth.AndroidRedirectURIs; !slices.Equal(actual, scenario.expected) {
				t.Fatalf("Android redirect URIs = %v, want %v", actual, scenario.expected)
			}
		})
	}
}

// appleContribution replaces the optional Apple settings and removes native clients.
func appleContribution(t *testing.T, kind string, appleSettings fixtureObject) fixtureObject {
	t.Helper()
	contribution := browserContribution(t, kind)
	tenant := fixtureTenant(contribution)
	apple := tenant["apple_oauth"].(fixtureObject)
	delete(apple, "native_client_ids")
	delete(apple, "android_redirect_uris")
	delete(tenant, "google_native_clients")
	for name, value := range appleSettings {
		apple[name] = value
	}
	return contribution
}

func TestContributionLoopbackOriginsPermitHTTP(t *testing.T) {
	const httpOrigin = "http://localhost:4179"
	accountURLs := []string{"email_verification_url", "password_reset_url", "password_link_url"}
	for _, test := range []struct {
		name     string
		origins  []string
		expected string
	}{
		{"localhost", []string{httpOrigin}, ""},
		{"all loopback hosts", []string{httpOrigin, "http://127.0.0.1:4179", "http://[::1]:4179"}, ""},
		{"public origin", []string{"https://ui.example.invalid"}, "https required"},
		{"mixed origins", []string{httpOrigin, "https://ui.example.invalid"}, "https required"},
		{"no origins", []string{}, "tenant.missing_origins"},
		{"malformed origin", []string{"http://local host"}, "tenant.invalid_origin"},
	} {
		t.Run(test.name, func(t *testing.T) {
			contribution := browserContribution(t, resourceKindTenant)
			tenant := fixtureTenant(contribution)
			tenant["origins"] = test.origins
			tenant["cookie"].(fixtureObject)["domain"] = ""
			delivery := tenant["account_management"].(fixtureObject)["email_delivery"].(fixtureObject)
			for _, field := range accountURLs {
				delivery[field] = httpOrigin + "/account"
			}
			projection, err := resolveFixture(t, contribution)
			if test.expected != "" {
				if err == nil || !strings.Contains(err.Error(), test.expected) {
					t.Fatalf("contribution error = %v, want %q", err, test.expected)
				}
				return
			}
			if err != nil || !bool(projection.Tenant.AllowInsecureHTTP) {
				t.Fatalf("loopback contribution: allow_insecure_http=%v, error=%v", projection.Tenant.AllowInsecureHTTP, err)
			}
		})
	}
	projection, err := resolveFixture(t, browserContribution(t, resourceKindTenant))
	if err != nil || bool(projection.Tenant.AllowInsecureHTTP) {
		t.Fatalf("public contribution: allow_insecure_http=%v, error=%v", projection.Tenant.AllowInsecureHTTP, err)
	}
}
