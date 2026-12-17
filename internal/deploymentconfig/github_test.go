package deploymentconfig

import (
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
)

func TestGitHubOnlyContribution(t *testing.T) {
	projection, err := ResolveContribution([]byte(githubContribution))
	if err != nil {
		t.Fatalf("GitHub-only contribution: %v", err)
	}
	config, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{projection.Tenant}})
	if err != nil {
		t.Fatal(err)
	}
	if !config.Tenants()[0].GitHubOAuth().Enabled() || config.Tenants()[0].GoogleWebClientID() != "" {
		t.Fatal("GitHub-only capability lost")
	}
}

const githubContribution = `{"owner":"sample","id":"github","kind":"tauth_tenant","desired":{"kind":"tauth_tenant","id":"github","capability":"authentication","version":1,"tenant":{"id":"github","display_name":"GitHub","origins":["https://app.example.com"],"github_oauth":{"enabled":true,"client_id":{"resource":"identity","output":"id"},"client_secret":{"resource":"identity","output":"secret"},"redirect_uri":"https://auth.example.com/auth/github/callback","scopes":["read:user","user:email"]},"jwt_signing_key":{"resource":"key","output":"secret"},"cookie":{"domain":"","session_name":"github_session","refresh_name":"github_refresh"}}},"outputs":{"github-client-id":{"value":"github-client"},"github-client-secret":{"value":"test-secret"},"jwt-signing-key":{"value":"test-signing-key"}}}`

func TestGitHubDisabledContribution(t *testing.T) {
	input := strings.Replace(githubContribution, `"github_oauth":{"enabled":true,"client_id":{"resource":"identity","output":"id"},"client_secret":{"resource":"identity","output":"secret"},"redirect_uri":"https://auth.example.com/auth/github/callback","scopes":["read:user","user:email"]}`, `"github_oauth":{"enabled":false},"password_auth":{"enabled":true}`, 1)
	input = strings.Replace(input, `"github-client-id":{"value":"github-client"},"github-client-secret":{"value":"test-secret"},`, "", 1)
	if _, err := ResolveContribution([]byte(input)); err != nil {
		t.Fatalf("disabled GitHub provider required credentials: %v", err)
	}
}

func TestGitHubRepositoryCredentialContribution(t *testing.T) {
	input := strings.Replace(githubContribution, `"scopes":["read:user","user:email"]`, `"scopes":["read:user","repo","user:email"],"credential_key":{"resource":"identity","output":"vault"}`, 1)
	input = strings.Replace(input, `"jwt-signing-key":{"value":"test-signing-key"}`, `"github-credential-key":{"value":"01234567890123456789012345678901"},"jwt-signing-key":{"value":"test-signing-key"}`, 1)
	projection, err := ResolveContribution([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	config, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{projection.Tenant}})
	if err != nil {
		t.Fatal(err)
	}
	if config.Tenants()[0].GitHubOAuth().CredentialKey() != "01234567890123456789012345678901" {
		t.Fatal("credential encryption key was not resolved")
	}
}
