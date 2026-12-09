package tenants

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrSignInProviderNotConfigured indicates that an enabled external provider needs configuration.
	ErrSignInProviderNotConfigured = errors.New("tenant.sign_in_provider_not_configured")
	// ErrNoSignInProvider indicates that the tenant would have no available sign-in methods.
	ErrNoSignInProvider = errors.New(errorCodeMissingAuthProvider)
	// ErrOAuthSignInProviderRequired indicates that the hosted OAuth login would have no available method.
	ErrOAuthSignInProviderRequired = errors.New(errorCodeOAuthMissingBrowserAuth)
)

// SignInPolicy stores owner overrides for application sign-in methods.
// An omitted override follows the tenant's provider configuration.
type SignInPolicy struct {
	Google   *bool `json:"google,omitempty" yaml:"google,omitempty"`
	Apple    *bool `json:"apple,omitempty" yaml:"apple,omitempty"`
	Password *bool `json:"password,omitempty" yaml:"password,omitempty"`
}

// SignInMethods describes the effective methods in a tenant configuration.
type SignInMethods struct {
	Google   bool
	Apple    bool
	Password bool
	GitHub   bool
}

// SignInMethods resolves owner policy against the tenant's provider configuration.
func (tenant FileTenant) SignInMethods() SignInMethods {
	policy := tenant.SignInPolicy
	return SignInMethods{
		Google:   tenant.googleConfigured() && (policy.Google == nil || *policy.Google),
		Apple:    bool(tenant.AppleOAuth.Enabled) && (policy.Apple == nil || *policy.Apple),
		Password: passwordSignInEnabled(policy.Password, bool(tenant.PasswordAuth.Enabled)),
		GitHub:   bool(tenant.GitHubOAuth.Enabled),
	}
}

func (tenant FileTenant) googleConfigured() bool {
	return strings.TrimSpace(tenant.GoogleWebClientID) != "" || strings.TrimSpace(tenant.GoogleNativeClientID) != "" || len(tenant.GoogleNativeClients) > 0
}

func passwordSignInEnabled(override *bool, configured bool) bool {
	if override != nil {
		return *override
	}
	return configured
}

func (methods SignInMethods) validate(policy SignInPolicy, tenantID TenantID) error {
	if policy.Google != nil && *policy.Google && !methods.Google {
		return fmt.Errorf("%w: %w tenant=%s provider=google", ErrInvalidTenantConfig, ErrSignInProviderNotConfigured, tenantID)
	}
	if policy.Apple != nil && *policy.Apple && !methods.Apple {
		return fmt.Errorf("%w: %w tenant=%s provider=apple", ErrInvalidTenantConfig, ErrSignInProviderNotConfigured, tenantID)
	}
	if !methods.Google && !methods.Apple && !methods.Password && !methods.GitHub {
		return fmt.Errorf("%w: %w tenant=%s", ErrInvalidTenantConfig, ErrNoSignInProvider, tenantID)
	}
	return nil
}
