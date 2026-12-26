package authkit

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/tyemirov/tauth/internal/tenants"
)

// SameSiteResolver maps tenant settings to cookie SameSite modes.
type SameSiteResolver func(allowInsecureHTTP bool) http.SameSite

// ErrTenantRegistryConfig indicates a registry could not be built from the tenant config.
var ErrTenantRegistryConfig = errors.New("tenantregistry.invalid")

const (
	errorCodeMissingSameSiteResolver = "tenantregistry.missing_same_site_resolver"
)

// NewSameSiteResolver returns a resolver that matches the default TAuth cookie policy.
func NewSameSiteResolver(enableCORS bool) SameSiteResolver {
	return func(allowInsecureHTTP bool) http.SameSite {
		if allowInsecureHTTP {
			return http.SameSiteLaxMode
		}
		if enableCORS {
			return http.SameSiteNoneMode
		}
		return http.SameSiteStrictMode
	}
}

// BuildTenantRegistry constructs a tenant registry from validated tenant config.
func BuildTenantRegistry(base ServerConfig, tenantConfig tenants.Config, sameSiteResolver SameSiteResolver) (TenantRegistry, error) {
	tenantList := tenantConfig.Tenants()
	if sameSiteResolver == nil {
		return TenantRegistry{}, fmt.Errorf("%w: %s", ErrTenantRegistryConfig, errorCodeMissingSameSiteResolver)
	}
	configs := make(map[string]ServerConfig, len(tenantList))
	for _, tenant := range tenantList {
		tenantServerConfig := base
		tenantServerConfig.TenantID = string(tenant.ID())
		tenantServerConfig.TenantOrigins = tenant.Origins()
		tenantServerConfig.GoogleWebClientID = tenant.GoogleWebClientID()
		tenantServerConfig.GoogleWebClientSecret, tenantServerConfig.GoogleWebRedirectURI = tenant.GoogleWebRedirect()
		tenantServerConfig.GoogleNativeClientID = tenant.GoogleNativeClientID()
		tenantServerConfig.NativeGoogleClients = buildNativeGoogleClientConfigs(tenant.NativeGoogleClients())
		tenantServerConfig.GitHubOAuth = tenant.GitHubOAuth()
		tenantServerConfig.AppleOAuth = AppleOAuthConfigFromSettings(tenant.AppleOAuth())
		tenantServerConfig.PasswordAuthEnabled = tenant.PasswordAuthEnabled()
		tenantServerConfig.PasswordPolicy = tenant.PasswordPolicy()
		accountManagement := tenant.AccountManagement()
		tenantServerConfig.AccountManagementEnabled = accountManagement.Enabled()
		tenantServerConfig.PasswordRecoveryEnabled = accountManagement.PasswordRecoveryEnabled()
		tenantServerConfig.PasswordSignupEnabled = accountManagement.PasswordSignupEnabled()
		tenantServerConfig.EmailDeliveryEnabled = accountManagement.EmailDelivery().Enabled()
		tenantServerConfig.AppJWTSigningKey = tenant.SigningKey()
		tenantServerConfig.CookieDomain = tenant.CookieDomain()
		tenantServerConfig.SessionCookieName = tenant.SessionCookieName()
		tenantServerConfig.RefreshCookieName = tenant.RefreshCookieName()
		tenantServerConfig.AllowedUsers = AllowedUserLookup(tenant.AllowedUsers())
		tenantServerConfig.SessionTTL = tenant.SessionTTL()
		tenantServerConfig.RefreshTTL = tenant.RefreshTTL()
		tenantServerConfig.NonceTTL = tenant.NonceTTL()
		tenantServerConfig.EmailVerificationTTL = accountManagement.EmailVerificationTTL()
		tenantServerConfig.EmailVerificationURL = accountManagement.EmailDelivery().EmailVerificationURL()
		tenantServerConfig.PasswordResetTTL = accountManagement.PasswordResetTTL()
		tenantServerConfig.PasswordResetURL = accountManagement.EmailDelivery().PasswordResetURL()
		tenantServerConfig.PasswordLinkURL = accountManagement.EmailDelivery().PasswordLinkURL()
		tenantServerConfig.PasswordInvitationURL = accountManagement.EmailDelivery().PasswordInvitationURL()
		tenantServerConfig.AllowInsecureHTTP = tenant.AllowInsecureHTTP()
		tenantServerConfig.SameSiteMode = sameSiteResolver(tenant.AllowInsecureHTTP())
		configs[tenantServerConfig.TenantID] = tenantServerConfig
	}
	defaultTenantID := ""
	if len(tenantList) > 0 {
		defaultTenantID = string(tenantList[0].ID())
	}
	return NewTenantRegistryFromMap(defaultTenantID, configs), nil
}

// AppleOAuthConfigFromSettings converts the canonical Apple settings for provider operations.
func AppleOAuthConfigFromSettings(settings tenants.AppleOAuth) AppleOAuthConfig {
	return AppleOAuthConfig{
		Enabled:               settings.Enabled(),
		SignInDisabled:        settings.Enabled() && !settings.SignInEnabled(),
		NotificationAudience:  settings.NotificationAudience(),
		ClientID:              settings.ClientID(),
		NativeClientIDs:       settings.NativeClientIDs(),
		AndroidRedirectURIs:   settings.AndroidRedirectURIs(),
		TeamID:                settings.TeamID(),
		KeyID:                 settings.KeyID(),
		PrivateKey:            settings.PrivateKey(),
		RedirectURI:           settings.RedirectURI(),
		Scopes:                settings.Scopes(),
		AuthorizationEndpoint: settings.AuthorizationEndpoint(),
		TokenEndpoint:         settings.TokenEndpoint(),
		JWKSURL:               settings.JWKSURL(),
	}
}

func buildNativeGoogleClientConfigs(clients []tenants.NativeGoogleClient) []NativeGoogleClientConfig {
	if len(clients) == 0 {
		return nil
	}
	configs := make([]NativeGoogleClientConfig, 0, len(clients))
	for _, client := range clients {
		configs = append(configs, NativeGoogleClientConfig{
			AcquisitionFlow: client.AcquisitionFlow(),
			Platform:        client.Platform(),
			ClientID:        client.ClientID(),
			RedirectURIs:    client.RedirectURIs(),
		})
	}
	return configs
}

// AllowedUserLookup normalizes an allowlist. Nil permits everyone and an empty list permits nobody.
func AllowedUserLookup(allowedUsers []string) map[string]struct{} {
	if allowedUsers == nil {
		return nil
	}
	allowedUserLookup := make(map[string]struct{}, len(allowedUsers))
	for _, allowedUserEmail := range allowedUsers {
		allowedUserLookup[normalizeUserEmail(allowedUserEmail)] = struct{}{}
	}
	return allowedUserLookup
}
