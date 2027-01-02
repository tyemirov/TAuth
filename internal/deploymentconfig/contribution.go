// Package deploymentconfig converts provisioning contributions into
// TAuth's native tenant configuration.
package deploymentconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tyemirov/tauth/internal/tenants"
	"gopkg.in/yaml.v3"
)

const (
	resourceKindTenant       = "tauth_tenant"
	resourceKindGitHubTenant = "tauth_github_tenant"

	googleWebClientOutput = "google-web-client-id"
	jwtSigningKeyOutput   = "jwt-signing-key"
	applePrivateKeyOutput = "apple-private-key"
)

var (
	errInvalidRequest           = errors.New("deployment_config.invalid_request")
	errInvalidOutput            = errors.New("deployment_config.invalid_output")
	errChallengeTokenDisclosure = errors.New("deployment_config.challenge_token_disclosure_forbidden: return_challenge_tokens must be false")
)

type contribution struct {
	Owner   string                    `json:"owner"`
	ID      string                    `json:"id"`
	Kind    string                    `json:"kind"`
	Desired json.RawMessage           `json:"desired"`
	Outputs map[string]resourceOutput `json:"outputs"`
}

type resourceOutput struct {
	Value      string `json:"value"`
	Digest     string `json:"digest,omitempty"`
	Visibility string `json:"visibility,omitempty"`
}

type tenantResource struct {
	Kind       string         `json:"kind"`
	ID         string         `json:"id"`
	Capability string         `json:"capability"`
	Version    int            `json:"version"`
	Tenant     tenantSettings `json:"tenant"`
}

type tenantSettings struct {
	ID                  string                     `json:"id"`
	DisplayName         string                     `json:"display_name"`
	Origins             []string                   `json:"origins"`
	AllowedUsers        allowedUsersResource       `json:"allowed_users,omitzero"`
	GoogleWebClientID   *resourceReference         `json:"google_web_client_id"`
	GoogleNativeClients []nativeClientResource     `json:"google_native_clients,omitempty"`
	GitHubOAuth         *githubOAuthResource       `json:"github_oauth,omitempty"`
	AppleOAuth          *appleOAuthResource        `json:"apple_oauth,omitempty"`
	PasswordAuth        passwordAuthResource       `json:"password_auth,omitempty"`
	AccountManagement   *accountManagementResource `json:"account_management,omitempty"`
	JWTSigningKey       resourceReference          `json:"jwt_signing_key"`
	Cookie              cookieSettings             `json:"cookie"`
	OAuth               *tenantOAuth               `json:"oauth,omitempty"`
}

// allowedUsersResource separates an omitted list, which keeps the stored restriction, from a declared value.
// A declared null permits all emails, and a declared empty list denies all logins.
type allowedUsersResource struct {
	declared bool
	emails   *[]string
}

func (resource *allowedUsersResource) UnmarshalJSON(data []byte) error {
	resource.declared = true
	return json.Unmarshal(data, &resource.emails)
}

type resourceReference struct {
	Resource string `json:"resource"`
	Output   string `json:"output"`
}

type nativeClientResource struct {
	Platform     string            `json:"platform"`
	ClientID     resourceReference `json:"client_id"`
	RedirectURIs []string          `json:"redirect_uris"`
}

type githubOAuthResource struct {
	CredentialKey *resourceReference `json:"credential_key,omitempty"`
	Enabled       bool               `json:"enabled"`
	ClientID      resourceReference  `json:"client_id"`
	ClientSecret  resourceReference  `json:"client_secret"`
	RedirectURI   string             `json:"redirect_uri"`
	Scopes        []string           `json:"scopes"`
}

type nativeGitHubOAuth struct {
	CredentialKey string   `yaml:"credential_key,omitempty"`
	Enabled       bool     `yaml:"enabled"`
	ClientID      string   `yaml:"client_id"`
	ClientSecret  string   `yaml:"client_secret"`
	RedirectURI   string   `yaml:"redirect_uri"`
	Scopes        []string `yaml:"scopes"`
}

type appleOAuthResource struct {
	ClientID             string            `json:"client_id"`
	NativeClientIDs      []string          `json:"native_client_ids,omitempty"`
	AndroidRedirectURIs  []string          `json:"android_redirect_uris,omitempty"`
	NotificationAudience string            `json:"notification_audience,omitempty"`
	TeamID               string            `json:"team_id"`
	KeyID                string            `json:"key_id"`
	PrivateKey           resourceReference `json:"private_key"`
	RedirectURI          string            `json:"redirect_uri"`
}

type passwordAuthResource struct {
	Enabled bool `json:"enabled"`
}

type accountManagementResource struct {
	ChallengeTokenDisclosure challengeTokenDisclosureConstraint `json:"return_challenge_tokens,omitempty" yaml:"-"`
	Enabled                  bool                               `json:"enabled" yaml:"enabled"`
	PasswordSignup           passwordSignup                     `json:"password_signup,omitempty" yaml:"password_signup"`
	EmailVerificationTTL     string                             `json:"email_verification_ttl" yaml:"email_verification_ttl"`
	EmailDelivery            *emailDeliveryResource             `json:"email_delivery,omitempty"`
	PasswordResetTTL         string                             `json:"password_reset_ttl" yaml:"password_reset_ttl"`
}

// challengeTokenDisclosureConstraint accepts only the disabled deployment-resource value.
// It has no native configuration or runtime representation.
type challengeTokenDisclosureConstraint struct{}

func (*challengeTokenDisclosureConstraint) UnmarshalJSON(data []byte) error {
	if !bytes.Equal(bytes.TrimSpace(data), []byte("false")) {
		return errChallengeTokenDisclosure
	}
	return nil
}

type emailDeliveryResource struct {
	APIKey                resourceReference `json:"api_key"`
	EmailVerificationURL  string            `json:"email_verification_url"`
	PasswordResetURL      string            `json:"password_reset_url"`
	PasswordLinkURL       string            `json:"password_link_url"`
	PasswordInvitationURL string            `json:"password_invitation_url,omitempty"`
}

type passwordSignup struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

type cookieSettings struct {
	Domain      string `json:"domain"`
	SessionName string `json:"session_name"`
	RefreshName string `json:"refresh_name"`
}

type tenantOAuth struct {
	Enabled                      bool                  `json:"-" yaml:"enabled"`
	AccessTokenTTL               string                `json:"access_token_ttl" yaml:"access_token_ttl"`
	RefreshTokenTTL              string                `json:"refresh_token_ttl" yaml:"refresh_token_ttl"`
	ConsentTTL                   string                `json:"consent_ttl" yaml:"consent_ttl"`
	AllowClientMetadataDocuments bool                  `json:"allow_client_metadata_documents" yaml:"allow_client_metadata_documents"`
	Resources                    []tenantOAuthResource `json:"resources" yaml:"resources"`
	Clients                      []tenantOAuthClient   `json:"clients" yaml:"clients"`
}

type tenantOAuthResource struct {
	GitHubCredentialsKey *resourceReference `json:"github_credentials_key,omitempty" yaml:"-"`
	Identifier           string             `json:"identifier" yaml:"identifier"`
	DisplayName          string             `json:"display_name" yaml:"display_name"`
	Scopes               []tenantOAuthScope `json:"scopes" yaml:"scopes"`
}

type nativeTenantOAuth struct {
	Enabled                      bool                        `yaml:"enabled"`
	AccessTokenTTL               string                      `yaml:"access_token_ttl"`
	RefreshTokenTTL              string                      `yaml:"refresh_token_ttl"`
	ConsentTTL                   string                      `yaml:"consent_ttl"`
	AllowClientMetadataDocuments bool                        `yaml:"allow_client_metadata_documents"`
	Resources                    []nativeTenantOAuthResource `yaml:"resources"`
	Clients                      []tenantOAuthClient         `yaml:"clients"`
}

type nativeTenantOAuthResource struct {
	Identifier           string             `yaml:"identifier"`
	DisplayName          string             `yaml:"display_name"`
	Scopes               []tenantOAuthScope `yaml:"scopes"`
	GitHubCredentialsKey string             `yaml:"github_credentials_key,omitempty"`
}

type tenantOAuthScope struct {
	IdentityProviders []string `json:"identity_providers,omitempty" yaml:"identity_providers,omitempty"`
	Identifier        string   `json:"identifier" yaml:"identifier"`
	DisplayName       string   `json:"display_name" yaml:"display_name"`
	Description       string   `json:"description" yaml:"description"`
}

type tenantOAuthClient struct {
	ID                string             `json:"id" yaml:"id"`
	DisplayName       string             `json:"display_name" yaml:"display_name"`
	ApplicationType   string             `json:"application_type" yaml:"application_type"`
	RedirectURIs      []string           `json:"redirect_uris" yaml:"redirect_uris"`
	LoopbackPortRange *loopbackPortRange `json:"loopback_port_range,omitempty" yaml:"loopback_port_range,omitempty"`
	Grants            []tenantOAuthGrant `json:"grants" yaml:"grants"`
}

type loopbackPortRange struct {
	Minimum int `json:"minimum" yaml:"minimum"`
	Maximum int `json:"maximum" yaml:"maximum"`
}

type tenantOAuthGrant struct {
	Resource string   `json:"resource" yaml:"resource"`
	Scopes   []string `json:"scopes" yaml:"scopes"`
}

type nativeTenant struct {
	ID                  string                   `yaml:"id"`
	DisplayName         string                   `yaml:"display_name"`
	TenantOrigins       []string                 `yaml:"tenant_origins"`
	AllowedUsers        *[]string                `yaml:"allowed_users,omitempty"`
	GoogleWebClientID   string                   `yaml:"google_web_client_id"`
	GoogleNativeClients []nativeGoogleClient     `yaml:"google_native_clients,omitempty"`
	GitHubOAuth         *nativeGitHubOAuth       `yaml:"github_oauth,omitempty"`
	AppleOAuth          *nativeAppleOAuth        `yaml:"apple_oauth,omitempty"`
	PasswordAuth        *nativePasswordAuth      `yaml:"password_auth,omitempty"`
	AccountManagement   *nativeAccountManagement `yaml:"account_management,omitempty"`
	OAuth               *nativeTenantOAuth       `yaml:"oauth,omitempty"`
	JWTSigningKey       string                   `yaml:"jwt_signing_key"`
	CookieDomain        string                   `yaml:"cookie_domain"`
	SessionCookieName   string                   `yaml:"session_cookie_name"`
	RefreshCookieName   string                   `yaml:"refresh_cookie_name"`
	SessionTTL          string                   `yaml:"session_ttl"`
	RefreshTTL          string                   `yaml:"refresh_ttl"`
	NonceTTL            string                   `yaml:"nonce_ttl"`
	AllowInsecureHTTP   bool                     `yaml:"allow_insecure_http"`

	allowedUsersDeclared bool
}

type nativeGoogleClient struct {
	Platform     string   `yaml:"platform"`
	ClientID     string   `yaml:"client_id"`
	RedirectURIs []string `yaml:"redirect_uris"`
}

type nativeAppleOAuth struct {
	Enabled              bool     `yaml:"enabled"`
	ClientID             string   `yaml:"client_id"`
	NativeClientIDs      []string `yaml:"native_client_ids,omitempty"`
	AndroidRedirectURIs  []string `yaml:"android_redirect_uris,omitempty"`
	NotificationAudience string   `yaml:"notification_audience,omitempty"`
	TeamID               string   `yaml:"team_id"`
	KeyID                string   `yaml:"key_id"`
	PrivateKeyBase64     string   `yaml:"private_key_base64"`
	RedirectURI          string   `yaml:"redirect_uri"`
}

type nativeAccountManagement struct {
	Enabled              bool                       `yaml:"enabled"`
	PasswordSignup       passwordSignup             `yaml:"password_signup"`
	EmailVerificationTTL string                     `yaml:"email_verification_ttl"`
	EmailDelivery        *nativeTenantEmailDelivery `yaml:"email_delivery,omitempty"`
	PasswordResetTTL     string                     `yaml:"password_reset_ttl"`
}

type nativeTenantEmailDelivery struct {
	APIKey                string `yaml:"api_key"`
	EmailVerificationURL  string `yaml:"email_verification_url"`
	PasswordResetURL      string `yaml:"password_reset_url"`
	PasswordLinkURL       string `yaml:"password_link_url"`
	PasswordInvitationURL string `yaml:"password_invitation_url,omitempty"`
}

type nativePasswordAuth struct {
	Enabled bool `yaml:"enabled"`
}

func strictJSON(payload []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decodeErr := decoder.Decode(target); decodeErr != nil {
		return decodeErr
	}
	if decodeErr := decoder.Decode(&struct{}{}); !errors.Is(decodeErr, io.EOF) {
		if decodeErr == nil {
			return errors.New("request must contain one JSON document")
		}
		return decodeErr
	}
	return nil
}

func buildTenant(item contribution) (nativeTenant, error) {
	var resource tenantResource
	if decodeErr := strictJSON(item.Desired, &resource); decodeErr != nil {
		return nativeTenant{}, fmt.Errorf("%w: contribution %s/%s: %v", errInvalidRequest, item.Owner, item.ID, decodeErr)
	}
	if resource.Kind != item.Kind || resource.ID != item.ID || resource.Version != 1 {
		return nativeTenant{}, fmt.Errorf("%w: contribution %s/%s identity is inconsistent", errInvalidRequest, item.Owner, item.ID)
	}
	if item.Kind == resourceKindGitHubTenant && (resource.Tenant.GitHubOAuth == nil || !resource.Tenant.GitHubOAuth.Enabled) {
		return nativeTenant{}, fmt.Errorf("%w: contribution %s/%s requires enabled GitHub login", errInvalidRequest, item.Owner, item.ID)
	}
	googleWebClientID := ""
	if resource.Tenant.GoogleWebClientID != nil {
		var googleErr error
		googleWebClientID, googleErr = requireOutput(item, googleWebClientOutput)
		if googleErr != nil {
			return nativeTenant{}, googleErr
		}
	}
	jwtSigningKey, jwtErr := requireOutput(item, jwtSigningKeyOutput)
	if jwtErr != nil {
		return nativeTenant{}, jwtErr
	}
	nativeClients := make([]nativeGoogleClient, 0, len(resource.Tenant.GoogleNativeClients))
	for _, client := range resource.Tenant.GoogleNativeClients {
		clientID, outputErr := requireOutput(item, "google-native-"+client.Platform+"-client-id")
		if outputErr != nil {
			return nativeTenant{}, outputErr
		}
		nativeClients = append(nativeClients, nativeGoogleClient{
			Platform: client.Platform, ClientID: clientID, RedirectURIs: client.RedirectURIs,
		})
	}
	tenant := nativeTenant{
		ID:                  resource.Tenant.ID,
		DisplayName:         resource.Tenant.DisplayName,
		TenantOrigins:       resource.Tenant.Origins,
		AllowedUsers:        resource.Tenant.AllowedUsers.emails,
		GoogleWebClientID:   googleWebClientID,
		GoogleNativeClients: nativeClients,
		JWTSigningKey:       jwtSigningKey,
		CookieDomain:        resource.Tenant.Cookie.Domain,
		SessionCookieName:   resource.Tenant.Cookie.SessionName,
		RefreshCookieName:   resource.Tenant.Cookie.RefreshName,
		SessionTTL:          "15m",
		RefreshTTL:          "1440h",
		NonceTTL:            "5m",
		AllowInsecureHTTP:   false,

		allowedUsersDeclared: resource.Tenant.AllowedUsers.declared,
	}
	if resource.Tenant.GitHubOAuth != nil {
		settings := resource.Tenant.GitHubOAuth
		if !settings.Enabled {
			if settings.CredentialKey != nil || settings.ClientID != (resourceReference{}) || settings.ClientSecret != (resourceReference{}) || settings.RedirectURI != "" || len(settings.Scopes) != 0 {
				return nativeTenant{}, fmt.Errorf("%w: contribution %s/%s has settings for disabled GitHub login", errInvalidRequest, item.Owner, item.ID)
			}
			tenant.GitHubOAuth = &nativeGitHubOAuth{}
		} else {
			clientID, err := requireOutput(item, "github-client-id")
			if err != nil {
				return nativeTenant{}, err
			}
			secret, err := requireOutput(item, "github-client-secret")
			if err != nil {
				return nativeTenant{}, err
			}
			credentialKey := ""
			if settings.CredentialKey != nil {
				credentialKey, err = requireOutput(item, "github-credential-key")
				if err != nil {
					return nativeTenant{}, err
				}
			}
			tenant.GitHubOAuth = &nativeGitHubOAuth{CredentialKey: credentialKey, Enabled: settings.Enabled, ClientID: clientID, ClientSecret: secret, RedirectURI: settings.RedirectURI, Scopes: settings.Scopes}
		}
	}
	if resource.Tenant.AppleOAuth != nil {
		privateKey, outputErr := requireOutput(item, applePrivateKeyOutput)
		if outputErr != nil {
			return nativeTenant{}, outputErr
		}
		tenant.AppleOAuth = &nativeAppleOAuth{
			Enabled:              true,
			ClientID:             resource.Tenant.AppleOAuth.ClientID,
			NativeClientIDs:      resource.Tenant.AppleOAuth.NativeClientIDs,
			AndroidRedirectURIs:  resource.Tenant.AppleOAuth.AndroidRedirectURIs,
			NotificationAudience: resource.Tenant.AppleOAuth.NotificationAudience,
			TeamID:               resource.Tenant.AppleOAuth.TeamID,
			KeyID:                resource.Tenant.AppleOAuth.KeyID,
			PrivateKeyBase64:     privateKey,
			RedirectURI:          resource.Tenant.AppleOAuth.RedirectURI,
		}
	}
	if resource.Tenant.PasswordAuth.Enabled {
		tenant.PasswordAuth = &nativePasswordAuth{Enabled: true}
	}
	if resource.Tenant.AccountManagement != nil {
		account := *resource.Tenant.AccountManagement
		if strings.TrimSpace(account.EmailVerificationTTL) == "" {
			account.EmailVerificationTTL = "30m"
		}
		if strings.TrimSpace(account.PasswordResetTTL) == "" {
			account.PasswordResetTTL = "15m"
		}
		nativeAccount := &nativeAccountManagement{
			Enabled:              account.Enabled,
			PasswordSignup:       account.PasswordSignup,
			EmailVerificationTTL: account.EmailVerificationTTL,
			PasswordResetTTL:     account.PasswordResetTTL,
		}
		if account.EmailDelivery != nil {
			apiKey, outputErr := requireOutput(item, "email-delivery-api-key")
			if outputErr != nil {
				return nativeTenant{}, outputErr
			}
			nativeAccount.EmailDelivery = &nativeTenantEmailDelivery{
				APIKey:                apiKey,
				EmailVerificationURL:  account.EmailDelivery.EmailVerificationURL,
				PasswordResetURL:      account.EmailDelivery.PasswordResetURL,
				PasswordLinkURL:       account.EmailDelivery.PasswordLinkURL,
				PasswordInvitationURL: account.EmailDelivery.PasswordInvitationURL,
			}
		}
		tenant.AccountManagement = nativeAccount
	}
	if resource.Tenant.OAuth != nil {
		oauth := resource.Tenant.OAuth
		native := &nativeTenantOAuth{Enabled: true, AccessTokenTTL: oauth.AccessTokenTTL, RefreshTokenTTL: oauth.RefreshTokenTTL, ConsentTTL: oauth.ConsentTTL, AllowClientMetadataDocuments: oauth.AllowClientMetadataDocuments, Clients: oauth.Clients}
		for index, protected := range oauth.Resources {
			key := ""
			if protected.GitHubCredentialsKey != nil {
				var err error
				key, err = requireOutput(item, fmt.Sprintf("oauth-resource-%d-github-credentials-key", index))
				if err != nil {
					return nativeTenant{}, err
				}
			}
			native.Resources = append(native.Resources, nativeTenantOAuthResource{Identifier: protected.Identifier, DisplayName: protected.DisplayName, Scopes: protected.Scopes, GitHubCredentialsKey: key})
		}
		tenant.OAuth = native
	}
	return tenant, nil
}

func requireOutput(item contribution, name string) (string, error) {
	output, exists := item.Outputs[name]
	if !exists || strings.TrimSpace(output.Value) == "" {
		return "", fmt.Errorf("%w: contribution %s/%s requires output %s", errInvalidOutput, item.Owner, item.ID, name)
	}
	return output.Value, nil
}

// ProvisioningConfiguration is the validated tenant projection of one provisioning contribution.
type ProvisioningConfiguration struct {
	Owner          string
	ContributionID string
	Tenant         tenants.FileTenant
	// AllowedUsersDeclared reports whether the contribution sets Tenant.AllowedUsers.
	// Otherwise the stored sign-in restriction stays in effect.
	AllowedUsersDeclared bool
}

// ResolveContribution projects literal resolved outputs without environment expansion.
func ResolveContribution(payload json.RawMessage) (ProvisioningConfiguration, error) {
	var item contribution
	if err := strictJSON(payload, &item); err != nil {
		return ProvisioningConfiguration{}, fmt.Errorf("deployment_config.contribution: %w", err)
	}
	if strings.TrimSpace(item.Owner) == "" || strings.TrimSpace(item.ID) == "" || len(item.Owner) > 128 || len(item.ID) > 128 || item.Kind != resourceKindTenant && item.Kind != resourceKindGitHubTenant {
		return ProvisioningConfiguration{}, errInvalidRequest
	}
	native, err := buildTenant(item)
	if err != nil {
		return ProvisioningConfiguration{}, err
	}
	encoded, err := yaml.Marshal(native)
	if err != nil {
		return ProvisioningConfiguration{}, err
	}
	var file tenants.FileTenant
	if err := yaml.Unmarshal(encoded, &file); err != nil {
		return ProvisioningConfiguration{}, err
	}
	if _, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{file}}); err != nil {
		return ProvisioningConfiguration{}, err
	}
	return ProvisioningConfiguration{Owner: item.Owner, ContributionID: item.ID, Tenant: file, AllowedUsersDeclared: native.allowedUsersDeclared}, nil
}
