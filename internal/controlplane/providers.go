package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const providerResourceSegment = "providers"
const providerConfigurationOperation = "configuration.providers.saved"
const providerConfigurationProvenance = "provider-configuration"

type providerPatch struct {
	GoogleWeb           *googleWebProviderPatch           `json:"google_web"`
	GoogleNativeClients *[]tenants.FileNativeGoogleClient `json:"google_native_clients"`
	Apple               *appleProviderPatch               `json:"apple"`
	EmailDelivery       *emailDeliveryPatch               `json:"email_delivery"`
	Password            *passwordProviderPatch            `json:"password"`
	OAuth               *oauthProviderPatch               `json:"oauth"`
}
type googleWebProviderPatch struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}
type googleWebProviderView struct {
	ClientID               string `json:"client_id"`
	ClientSecretConfigured bool   `json:"client_secret_configured"`
	RedirectURI            string `json:"redirect_uri"`
}
type passwordProviderPatch struct {
	Enabled                  *bool `json:"enabled"`
	AccountManagementEnabled *bool `json:"account_management_enabled"`
	RecoveryEnabled          *bool `json:"recovery_enabled"`
}
type passwordProviderView struct {
	Enabled                  bool `json:"enabled"`
	AccountManagementEnabled bool `json:"account_management_enabled"`
	RecoveryEnabled          bool `json:"recovery_enabled"`
}
type appleProviderPatch struct {
	Enabled             *bool     `json:"enabled"`
	ClientID            *string   `json:"client_id"`
	NativeClientIDs     *[]string `json:"native_client_ids"`
	AndroidRedirectURIs *[]string `json:"android_redirect_uris"`
	TeamID              *string   `json:"team_id"`
	KeyID               *string   `json:"key_id"`
	PrivateKey          *string   `json:"private_key"`
}
type emailDeliveryPatch struct {
	APIKey                *string `json:"api_key"`
	EmailVerificationURL  *string `json:"email_verification_url"`
	PasswordResetURL      *string `json:"password_reset_url"`
	PasswordLinkURL       *string `json:"password_link_url"`
	PasswordInvitationURL *string `json:"password_invitation_url"`
}
type emailDeliveryView struct {
	KeyConfigured         bool   `json:"key_configured"`
	KeySetupURL           string `json:"key_setup_url,omitempty"`
	EmailVerificationURL  string `json:"email_verification_url"`
	PasswordResetURL      string `json:"password_reset_url"`
	PasswordLinkURL       string `json:"password_link_url"`
	PasswordInvitationURL string `json:"password_invitation_url,omitempty"`
}
type nativeProviderView struct {
	AcquisitionFlow tenants.NativeGoogleAcquisitionFlow `json:"acquisition_flow"`
	Platform        string                              `json:"platform"`
	ClientID        string                              `json:"client_id"`
	RedirectURIs    []string                            `json:"redirect_uris,omitempty"`
}
type appleProviderView struct {
	Enabled             bool     `json:"enabled"`
	ClientID            string   `json:"client_id"`
	NativeClientIDs     []string `json:"native_client_ids"`
	AndroidRedirectURIs []string `json:"android_redirect_uris"`
	TeamID              string   `json:"team_id"`
	KeyID               string   `json:"key_id"`
	RedirectURI         string   `json:"redirect_uri"`
	KeyConfigured       bool     `json:"key_configured"`
}
type providerView struct {
	Revision            int64                 `json:"revision"`
	GoogleWeb           googleWebProviderView `json:"google_web"`
	GoogleNativeClients []nativeProviderView  `json:"google_native_clients"`
	Apple               appleProviderView     `json:"apple"`
	EmailDelivery       emailDeliveryView     `json:"email_delivery"`
	Password            passwordProviderView  `json:"password"`
	OAuth               oauthProviderView     `json:"oauth"`
}

func googleWebRedirectURI(customerAPIOrigin string) string {
	if !strings.HasPrefix(customerAPIOrigin, "https://") {
		return ""
	}
	return customerAPIOrigin + tenants.GoogleWebCallbackPath
}

// appleRedirectURI returns the Apple callback that the tenant's customer API forwards to TAuth.
// An empty customer API origin has no callback.
func appleRedirectURI(customerAPIOrigin string) string {
	if customerAPIOrigin == "" {
		return ""
	}
	return customerAPIOrigin + authkit.AppleCallbackPath
}

// deriveAppleRedirectURI stores the Apple callback for an owner write. Enabled Apple sign-in
// requires the customer API origin; disabled Apple sign-in stores no callback.
func deriveAppleRedirectURI(file *tenants.FileTenant, customerAPIOrigin string) error {
	if !bool(file.AppleOAuth.Enabled) {
		file.AppleOAuth.RedirectURI = ""
		return nil
	}
	if customerAPIOrigin == "" {
		return failure(409, customerAPIConfigurationRequired)
	}
	file.AppleOAuth.RedirectURI = appleRedirectURI(customerAPIOrigin)
	return nil
}

// appleRedirectURIView returns the callback Apple receives: the stored callback while Apple
// sign-in is enabled, and the callback an owner write would store before then.
func appleRedirectURIView(apple tenants.FileAppleOAuth, customerAPIOrigin string) string {
	if bool(apple.Enabled) {
		return apple.RedirectURI
	}
	return appleRedirectURI(customerAPIOrigin)
}

func publicProviders(file tenants.FileTenant, revision int64, customerAPIOrigin, keySetupURL string) providerView {
	clients := make([]nativeProviderView, 0, len(file.GoogleNativeClients)+1)
	if id := strings.TrimSpace(file.GoogleNativeClientID); id != "" {
		clients = append(clients, nativeProviderView{AcquisitionFlow: tenants.NativeGoogleAuthorizationCode, Platform: "desktop", ClientID: id})
	}
	for _, client := range file.GoogleNativeClients {
		clients = append(clients, nativeProviderView{AcquisitionFlow: client.AcquisitionFlow.Effective(), Platform: strings.ToLower(strings.TrimSpace(client.Platform)), ClientID: strings.TrimSpace(client.ClientID), RedirectURIs: client.RedirectURIs})
	}
	email := file.AccountManagement.EmailDelivery
	apple := file.AppleOAuth
	return providerView{
		Revision:            revision,
		GoogleWeb:           googleWebProviderView{ClientID: file.GoogleWebClientID, ClientSecretConfigured: file.GoogleWebClientSecret != "", RedirectURI: googleWebRedirectURI(customerAPIOrigin)},
		GoogleNativeClients: clients,
		Apple: appleProviderView{
			Enabled: bool(apple.Enabled), ClientID: apple.ClientID,
			NativeClientIDs:     append([]string{}, apple.NativeClientIDs...),
			AndroidRedirectURIs: append([]string{}, apple.AndroidRedirectURIs...),
			TeamID:              apple.TeamID, KeyID: apple.KeyID, RedirectURI: appleRedirectURIView(apple, customerAPIOrigin),
			KeyConfigured: strings.TrimSpace(apple.PrivateKey) != "" || strings.TrimSpace(apple.PrivateKeyBase64) != "",
		},
		EmailDelivery: emailDeliveryView{
			KeyConfigured: strings.TrimSpace(email.APIKey) != "", KeySetupURL: keySetupURL,
			EmailVerificationURL: email.EmailVerificationURL, PasswordResetURL: email.PasswordResetURL,
			PasswordLinkURL: email.PasswordLinkURL, PasswordInvitationURL: email.PasswordInvitationURL,
		},
		Password: passwordProviderView{
			Enabled:                  bool(file.PasswordAuth.Enabled),
			AccountManagementEnabled: bool(file.AccountManagement.Enabled),
			RecoveryEnabled:          bool(file.AccountManagement.PasswordRecoveryEnabled),
		},
		OAuth: publicOAuth(file.OAuth),
	}
}
func providerAppScope(ctx *gin.Context, tenant tenantRecord) error {
	if principal := provisioningPrincipal(ctx); principal != nil && principal.AppID != tenant.AppID {
		return failure(403, "app_grant_required")
	}
	return nil
}
func (store *Store) readProviders(ctx *gin.Context, owner, id, keySetupURL string) (resourceResult, error) {
	tenant, err := store.tenant(ctx.Request.Context(), owner, id)
	if err != nil {
		return resourceResult{}, err
	}
	if err = providerAppScope(ctx, tenant); err != nil {
		return resourceResult{}, err
	}
	file, row, err := store.configuration(ctx.Request.Context(), id, 0)
	if err != nil {
		return resourceResult{}, err
	}
	return resourceResult{Status: 200, Body: publicProviders(file, row.Revision, row.APIBaseURL, keySetupURL), ETag: configETag(row.Revision)}, nil
}
func hasJSONNull(value any) bool {
	switch entry := value.(type) {
	case nil:
		return true
	case map[string]any:
		for _, child := range entry {
			if hasJSONNull(child) {
				return true
			}
		}
	case []any:
		for _, child := range entry {
			if hasJSONNull(child) {
				return true
			}
		}
	}
	return false
}

// providerConfigurationJSON compares empty optional provider collections consistently.
func providerConfigurationJSON(file tenants.FileTenant) ([]byte, error) {
	file.GoogleNativeClients = append([]tenants.FileNativeGoogleClient(nil), file.GoogleNativeClients...)
	for index := range file.GoogleNativeClients {
		file.GoogleNativeClients[index].AcquisitionFlow = file.GoogleNativeClients[index].AcquisitionFlow.Effective()
		if len(file.GoogleNativeClients[index].RedirectURIs) == 0 {
			file.GoogleNativeClients[index].RedirectURIs = nil
		}
	}
	if len(file.AppleOAuth.NativeClientIDs) == 0 {
		file.AppleOAuth.NativeClientIDs = nil
	}
	if len(file.AppleOAuth.AndroidRedirectURIs) == 0 {
		file.AppleOAuth.AndroidRedirectURIs = nil
	}
	file.OAuth = comparableOAuth(file.OAuth)
	return json.Marshal(file)
}
func (store *Store) writeProviders(ctx *gin.Context, owner, id, keySetupURL string, data []byte) (resourceResult, error) {
	tenant, err := store.tenant(ctx.Request.Context(), owner, id)
	if err != nil {
		return resourceResult{}, err
	}
	if err = providerAppScope(ctx, tenant); err != nil {
		return resourceResult{}, err
	}
	file, row, err := store.configuration(ctx.Request.Context(), id, 0)
	if err != nil {
		return resourceResult{}, err
	}
	if err = requireMatch(ctx.GetHeader("If-Match"), configETag(row.Revision)); err != nil {
		return resourceResult{}, err
	}
	var patch providerPatch
	if err = decodeBody(data, &patch); err != nil {
		return resourceResult{}, err
	}
	var raw any
	if err = json.Unmarshal(data, &raw); err != nil || hasJSONNull(raw) {
		return resourceResult{}, failure(400, "body_invalid")
	}
	var binding provisioningBinding
	if err = store.db.Where(clause.Eq{Column: "tenant_id", Value: id}).Take(&binding).Error; err == nil {
		return resourceResult{}, failure(409, "configuration_provisioning_bound")
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return resourceResult{}, err
	}
	if tenant.ActiveRevision == nil || row.Revision != *tenant.ActiveRevision {
		var count int64
		if err = store.db.Model(&auditEvent{}).Where(clause.Eq{Column: "tenant_id", Value: id}, clause.Eq{Column: "revision", Value: row.Revision}, clause.Eq{Column: "operation", Value: providerConfigurationOperation}).Count(&count).Error; err != nil {
			return resourceResult{}, err
		}
		if count != 1 {
			return resourceResult{}, failure(409, "configuration_draft_conflict")
		}
	}
	before, err := providerConfigurationJSON(file)
	if err != nil {
		return resourceResult{}, err
	}
	if web := patch.GoogleWeb; web != nil {
		if web.ClientID == "" || web.ClientID != file.GoogleWebClientID || web.ClientSecret == "" {
			return resourceResult{}, failure(422, "provider_configuration_invalid")
		}
		file.GoogleWebRedirectURI = googleWebRedirectURI(row.APIBaseURL)
		if file.GoogleWebRedirectURI == "" {
			return resourceResult{}, failure(409, customerAPIConfigurationRequired)
		}
		file.GoogleWebClientSecret = web.ClientSecret
	}
	if patch.GoogleNativeClients != nil {
		file.GoogleNativeClientID = ""
		file.GoogleNativeClients = *patch.GoogleNativeClients
	}
	if password := patch.Password; password != nil {
		if password.Enabled != nil {
			if *password.Enabled {
				file.PasswordAuth.Enabled = true
			} else {
				file.PasswordAuth.Enabled = false
			}
		}
		if password.AccountManagementEnabled != nil {
			if *password.AccountManagementEnabled {
				file.AccountManagement.Enabled = true
			} else {
				file.AccountManagement.Enabled = false
			}
		}
		if password.RecoveryEnabled != nil {
			if *password.RecoveryEnabled {
				file.AccountManagement.PasswordRecoveryEnabled = true
			} else {
				file.AccountManagement.PasswordRecoveryEnabled = false
			}
		}
	}
	if apple := patch.Apple; apple != nil {
		if apple.Enabled != nil {
			if *apple.Enabled {
				file.AppleOAuth.Enabled = true
			} else {
				file.AppleOAuth.Enabled = false
			}
		}
		for _, field := range []struct {
			input  *string
			target *string
		}{{apple.ClientID, &file.AppleOAuth.ClientID}, {apple.TeamID, &file.AppleOAuth.TeamID}, {apple.KeyID, &file.AppleOAuth.KeyID}} {
			if field.input != nil {
				*field.target = strings.TrimSpace(*field.input)
			}
		}
		if apple.NativeClientIDs != nil {
			file.AppleOAuth.NativeClientIDs = *apple.NativeClientIDs
		}
		if apple.AndroidRedirectURIs != nil {
			file.AppleOAuth.AndroidRedirectURIs = *apple.AndroidRedirectURIs
		}
		if apple.PrivateKey != nil {
			if strings.TrimSpace(*apple.PrivateKey) == "" {
				return resourceResult{}, failure(422, "provider_configuration_invalid")
			}
			file.AppleOAuth.PrivateKey = strings.TrimSpace(*apple.PrivateKey)
			file.AppleOAuth.PrivateKeyBase64 = ""
		}
		if err = deriveAppleRedirectURI(&file, row.APIBaseURL); err != nil {
			return resourceResult{}, err
		}
	}
	if email := patch.EmailDelivery; email != nil {
		stored := &file.AccountManagement.EmailDelivery
		if email.APIKey != nil && strings.TrimSpace(*email.APIKey) == "" {
			return resourceResult{}, failure(422, "provider_configuration_invalid")
		}
		for _, field := range []struct {
			input  *string
			target *string
		}{{email.APIKey, &stored.APIKey}, {email.EmailVerificationURL, &stored.EmailVerificationURL}, {email.PasswordResetURL, &stored.PasswordResetURL}, {email.PasswordLinkURL, &stored.PasswordLinkURL}, {email.PasswordInvitationURL, &stored.PasswordInvitationURL}} {
			if field.input != nil {
				*field.target = strings.TrimSpace(*field.input)
			}
		}
	}
	if patch.OAuth != nil {
		patch.OAuth.apply(&file.OAuth)
		if !bool(file.GitHubOAuth.Enabled) && requiresGitHubIdentity(file.OAuth) {
			return resourceResult{}, failure(422, "provider_configuration_invalid")
		}
	}
	if _, err = tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{file}}); err != nil {
		if errors.Is(err, tenants.ErrSignInProviderNotConfigured) || errors.Is(err, tenants.ErrNoSignInProvider) || errors.Is(err, tenants.ErrOAuthSignInProviderRequired) {
			return resourceResult{}, configurationValidationFailure(err)
		}
		return resourceResult{}, failure(422, "provider_configuration_invalid")
	}
	after, err := providerConfigurationJSON(file)
	if err != nil {
		return resourceResult{}, err
	}
	if bytes.Equal(before, after) {
		return resourceResult{Status: 200, Body: publicProviders(file, row.Revision, row.APIBaseURL, keySetupURL), ETag: configETag(row.Revision)}, nil
	}
	row.Revision++
	if err = store.saveConfiguration(ctx.Request.Context(), file, row.Revision, providerConfigurationProvenance); err != nil {
		return resourceResult{}, err
	}
	if err = store.db.Model(&configurationRecord{}).Where(clause.Eq{Column: "tenant_id", Value: id}, clause.Eq{Column: "revision", Value: row.Revision}).Updates(map[string]any{"api_base_url": row.APIBaseURL, "local_development": row.LocalDevelopment, "operator_integration": row.OperatorIntegration}).Error; err != nil {
		return resourceResult{}, err
	}
	if err = store.audit(ctx.Request.Context(), owner, id, providerConfigurationOperation, "succeeded", row.Revision); err != nil {
		return resourceResult{}, err
	}
	return resourceResult{Status: 200, Body: publicProviders(file, row.Revision, row.APIBaseURL, keySetupURL), ETag: configETag(row.Revision)}, nil
}
