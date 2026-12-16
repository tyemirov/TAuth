package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var errConsoleConfigurationInvalid = errors.New("management.console_configuration_invalid")

// ConsoleProviderProfile selects complete provider settings to apply to the reserved console.
type ConsoleProviderProfile struct {
	AppleOAuth    *tenants.FileAppleOAuth      `yaml:"apple_oauth"`
	EmailPassword *ConsoleEmailPasswordProfile `yaml:"email_password"`
}

// ConsoleEmailPasswordProfile enables password sign-in and configures its challenge delivery.
type ConsoleEmailPasswordProfile struct {
	SignupEnabled bool                      `yaml:"signup_enabled"`
	EmailDelivery tenants.FileEmailDelivery `yaml:"email_delivery"`
}

func validateReservedConsole(file tenants.FileTenant) error {
	if file.ID != ConsoleTenantID || len(file.TenantOrigins) != 1 || strings.TrimSpace(file.GoogleWebClientID) == "" ||
		file.GoogleWebClientSecret != "" || file.GoogleWebRedirectURI != "" ||
		!bool(file.AccountManagement.Enabled) || bool(file.GitHubOAuth.Enabled) ||
		file.SignInPolicy != (tenants.SignInPolicy{}) || file.GoogleNativeClientID != "" || len(file.GoogleNativeClients) > 0 ||
		len(file.AppleOAuth.NativeClientIDs)+len(file.AppleOAuth.AndroidRedirectURIs) > 0 || len(file.PasswordAuth.Users) > 0 || file.AllowedUsers != nil ||
		file.CookieDomain != "" || file.SessionCookieName != "tauth_console_session" || file.RefreshCookieName != "tauth_console_refresh" {
		return errConsoleConfigurationInvalid
	}
	if bool(file.AppleOAuth.Enabled) {
		callback, err := url.Parse(strings.TrimSpace(file.AppleOAuth.RedirectURI))
		if err != nil || callback.User != nil || callback.EscapedPath() != authkit.AppleCallbackPath || callback.RawQuery != "" || callback.ForceQuery {
			return errConsoleConfigurationInvalid
		}
	}
	if !bool(file.PasswordAuth.Enabled) {
		if bool(file.AccountManagement.PasswordSignup.Enabled) {
			return errConsoleConfigurationInvalid
		}
		return nil
	}
	delivery := file.AccountManagement.EmailDelivery
	if delivery.PasswordInvitationURL != "" {
		return errConsoleConfigurationInvalid
	}
	for _, challengeURL := range []string{delivery.EmailVerificationURL, delivery.PasswordResetURL, delivery.PasswordLinkURL} {
		address, err := url.Parse(strings.TrimSpace(challengeURL))
		if err != nil || address.User != nil || strings.Contains(challengeURL, "#") || address.Scheme+"://"+address.Host != file.TenantOrigins[0] {
			return errConsoleConfigurationInvalid
		}
	}
	return nil
}

// ConfigureConsoleProviders updates only the selected provider settings on an existing console.
// The service operator applies the profile while the service is stopped, before its next startup.
func (store *Store) ConfigureConsoleProviders(ctx context.Context, profile ConsoleProviderProfile) error {
	if profile.AppleOAuth == nil && profile.EmailPassword == nil || profile.AppleOAuth != nil && !bool(profile.AppleOAuth.Enabled) {
		return errConsoleConfigurationInvalid
	}
	return store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		consoleID := clause.Eq{Column: "id", Value: ConsoleTenantID}
		// Serialize provider changes with owner enrollment and other console updates.
		locked := tx.Model(&consoleBootstrap{}).Where(consoleID).Update("digest", clause.Column{Name: "digest"})
		if locked.Error != nil {
			return fmt.Errorf("management.lock_console_configuration: %w", locked.Error)
		}
		if locked.RowsAffected != 1 {
			return errors.New("management.console_bootstrap_required")
		}
		var record consoleBootstrap
		if err := tx.Where(consoleID).Take(&record).Error; err != nil {
			return fmt.Errorf("management.read_console: %w", err)
		}
		file, err := store.decodeConsole(record)
		if err != nil {
			return err
		}
		if apple := profile.AppleOAuth; apple != nil {
			file.AppleOAuth = *apple
		}
		if email := profile.EmailPassword; email != nil {
			file.PasswordAuth.Enabled = true
			file.AccountManagement.EmailDelivery = email.EmailDelivery
			if email.SignupEnabled {
				file.AccountManagement.PasswordSignup.Enabled = true
			} else {
				file.AccountManagement.PasswordSignup.Enabled = false
			}
		}
		if err := validateReservedConsole(file); err != nil {
			return err
		}
		document, err := store.local(tx).ApplicationTenants(ctx)
		if err != nil {
			return err
		}
		// Validate the proposed console against every active tenant. Both inputs contain resolved values.
		document.Tenants = append(document.Tenants, file)
		if _, err := tenants.LoadResolvedConfig(document); err != nil {
			return errConsoleConfigurationInvalid
		}
		data, err := json.Marshal(file)
		if err != nil {
			return fmt.Errorf("management.encode_console: %w", err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		if digest == record.Digest {
			return nil
		}
		updated := tx.Model(&consoleBootstrap{}).Where(consoleID).Where(clause.Eq{Column: "digest", Value: record.Digest}).Updates(map[string]any{
			"configuration": store.seal(data, ConsoleTenantID),
			"digest":        digest,
		})
		if updated.Error != nil {
			return fmt.Errorf("management.save_console_configuration: %w", updated.Error)
		}
		if updated.RowsAffected != 1 {
			return errors.New("management.bootstrap_conflict")
		}
		return nil
	})
}
