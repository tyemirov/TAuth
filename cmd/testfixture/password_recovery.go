//go:build tauth_testfixture

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
)

const fixtureNotificationAPIKey = "test-only"
const fixtureVerificationPath = "/_tauth-test-fixture/verify-email"
const fixturePasswordLinkPath = "/_tauth-test-fixture/link-password"

type fixturePasswordRecovery struct {
	ResetPath           string `json:"reset_path"`
	NotificationAddress string `json:"notification_address"`
}

func addPasswordRecovery(request fixtureRequest, application *tenants.FileTenant) error {
	recovery := request.PasswordRecovery
	if recovery == nil {
		return nil
	}
	resetURL, err := fixtureChallengeURL(request.Tenant.Origin, recovery.ResetPath, "password_recovery.reset_path")
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(recovery.NotificationAddress)
	if err != nil {
		return errors.New("password_recovery.notification_address requires a loopback host and port")
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("password_recovery.notification_address requires localhost or a literal loopback IP address")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return errors.New("password_recovery.notification_address requires a port from 1 through 65535")
	}
	application.PasswordAuth.Enabled = true
	application.AccountManagement.Enabled = true
	delivery := &application.AccountManagement.EmailDelivery
	delivery.APIKey = fixtureNotificationAPIKey
	delivery.PasswordResetURL = resetURL
	delivery.EmailVerificationURL = request.Tenant.Origin + fixtureVerificationPath
	delivery.PasswordLinkURL = request.Tenant.Origin + fixturePasswordLinkPath
	return nil
}

// fixtureEmailDelivery names the service Pingwin address: the recovery listener when the
// fixture declares one, otherwise a loopback address that no fixture operation uses.
func fixtureEmailDelivery(request fixtureRequest) appconfig.EmailDeliverySettings {
	address := "localhost:50051"
	if request.PasswordRecovery != nil {
		address = request.PasswordRecovery.NotificationAddress
	}
	return appconfig.EmailDeliverySettings{ServerAddress: address, ConnectionTimeoutSeconds: 1, OperationTimeoutSeconds: 1}
}

func prepareRecoveryPasswordUsers(ctx context.Context, users *authkit.DatabaseUserStore, configured map[string]fixturePasswordUser, tenantID string, accounts map[string]fixtureAccountReceipt) error {
	aliases := make([]string, 0, len(configured))
	for alias := range configured {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		user := configured[alias]
		challenge, err := users.CreatePasswordSignup(ctx, tenantID, authkit.AccountPasswordRequest{UserEmail: user.Email, DisplayName: user.DisplayName, Password: user.Password}, time.Now().UTC().Add(time.Hour).Unix())
		if err != nil {
			return fmt.Errorf("create fixture recovery account %s: %w", alias, err)
		}
		profile, err := users.VerifyEmailChallenge(ctx, tenantID, challenge.Token)
		if err != nil {
			return fmt.Errorf("verify fixture recovery account %s: %w", alias, err)
		}
		userID, roles, err := users.UpsertAccountUser(ctx, tenantID, profile.AccountID, profile.UserEmail, profile.DisplayName, profile.AvatarURL)
		if err != nil {
			return fmt.Errorf("create fixture recovery profile %s: %w", alias, err)
		}
		accounts[alias] = fixtureAccountReceipt{UserID: userID, Email: profile.UserEmail, DisplayName: profile.DisplayName, AvatarURL: profile.AvatarURL, Roles: roles, State: profile.State}
	}
	return nil
}

func fixtureChallengeURL(origin, path, field string) (string, error) {
	parsed, err := url.Parse(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\#") || strings.TrimSpace(path) != path || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil {
		return "", fmt.Errorf("%s requires a same-origin absolute path without a fragment", field)
	}
	return origin + parsed.String(), nil
}
