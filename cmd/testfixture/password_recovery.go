//go:build tauth_testfixture

package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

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
	delivery.ServerAddress = recovery.NotificationAddress
	delivery.APIKey = fixtureNotificationAPIKey
	delivery.PasswordResetURL = resetURL
	delivery.EmailVerificationURL = request.Tenant.Origin + fixtureVerificationPath
	delivery.PasswordLinkURL = request.Tenant.Origin + fixturePasswordLinkPath
	delivery.ConnectionTimeoutSeconds = 1
	delivery.OperationTimeoutSeconds = 1
	return nil
}

func fixtureChallengeURL(origin, path, field string) (string, error) {
	parsed, err := url.Parse(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\#") || strings.TrimSpace(path) != path || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil {
		return "", fmt.Errorf("%s requires a same-origin absolute path without a fragment", field)
	}
	return origin + parsed.String(), nil
}
