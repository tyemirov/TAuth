//go:build tauth_testfixture

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
)

const invitationOutputName = "invitation.json"
const invitationFixtureKey = "isolated-fixture-invitation"
const invitationFixtureLifetime = 48 * time.Hour

type fixturePasswordInvitation struct {
	Email     string `json:"email"`
	SetupPath string `json:"setup_path"`
}

type fixtureInvitationOutput struct {
	Email string `json:"email"`
	URL   string `json:"url"`
}

func addPasswordInvitation(request fixtureRequest, application *tenants.FileTenant, emails map[string]bool) error {
	invitation := request.PasswordInvitation
	if invitation == nil {
		return nil
	}
	email := strings.ToLower(invitation.Email)
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || strings.TrimSpace(invitation.Email) != invitation.Email || !(strings.HasSuffix(email, "@example.com") || strings.HasSuffix(email, ".invalid")) {
		return errors.New("password_invitation requires a synthetic example.com or .invalid email address")
	}
	if emails[email] {
		return errors.New("password_invitation email must differ from fixture accounts and password_users")
	}
	setupPath, err := url.Parse(invitation.SetupPath)
	if err != nil || !strings.HasPrefix(invitation.SetupPath, "/") || strings.HasPrefix(invitation.SetupPath, "//") || strings.ContainsAny(invitation.SetupPath, "\\#") || strings.TrimSpace(invitation.SetupPath) != invitation.SetupPath || setupPath.IsAbs() || setupPath.Host != "" || setupPath.User != nil {
		return errors.New("password_invitation.setup_path requires a same-origin absolute path without a fragment")
	}
	application.PasswordAuth.Enabled = true
	application.AccountManagement.EmailDelivery = tenants.FileEmailDelivery{
		ServerAddress:            "127.0.0.1:1",
		APIKey:                   "test-only",
		PasswordInvitationURL:    request.Tenant.Origin + setupPath.String(),
		ConnectionTimeoutSeconds: 1,
		OperationTimeoutSeconds:  1,
	}
	return nil
}

func preparePasswordInvitation(ctx context.Context, users *authkit.DatabaseUserStore, declaration *fixturePasswordInvitation, application tenants.FileTenant, ownerID, directory string) error {
	issued, err := users.IssuePasswordInvitation(ctx, application.ID, ownerID, invitationFixtureKey, declaration.Email, time.Now().UTC().Add(invitationFixtureLifetime))
	if err != nil {
		return fmt.Errorf("create fixture password invitation: %w", err)
	}
	setupURL, err := authkit.BuildEmailChallengeURL(application.AccountManagement.EmailDelivery.PasswordInvitationURL, issued.Token)
	if err != nil {
		return fmt.Errorf("create fixture invitation URL: %w", err)
	}
	output, err := json.MarshalIndent(fixtureInvitationOutput{Email: issued.Invitation.Email, URL: setupURL}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode fixture invitation output: %w", err)
	}
	return writeFile(filepath.Join(directory, invitationOutputName), append(output, '\n'))
}
