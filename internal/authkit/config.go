package authkit

import (
	"context"
	"net/http"
	"time"

	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/transportsecurity"
)

// ServerConfig configures issuers, cookies, and TTL.
type ServerConfig struct {
	TransportPolicy          transportsecurity.Policy
	GoogleWebClientID        string
	GoogleWebClientSecret    string
	GoogleWebRedirectURI     string
	GoogleNativeClientID     string
	NativeGoogleClients      []NativeGoogleClientConfig
	AppleOAuth               AppleOAuthConfig
	GitHubOAuth              tenants.GitHubOAuth
	PasswordAuthEnabled      bool
	PasswordPolicy           tenants.PasswordPolicy
	AccountManagementEnabled bool
	PasswordRecoveryEnabled  bool
	PasswordSignupEnabled    bool
	EmailDeliveryEnabled     bool
	AppJWTSigningKey         []byte
	AppJWTIssuer             string
	TenantID                 string
	TenantOrigins            []string
	CookieDomain             string
	SessionCookieName        string
	RefreshCookieName        string
	AllowedUsers             map[string]struct{}
	SessionTTL               time.Duration
	RefreshTTL               time.Duration
	NonceTTL                 time.Duration
	EmailVerificationTTL     time.Duration
	EmailVerificationURL     string
	PasswordResetTTL         time.Duration
	PasswordResetURL         string
	PasswordLinkURL          string
	PasswordInvitationURL    string
	SameSiteMode             http.SameSite
	AllowInsecureHTTP        bool
}

// EmailChallengeKind identifies one password-account email challenge.
type EmailChallengeKind string

const (
	// EmailChallengeKindVerification activates a new password account.
	EmailChallengeKindVerification EmailChallengeKind = "email_verification"
	// EmailChallengeKindPasswordReset authorizes a password reset.
	EmailChallengeKindPasswordReset EmailChallengeKind = "password_reset"
	// EmailChallengeKindPasswordLink authorizes a password identity link.
	EmailChallengeKindPasswordLink EmailChallengeKind = "password_link"
)

// EmailChallengeRequest contains one password-account email delivery request.
type EmailChallengeRequest struct {
	Kind      EmailChallengeKind
	TenantID  string
	Recipient string
	PublicURL string
	ExpiresAt time.Time
}

// EmailChallengeSender delivers password-account challenge emails.
type EmailChallengeSender interface {
	SendEmailChallenge(ctx context.Context, request EmailChallengeRequest) error
}

// NativeGoogleClientConfig configures one accepted Google ID-token audience.
// AcquisitionFlow defaults to authorization code; Credential Manager uses a server/Web audience without redirects.
type NativeGoogleClientConfig struct {
	AcquisitionFlow tenants.NativeGoogleAcquisitionFlow
	Platform        string
	ClientID        string
	RedirectURIs    []string
}

// AppleOAuthConfig configures Sign in with Apple for one tenant.
type AppleOAuthConfig struct {
	NotificationAudience  string
	Enabled               bool
	SignInDisabled        bool
	ClientID              string
	NativeClientIDs       []string
	AndroidRedirectURIs   []string
	TeamID                string
	KeyID                 string
	PrivateKey            string
	RedirectURI           string
	Scopes                []string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURL               string
}

func (configuration AppleOAuthConfig) signInEnabled() bool {
	return configuration.Enabled && !configuration.SignInDisabled
}
