package notification

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	pinguinclient "github.com/tyemirov/pingwin/pkg/client"
	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/internal/authkit"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	emailVerificationSubject = "Verify your email"
	emailVerificationMessage = "Verify your email address with this link: %s\n\nThis link expires at %s."
	passwordResetSubject     = "Reset your password"
	passwordResetMessage     = "Reset your password with this link: %s\n\nThis link expires at %s."
	passwordLinkSubject      = "Confirm your email"
	passwordLinkMessage      = "Confirm this email address for your account with this link: %s\n\nThis link expires at %s."
)

type emailChallengeTemplate struct {
	subject string
	message string
}

var emailChallengeTemplates = map[authkit.EmailChallengeKind]emailChallengeTemplate{
	authkit.EmailChallengeKindVerification:  {subject: emailVerificationSubject, message: emailVerificationMessage},
	authkit.EmailChallengeKindPasswordReset: {subject: passwordResetSubject, message: passwordResetMessage},
	authkit.EmailChallengeKindPasswordLink:  {subject: passwordLinkSubject, message: passwordLinkMessage},
}

// PinguinTenantConfig configures one tenant connection to Pinguin.
type PinguinTenantConfig struct {
	TenantID                 string
	ServerAddress            string
	APIKey                   string
	ConnectionTimeoutSeconds int
	OperationTimeoutSeconds  int
}

type pinguinTenantClient struct {
	client           *pinguinclient.NotificationClient
	operationTimeout time.Duration
}

// PinguinEmailChallengeSender queues password-account email through Pinguin.
type PinguinEmailChallengeSender struct {
	clients map[string]pinguinTenantClient
}

// NewPinguinEmailChallengeSender creates a tenant-specific Pinguin sender.
func NewPinguinEmailChallengeSender(logger *slog.Logger, configs []PinguinTenantConfig) (*PinguinEmailChallengeSender, error) {
	if logger == nil {
		return nil, fmt.Errorf("notification.pinguin.logger_missing")
	}
	clients := make(map[string]pinguinTenantClient, len(configs))
	for _, config := range configs {
		tenantID := strings.TrimSpace(config.TenantID)
		if tenantID == "" {
			closePinguinClients(clients)
			return nil, fmt.Errorf("notification.pinguin.tenant_missing")
		}
		if _, exists := clients[tenantID]; exists {
			closePinguinClients(clients)
			return nil, fmt.Errorf("notification.pinguin.tenant_duplicate: %s", tenantID)
		}
		settings, settingsErr := pinguinclient.NewSettings(
			config.ServerAddress,
			config.APIKey,
			config.ConnectionTimeoutSeconds,
			config.OperationTimeoutSeconds,
		)
		if settingsErr != nil {
			closePinguinClients(clients)
			return nil, fmt.Errorf("notification.pinguin.settings tenant=%s: %w", tenantID, settingsErr)
		}
		client, clientErr := pinguinclient.NewNotificationClient(logger, settings)
		if clientErr != nil {
			closePinguinClients(clients)
			return nil, fmt.Errorf("notification.pinguin.client tenant=%s: %w", tenantID, clientErr)
		}
		clients[tenantID] = pinguinTenantClient{
			client:           client,
			operationTimeout: settings.OperationTimeout(),
		}
	}
	return &PinguinEmailChallengeSender{clients: clients}, nil
}

// SendEmailChallenge queues one password-account email notification.
func (sender *PinguinEmailChallengeSender) SendEmailChallenge(ctx context.Context, request authkit.EmailChallengeRequest) error {
	template, exists := emailChallengeTemplates[request.Kind]
	if !exists {
		return fmt.Errorf("notification.pinguin.challenge_kind_invalid: %s", request.Kind)
	}
	response, sendErr := sender.sendEmail(ctx, request, template.subject, fmt.Sprintf(template.message, request.PublicURL, request.ExpiresAt.Format(time.RFC3339)))
	if sendErr != nil {
		return sendErr
	}
	if response.GetStatus() != grpcapi.Status_QUEUED && response.GetStatus() != grpcapi.Status_SENT {
		return fmt.Errorf("notification.pinguin.status tenant=%s status=%s", request.TenantID, response.GetStatus())
	}
	return nil
}

func (sender *PinguinEmailChallengeSender) sendEmail(ctx context.Context, request authkit.EmailChallengeRequest, subject, message string) (*grpcapi.NotificationResponse, error) {
	tenantClient, exists := sender.clients[request.TenantID]
	if !exists {
		return nil, fmt.Errorf("notification.pinguin.tenant_not_configured: %s", request.TenantID)
	}
	requestContext, cancelRequest := context.WithTimeout(ctx, tenantClient.operationTimeout)
	defer cancelRequest()
	response, sendErr := tenantClient.client.SendNotification(requestContext, &grpcapi.NotificationRequest{
		NotificationType: grpcapi.NotificationType_EMAIL,
		Recipient:        request.Recipient,
		Subject:          subject,
		Message:          message,
	})
	if sendErr != nil {
		return response, fmt.Errorf("notification.pinguin.send tenant=%s: %w", request.TenantID, sendErr)
	}
	return response, nil
}

// SendPasswordInvitation uses an operation-owned Pingwin client and retains the delivery result.
func SendPasswordInvitation(ctx context.Context, logger *slog.Logger, config PinguinTenantConfig, request authkit.EmailChallengeRequest, tenantName string) (authkit.PasswordInvitationDeliveryStatus, string) {
	sender, err := NewPinguinEmailChallengeSender(logger, []PinguinTenantConfig{config})
	if err != nil {
		return authkit.PasswordInvitationDeliveryFailed, ""
	}
	defer func() {
		if err := sender.Close(); err != nil {
			logger.Error("close invitation email client", "tenant", request.TenantID, "error", err)
		}
	}()
	name := strings.Join(strings.Fields(tenantName), " ")
	subject := "Set up your " + name + " account"
	message := fmt.Sprintf("You’re invited to %s. Open this link to set your password:\n\n%s\n\nThe link expires at %s. If you weren’t expecting this invitation, you can ignore this email.", name, request.PublicURL, request.ExpiresAt.UTC().Format(time.RFC3339))
	response, err := sender.sendEmail(ctx, request, subject, message)
	return invitationDeliveryOutcome(response, err)
}

func invitationDeliveryOutcome(response *grpcapi.NotificationResponse, err error) (authkit.PasswordInvitationDeliveryStatus, string) {
	notificationID := response.GetNotificationId()
	if err != nil {
		switch status.Code(err) {
		case codes.InvalidArgument, codes.Unauthenticated, codes.PermissionDenied:
			return authkit.PasswordInvitationDeliveryFailed, notificationID
		default:
			return authkit.PasswordInvitationDeliveryUncertain, notificationID
		}
	}
	if notificationID == "" {
		return authkit.PasswordInvitationDeliveryUncertain, ""
	}
	switch response.GetStatus() {
	case grpcapi.Status_QUEUED:
		return authkit.PasswordInvitationDeliveryQueued, notificationID
	case grpcapi.Status_SENT:
		return authkit.PasswordInvitationDeliverySent, notificationID
	case grpcapi.Status_CANCELLED:
		return authkit.PasswordInvitationDeliveryFailed, notificationID
	case grpcapi.Status_ERRORED:
		// Pingwin may retry an errored notification. Its public response
		// does not say whether the retry budget has been exhausted.
		return authkit.PasswordInvitationDeliveryUncertain, notificationID
	default:
		return authkit.PasswordInvitationDeliveryUncertain, notificationID
	}
}

// PasswordInvitationStatus checks only the recorded notification. A failed lookup
// cannot establish that the original message failed and must not authorize a resend.
func PasswordInvitationStatus(ctx context.Context, logger *slog.Logger, config PinguinTenantConfig, notificationID string) authkit.PasswordInvitationDeliveryStatus {
	sender, err := NewPinguinEmailChallengeSender(logger, []PinguinTenantConfig{config})
	if err != nil {
		return authkit.PasswordInvitationDeliveryUncertain
	}
	closeSender := sync.OnceFunc(func() {
		if err := sender.Close(); err != nil {
			logger.Error("close invitation status client", "tenant", config.TenantID, "error", err)
		}
	})
	defer closeSender()
	client := sender.clients[config.TenantID].client
	// The Pingwin SDK applies the configured deadline to status calls. Closing
	// this operation's dedicated connection also stops the call on cancellation.
	stop := context.AfterFunc(ctx, closeSender)
	defer stop()
	response, err := client.GetNotificationStatus(notificationID)
	if err != nil || response.GetNotificationId() != notificationID || response.GetNotificationType() != grpcapi.NotificationType_EMAIL {
		return authkit.PasswordInvitationDeliveryUncertain
	}
	outcome, _ := invitationDeliveryOutcome(response, nil)
	return outcome
}

// Close releases all Pinguin connections.
func (sender *PinguinEmailChallengeSender) Close() error {
	return closePinguinClients(sender.clients)
}

func closePinguinClients(clients map[string]pinguinTenantClient) error {
	closeErrors := make([]error, 0, len(clients))
	for tenantID, tenantClient := range clients {
		if closeErr := tenantClient.client.Close(); closeErr != nil {
			closeErrors = append(closeErrors, fmt.Errorf("notification.pinguin.close tenant=%s: %w", tenantID, closeErr))
		}
	}
	return errors.Join(closeErrors...)
}
