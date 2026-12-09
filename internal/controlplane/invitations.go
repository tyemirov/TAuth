package controlplane

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	invitationsSegment      = "invitations"
	invitationLifetime      = 48 * time.Hour
	invitationListLimit     = 50
	invitationDispatchLimit = 20 * time.Second
	invitationRecordLimit   = 5 * time.Second
)

// SendInvitation dispatches through the active tenant's configured email delivery profile.
type SendInvitation func(context.Context, tenants.FileEmailDelivery, authkit.EmailChallengeRequest, string) (authkit.PasswordInvitationDeliveryStatus, string)

// InviteAccounts supplies persistent invitation operations and email dispatch.
type InviteAccounts struct {
	store authkit.PasswordInvitationStore
	send  SendInvitation
}

// SetInvitations gives the management API access to application account invitations.
func (management *Management) SetInvitations(store authkit.PasswordInvitationStore, send SendInvitation) {
	management.invitations = &InviteAccounts{store: store, send: send}
}

type invitationRequest struct {
	Email string `json:"email"`
}

type invitationCollection struct {
	Enabled           bool                         `json:"enabled"`
	Items             []authkit.PasswordInvitation `json:"items"`
	UnavailableReason invitationUnavailableReason  `json:"unavailable_reason,omitempty"`
}

type invitationUnavailableReason string

const (
	invitationAvailable       invitationUnavailableReason = ""
	invitationInactive        invitationUnavailableReason = "configuration_inactive"
	invitationPasswordOff     invitationUnavailableReason = "password_disabled"
	invitationDeliveryMissing invitationUnavailableReason = "email_delivery_required"
	invitationURLMissing      invitationUnavailableReason = "invitation_url_required"
)

func invitationAvailability(file tenants.FileTenant) invitationUnavailableReason {
	delivery := file.AccountManagement.EmailDelivery
	switch {
	case !file.SignInMethods().Password:
		return invitationPasswordOff
	case strings.TrimSpace(delivery.ServerAddress) == "" || strings.TrimSpace(delivery.APIKey) == "" ||
		delivery.ConnectionTimeoutSeconds <= 0 || delivery.OperationTimeoutSeconds <= 0:
		return invitationDeliveryMissing
	case strings.TrimSpace(delivery.PasswordInvitationURL) == "":
		return invitationURLMissing
	default:
		return invitationAvailable
	}
}

func (management *Management) handleInvitations(ctx *gin.Context, ownerID string, parts []string) {
	if provisioningPrincipal(ctx) != nil {
		respondError(ctx, failure(http.StatusForbidden, "operation_denied"))
		return
	}
	if management.invitations == nil {
		respondError(ctx, failure(http.StatusServiceUnavailable, "invitations_unavailable"))
		return
	}
	tenantID := parts[0]
	if ctx.Request.Method == http.MethodPost {
		result, err := management.createInvitation(ctx, ownerID, tenantID)
		if err != nil {
			respondError(ctx, mapInvitationError(err))
			return
		}
		respond(ctx, result)
		return
	}
	requestContext := ctx.Request.Context()
	if len(parts) == 3 {
		invitation, err := management.invitations.store.GetPasswordInvitation(requestContext, tenantID, parts[2])
		if err != nil {
			respondError(ctx, mapInvitationError(err))
			return
		}
		respond(ctx, resourceResult{Status: http.StatusOK, Body: invitation})
		return
	}
	_, config, _, err := management.store.activeConfiguration(requestContext, ownerID, tenantID)
	var availability invitationUnavailableReason
	if err != nil {
		var expected *apiError
		if !errors.As(err, &expected) || expected.Code != "management.active_configuration_required" {
			respondError(ctx, err)
			return
		}
		availability = invitationInactive
	} else {
		availability = invitationAvailability(config)
	}
	items, err := management.invitations.store.ListPasswordInvitations(requestContext, tenantID, invitationListLimit)
	if err != nil {
		respondError(ctx, err)
		return
	}
	respond(ctx, resourceResult{Status: http.StatusOK, Body: invitationCollection{
		Enabled:           availability == invitationAvailable,
		Items:             append([]authkit.PasswordInvitation{}, items...),
		UnavailableReason: availability,
	}})
}

func (management *Management) createInvitation(ctx *gin.Context, ownerID, tenantID string) (resourceResult, error) {
	body, err := readManagementBody(ctx)
	if err != nil {
		return resourceResult{}, err
	}
	var input invitationRequest
	if err := decodeBody(body, &input); err != nil {
		return resourceResult{}, err
	}
	idempotencyKey := ctx.GetHeader("Idempotency-Key")
	if len(idempotencyKey) < 1 || len(idempotencyKey) > 128 {
		return resourceResult{}, failure(http.StatusBadRequest, "idempotency_key_required")
	}
	requestContext := ctx.Request.Context()
	tenant, config, _, err := management.store.activeConfiguration(requestContext, ownerID, tenantID)
	if err != nil {
		return resourceResult{}, err
	}
	if reason := invitationAvailability(config); reason != invitationAvailable {
		return resourceResult{}, &apiError{
			Status: http.StatusConflict, Code: "management.invitations_not_enabled",
			Details: map[string]string{"unavailable_reason": string(reason)},
		}
	}
	delivery := config.AccountManagement.EmailDelivery
	landingURL := strings.TrimSpace(delivery.PasswordInvitationURL)
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if len(config.AllowedUsers) > 0 && !slices.ContainsFunc(config.AllowedUsers, func(allowed string) bool {
		return strings.EqualFold(strings.TrimSpace(allowed), email)
	}) {
		return resourceResult{}, failure(http.StatusForbidden, "invitation_recipient_not_allowed")
	}
	issued, err := management.invitations.store.IssuePasswordInvitation(requestContext, tenantID, ownerID, idempotencyKey, email, management.now().UTC().Add(invitationLifetime))
	if err != nil {
		return resourceResult{}, err
	}
	invitation := issued.Invitation
	location := TenantsPath + "/" + tenantID + "/" + invitationsSegment + "/" + invitation.ID
	if issued.Token == "" {
		return resourceResult{Status: http.StatusOK, Location: location, Body: invitation}, nil
	}
	link, err := authkit.BuildEmailChallengeURL(landingURL, issued.Token)
	if err != nil {
		return resourceResult{}, err
	}
	dispatchContext, cancelDispatch := context.WithTimeout(requestContext, invitationDispatchLimit)
	notificationStatus, notificationID := management.invitations.send(dispatchContext, delivery, authkit.EmailChallengeRequest{
		TenantID:  tenantID,
		Recipient: invitation.Email,
		PublicURL: link,
		ExpiresAt: invitation.ExpiresAt,
	}, tenant.Name)
	cancelDispatch()
	recordContext, cancel := context.WithTimeout(context.WithoutCancel(requestContext), invitationRecordLimit)
	defer cancel()
	recorded, err := management.invitations.store.RecordPasswordInvitationDelivery(recordContext, tenantID, invitation.ID, notificationStatus, notificationID)
	if err != nil {
		return resourceResult{}, err
	}
	return resourceResult{Status: http.StatusCreated, Location: location, Body: recorded}, nil
}

func mapInvitationError(err error) error {
	switch {
	case errors.Is(err, authkit.ErrAccountNotFound):
		return failure(http.StatusNotFound, "invitation_not_found")
	case errors.Is(err, authkit.ErrAccountExists), errors.Is(err, authkit.ErrPasswordInvitationConflict):
		return failure(http.StatusConflict, "invitation_conflict")
	case errors.Is(err, authkit.ErrPasswordInvitationInvalid):
		return failure(http.StatusBadRequest, "invitation_invalid")
	case errors.Is(err, authkit.ErrAuthenticationRateLimited), errors.Is(err, authkit.ErrTransientCapacity):
		return failure(http.StatusTooManyRequests, "invitation_rate_exceeded")
	default:
		return err
	}
}
