package controlplane

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/invitationapi"
	"github.com/tyemirov/tauth/internal/invitationmodel"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Service requests cannot select the sender, landing page, or recipient at release.
type applicationInvitationRequest struct {
	app, tenant, digest, id, key, email string
}

type invitationAccess struct {
	issuer    invitationmodel.Issuer
	readiness invitationReadiness
}

func (a invitationAccess) enabled() bool {
	return a.issuer.Enabled && a.readiness.enabled && !a.readiness.tenant.SuspensionPending
}

// Deliberately enumerate the public fields. Notification identifiers and the
// secret used for delivery are private to the authentication service.
type applicationInvitationView struct {
	ID                string                                   `json:"id"`
	Email             string                                   `json:"email"`
	CreatedAt         time.Time                                `json:"created_at"`
	ExpiresAt         time.Time                                `json:"expires_at"`
	AcceptedAt        *time.Time                               `json:"accepted_at,omitempty"`
	DeliveryStatus    authkit.PasswordInvitationDeliveryStatus `json:"delivery_status"`
	DeliveryAttemptID string                                   `json:"delivery_attempt_id,omitempty"`
	Expired           bool                                     `json:"expired"`
	Enabled           bool                                     `json:"enabled"`
}

func (management *Management) mountApplicationInvitations(router *gin.Engine, config authkit.ServerConfig) {
	// Management requests are outside the suspension drain barrier. Never take
	// the management write lock from a route that pins a runtime snapshot.
	collection := invitationapi.CollectionPath(":app", ":tenant")
	mount := func(path, methods string) {
		router.Any(path, func(ctx *gin.Context) {
			ctx.Header("Cache-Control", managementCacheControl)
			ctx.Header("Allow", methods)
			if ctx.Request.Method == http.MethodOptions {
				ctx.Status(http.StatusNoContent)
				return
			}
			if !strings.Contains(", "+methods+",", ", "+ctx.Request.Method+",") {
				respondError(ctx, failure(http.StatusMethodNotAllowed, "method_not_allowed"))
				return
			}
			if !config.TransportPolicy.IsHTTPS(ctx.Request) {
				respondError(ctx, failure(http.StatusForbidden, "https_required"))
				return
			}
			req, err := management.store.bindApplicationInvitation(ctx)
			if err != nil {
				respondError(ctx, err)
				return
			}
			if management.invitations == nil {
				respondError(ctx, failure(409, "application_invitations_disabled"))
				return
			}
			result, err := management.applicationInvitation(ctx.Request.Context(), req)
			if err != nil {
				respondError(ctx, mapInvitationError(err))
				return
			}
			respond(ctx, result)
		})
	}
	mount(collection, "POST, OPTIONS")
	mount(collection+"/:invitation", "GET, HEAD, OPTIONS")
	mount(collection+"/:invitation/releases", "POST, OPTIONS")
}

func (store *Store) bindApplicationInvitation(ctx *gin.Context) (applicationInvitationRequest, error) {
	var req applicationInvitationRequest
	header := ctx.Request.Header
	if len(header.Values("Origin")) > 0 || len(header.Values("Cookie")) > 0 || len(header.Values("Sec-Fetch-Site")) > 0 {
		return req, failure(403, "invitation_browser_denied")
	}
	token, ok := strings.CutPrefix(header.Get("Authorization"), "Bearer ")
	if !ok || len(header.Values("Authorization")) != 1 || !strings.HasPrefix(token, applicationInvitationTokenPrefix) || len(token) != len(applicationInvitationTokenPrefix)+64 {
		return req, failure(401, "invitation_credential_invalid")
	}
	req.digest = store.digest([]byte(token))
	req.app, req.tenant, req.id = ctx.Param("app"), ctx.Param("tenant"), ctx.Param("invitation")
	if ctx.Request.URL.RawQuery != "" {
		return req, failure(400, "query_invalid")
	}
	if ctx.Request.Method != http.MethodPost {
		return req, nil
	}
	req.key = header.Get("Idempotency-Key")
	if len(header.Values("Idempotency-Key")) != 1 || !invitationapi.ValidKey(req.key) {
		return req, failure(400, "idempotency_key_required")
	}
	body, err := readManagementBody(ctx)
	if err != nil {
		return req, err
	}
	if req.id != "" {
		var empty *struct{}
		if err := decodeBody(body, &empty); err != nil || empty == nil {
			return req, failure(400, "body_invalid")
		}
	} else {
		var in invitationRequest
		if err := decodeBody(body, &in); err != nil {
			return req, err
		}
		req.email = in.Email
	}
	return req, nil
}

// Bind the credential to the current owner and app even if a tenant changes
// hands. The caller sees the same denial for a missing, revoked or wrong grant.
func (store *Store) invitationAccess(ctx context.Context, req applicationInvitationRequest) (invitationAccess, error) {
	var access invitationAccess
	denied := failure(401, "invitation_credential_invalid")
	err := store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: req.tenant}, clause.Eq{Column: "app_id", Value: req.app}).Take(&access.issuer).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return access, denied
	}
	if err != nil {
		return access, err
	}
	if subtle.ConstantTimeCompare([]byte(access.issuer.Digest), []byte(req.digest)) != 1 {
		return access, denied
	}
	var owner Owner
	err = store.db.WithContext(ctx).Where(clause.Eq{Column: "id", Value: access.issuer.OwnerAccountID}, clause.Eq{Column: "state", Value: "active"}).Take(&owner).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return access, denied
	}
	if err != nil {
		return access, err
	}
	if _, err := store.app(ctx, owner.ID, req.app); err != nil {
		return access, err
	}
	access.readiness, err = store.invitationReadiness(ctx, owner.ID, req.tenant)
	if err != nil {
		return access, err
	}
	if access.readiness.tenant.AppID != req.app {
		return access, denied
	}
	if req.key != "" && !access.enabled() {
		return access, failure(409, "application_invitations_disabled")
	}
	return access, nil
}

// The read transaction closes before any Pingwin request. Writes authenticate
// again after taking the same database lock as owner and configuration changes.
func (management *Management) readApplicationInvitation(ctx context.Context, req applicationInvitationRequest) (invitationAccess, authkit.PasswordInvitation, error) {
	var access invitationAccess
	var current authkit.PasswordInvitation
	err := management.store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		access, err = management.store.local(tx).invitationAccess(ctx, req)
		if err != nil || req.id == "" {
			return err
		}
		current, err = authkit.GetApplicationInvitation(tx, req.tenant, access.issuer.ID, req.id, req.key, management.now().UTC())
		return err
	})
	return access, current, err
}

func (management *Management) applicationInvitation(ctx context.Context, req applicationInvitationRequest) (resourceResult, error) {
	access, current, err := management.readApplicationInvitation(ctx, req)
	if err != nil {
		return resourceResult{}, err
	}
	observed := current.DeliveryStatus
	if current.NotificationID != "" && current.AcceptedAt == nil && !current.Expired && access.readiness.active.AccountManagement.EmailDelivery.APIKey != "" &&
		(observed == authkit.PasswordInvitationDeliveryQueued || observed == authkit.PasswordInvitationDeliveryUncertain) &&
		management.invitations.lookup != nil && (req.key == "" || req.key != current.AttemptID) {
		observed = management.invitations.lookup(ctx, access.readiness.active.AccountManagement.EmailDelivery, req.tenant, current.NotificationID)
	}
	status := http.StatusOK
	if req.key == "" {
		current.DeliveryStatus = observed
	} else {
		var issued authkit.IssuedPasswordInvitation
		access, issued, err = management.writeApplicationInvitation(ctx, req, current, observed)
		if err != nil {
			return resourceResult{}, err
		}
		current = issued.Invitation
		if current.Created || issued.Token != "" {
			status = http.StatusCreated
		}
		if issued.Token != "" {
			current, err = management.dispatchApplicationInvitation(ctx, access, issued)
			if err != nil {
				return resourceResult{}, err
			}
		}
	}
	view := applicationInvitationView{
		ID: current.ID, Email: current.Email, CreatedAt: current.CreatedAt, ExpiresAt: current.ExpiresAt,
		AcceptedAt: current.AcceptedAt, Expired: current.Expired, Enabled: access.enabled(),
		DeliveryStatus: current.DeliveryStatus, DeliveryAttemptID: current.AttemptID,
	}
	return resourceResult{Status: status, Body: view, Location: invitationapi.CollectionPath(req.app, req.tenant) + "/" + current.ID}, nil
}

func (management *Management) writeApplicationInvitation(ctx context.Context, req applicationInvitationRequest, prior authkit.PasswordInvitation, observed authkit.PasswordInvitationDeliveryStatus) (invitationAccess, authkit.IssuedPasswordInvitation, error) {
	management.mutation.Lock()
	defer management.mutation.Unlock()
	var access invitationAccess
	var issued authkit.IssuedPasswordInvitation
	err := management.store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockManagementWriters(tx); err != nil {
			return err
		}
		store := management.store.local(tx)
		var err error
		access, err = store.invitationAccess(ctx, req)
		if err != nil {
			return err
		}
		now := management.now().UTC()
		allowed := authkit.AllowedUserLookup(access.readiness.active.AllowedUsers)
		if req.id == "" {
			issued.Invitation, err = authkit.RegisterApplicationInvitation(tx, req.tenant, access.issuer.ID, req.key, req.email, allowed, now)
			return err
		}
		// An explicit replacement can consume a confirmed failure. A lookup
		// timeout or a stale receipt can never authorize a second email.
		if observed == authkit.PasswordInvitationDeliveryFailed && prior.DeliveryStatus != observed {
			current, err := authkit.GetApplicationInvitation(tx, req.tenant, access.issuer.ID, req.id, req.key, now)
			if err != nil {
				return err
			}
			if current.AttemptID == prior.AttemptID {
				if _, err := authkit.RecordApplicationDelivery(tx, req.tenant, access.issuer.ID, req.id, prior.AttemptID, observed, prior.NotificationID, now); err != nil {
					return err
				}
			}
		}
		issued, err = authkit.ReleaseApplicationInvitation(tx, req.tenant, access.issuer.ID, req.id, req.key, allowed, now)
		return err
	})
	return access, issued, err
}

func (management *Management) dispatchApplicationInvitation(ctx context.Context, access invitationAccess, issued authkit.IssuedPasswordInvitation) (authkit.PasswordInvitation, error) {
	delivery := access.readiness.active.AccountManagement.EmailDelivery
	tenant := access.readiness.tenant
	inv := issued.Invitation
	link, err := authkit.BuildEmailChallengeURL(strings.TrimSpace(delivery.PasswordInvitationURL), issued.Token)
	if err != nil {
		return authkit.PasswordInvitation{}, err
	}
	// The attempt is committed, so neither its delivery nor its receipt depends
	// on the caller's connection or on a credential rotated during delivery.
	dispatch, cancel := context.WithTimeout(context.WithoutCancel(ctx), invitationDispatchLimit)
	status, notificationID := management.invitations.send(dispatch, delivery, authkit.EmailChallengeRequest{TenantID: tenant.ID, Recipient: inv.Email, PublicURL: link, ExpiresAt: inv.ExpiresAt}, tenant.Name)
	cancel()
	record, stop := context.WithTimeout(context.WithoutCancel(ctx), invitationRecordLimit)
	defer stop()
	var updated authkit.PasswordInvitation
	err = management.store.db.WithContext(record).Transaction(func(tx *gorm.DB) error {
		var err error
		updated, err = authkit.RecordApplicationDelivery(tx, tenant.ID, access.issuer.ID, inv.ID, inv.AttemptID, status, notificationID, management.now().UTC())
		return err
	})
	return updated, err
}
