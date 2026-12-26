package controlplane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/invitationmodel"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const applicationInvitationTokenPrefix = "tauthi_"

type applicationInvitationPolicyView struct {
	Enabled              bool   `json:"enabled"`
	CredentialConfigured bool   `json:"credential_configured"`
	Version              int64  `json:"version"`
	Credential           string `json:"credential,omitempty"`
}

func applicationInvitationPolicyETag(version int64) string {
	return fmt.Sprintf(`"application-invitations-%d"`, version)
}

// The response and the replay receipt never share a pointer to the credential.
func invitationPolicyResult(issuer invitationmodel.Issuer, token string) resourceResult {
	metadata := applicationInvitationPolicyView{Enabled: issuer.Enabled, CredentialConfigured: issuer.Digest != "", Version: issuer.Version}
	response := metadata
	response.Credential = token
	return resourceResult{Status: http.StatusOK, Body: response, ReceiptBody: metadata, ETag: applicationInvitationPolicyETag(issuer.Version)}
}

// Reading an unconfigured tenant must not create an issuer. The first successful
// owner mutation assigns its permanent ID, even when rotation precedes opt-in.
func (store *Store) ownerInvitationIssuer(ctx context.Context, owner, tenantID string) (invitationmodel.Issuer, error) {
	ownerErr := store.db.WithContext(ctx).Where(clause.Eq{Column: "id", Value: owner}, clause.Eq{Column: "state", Value: "active"}).Take(&Owner{}).Error
	if errors.Is(ownerErr, gorm.ErrRecordNotFound) {
		return invitationmodel.Issuer{}, failure(http.StatusForbidden, "operation_denied")
	}
	if ownerErr != nil {
		return invitationmodel.Issuer{}, fmt.Errorf("check invitation owner for tenant %s: %w", tenantID, ownerErr)
	}
	tenant, err := store.tenant(ctx, owner, tenantID)
	if err != nil {
		return invitationmodel.Issuer{}, err
	}
	if _, err = store.app(ctx, owner, tenant.AppID); err != nil {
		return invitationmodel.Issuer{}, err
	}
	var issuer invitationmodel.Issuer
	err = store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: tenantID}).Take(&issuer).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return invitationmodel.Issuer{TenantID: tenantID, AppID: tenant.AppID, OwnerAccountID: owner, Version: 1}, nil
	}
	if err != nil {
		return invitationmodel.Issuer{}, fmt.Errorf("read invitation issuer for tenant %s: %w", tenantID, err)
	}
	if issuer.AppID != tenant.AppID || issuer.OwnerAccountID != owner {
		return invitationmodel.Issuer{}, failure(http.StatusNotFound, "tenant_not_found")
	}
	return issuer, nil
}

func (store *Store) applicationInvitationPolicy(ctx context.Context, owner, tenantID string) (resourceResult, error) {
	issuer, err := store.ownerInvitationIssuer(ctx, owner, tenantID)
	if err != nil {
		return resourceResult{}, err
	}
	return invitationPolicyResult(issuer, ""), nil
}

// writeApplicationInvitationPolicy runs inside the owner mutation transaction.
// A rotation changes only the digest, so outstanding requests keep their issuer.
func (management *Management) writeApplicationInvitationPolicy(ctx *gin.Context, store *Store, owner, tenantID string, data []byte) (resourceResult, error) {
	var input struct {
		Action string `json:"action"`
	}
	if err := decodeBody(data, &input); err != nil {
		return resourceResult{}, err
	}
	request := ctx.Request.Context()
	issuer, err := store.ownerInvitationIssuer(request, owner, tenantID)
	if err != nil {
		return resourceResult{}, err
	}
	if err := requireMatch(ctx.GetHeader("If-Match"), applicationInvitationPolicyETag(issuer.Version)); err != nil {
		return resourceResult{}, err
	}

	var token string
	switch input.Action {
	case "enable":
		issuer.Enabled = true
	case "disable":
		issuer.Enabled = false
	case "rotate":
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			return resourceResult{}, fmt.Errorf("issue application invitation credential: %w", err)
		}
		token = applicationInvitationTokenPrefix + hex.EncodeToString(entropy[:])
		issuer.Digest = store.digest([]byte(token))
	case "revoke":
		issuer.Digest = ""
	default:
		return resourceResult{}, failure(http.StatusUnprocessableEntity, "application_invitation_action_invalid")
	}
	issuer.Version++
	db := store.db.WithContext(request)
	var result *gorm.DB
	if issuer.ID == "" {
		issuer.ID = newID()
		result = db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "tenant_id"}}, DoNothing: true}).Create(&issuer)
	} else {
		result = db.Model(&invitationmodel.Issuer{}).Where(
			clause.Eq{Column: "tenant_id", Value: tenantID},
			clause.Eq{Column: "owner_account_id", Value: owner},
			clause.Eq{Column: "app_id", Value: issuer.AppID},
			clause.Eq{Column: "id", Value: issuer.ID},
			clause.Eq{Column: "version", Value: issuer.Version - 1},
		).Updates(map[string]any{"version": issuer.Version, "enabled": issuer.Enabled, "digest": issuer.Digest})
	}
	if result.Error != nil {
		return resourceResult{}, fmt.Errorf("update invitation issuer for tenant %s: %w", tenantID, result.Error)
	}
	if result.RowsAffected != 1 {
		return resourceResult{}, failure(http.StatusPreconditionFailed, "revision_conflict")
	}
	if err := store.audit(request, owner, tenantID, "application_invitations."+input.Action, "succeeded", issuer.Version); err != nil {
		return resourceResult{}, fmt.Errorf("audit application invitations for tenant %s: %w", tenantID, err)
	}
	return invitationPolicyResult(issuer, token), nil
}
