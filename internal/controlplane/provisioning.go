package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/deploymentconfig"
	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const provisioningConfigurationOperation = "configuration.provisioned"

type provisioningInput struct {
	Generation   int64           `json:"generation"`
	Contribution json.RawMessage `json:"contribution"`
}
type provisioningBinding struct {
	TenantID          string        `json:"tenant_id" gorm:"primaryKey"`
	ContributionOwner string        `json:"contribution_owner" gorm:"not null;uniqueIndex:idx_provisioning_contribution,priority:1"`
	ContributionID    string        `json:"contribution_id" gorm:"not null;uniqueIndex:idx_provisioning_contribution,priority:2"`
	Generation        int64         `json:"generation" gorm:"not null"`
	Revision          int64         `json:"revision" gorm:"not null"`
	Digest            string        `json:"-" gorm:"not null"`
	Tenant            *tenantRecord `json:"-" gorm:"foreignKey:TenantID;references:ID"`
}

func (provisioningBinding) TableName() string { return "provisioning_bindings" }
func (store *Store) configurationView(ctx context.Context, id string) (configurationView, error) {
	file, row, err := store.configuration(ctx, id, 0)
	if err != nil {
		return configurationView{}, err
	}
	view := publicConfiguration(file, row)
	var binding provisioningBinding
	err = store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: id}).First(&binding).Error
	if err == nil {
		view.Provisioning = &binding
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return view, err
	}
	return view, nil
}
func (store *Store) saveProvisioning(ctx *gin.Context, tenant tenantRecord, input provisioningInput) (resourceResult, error) {
	if provisioningPrincipal(ctx) == nil {
		return resourceResult{}, failure(403, "provisioning_credential_required")
	}
	if input.Generation < 1 {
		return resourceResult{}, failure(422, "generation_invalid")
	}
	projection, err := deploymentconfig.ResolveContribution(input.Contribution)
	if err != nil {
		return resourceResult{}, failure(422, "contribution_invalid")
	}
	if projection.Tenant.ID != tenant.ID {
		return resourceResult{}, failure(422, "contribution_tenant_mismatch")
	}
	var canonical any
	if err := json.Unmarshal(input.Contribution, &canonical); err != nil {
		return resourceResult{}, failure(400, "contribution_invalid")
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return resourceResult{}, err
	}
	digest := store.digest(encoded)
	currentFile, current, err := store.configuration(ctx.Request.Context(), tenant.ID, 0)
	if err != nil {
		return resourceResult{}, err
	}
	var binding provisioningBinding
	err = store.db.Where(clause.Eq{Column: "tenant_id", Value: tenant.ID}).First(&binding).Error
	if err == nil {
		if binding.ContributionOwner != projection.Owner || binding.ContributionID != projection.ContributionID {
			return resourceResult{}, failure(409, "contribution_binding_conflict")
		}
		if binding.Revision != current.Revision {
			return resourceResult{}, failure(412, "provisioning_revision_conflict")
		}
		if input.Generation < binding.Generation {
			return resourceResult{}, failure(409, "generation_conflict")
		}
		if input.Generation == binding.Generation {
			if binding.Digest != digest {
				return resourceResult{}, failure(409, "generation_conflict")
			}
			view, err := store.configurationView(ctx.Request.Context(), tenant.ID)
			return resourceResult{Status: 200, Body: view, ETag: configETag(current.Revision)}, err
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return resourceResult{}, err
	}
	if tenant.State == "suspended" {
		return resourceResult{}, failure(409, "tenant_suspended")
	}
	next := projection.Tenant
	next.PasswordAuth.Policy = currentFile.PasswordAuth.Policy
	next.SignInPolicy = currentFile.SignInPolicy
	if !projection.AllowedUsersDeclared {
		next.AllowedUsers = currentFile.AllowedUsers
	}
	if tenant.ActiveRevision != nil {
		active, _, err := store.configuration(ctx.Request.Context(), tenant.ID, *tenant.ActiveRevision)
		if err != nil {
			return resourceResult{}, err
		}
		effective, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{active}})
		if err != nil {
			return resourceResult{}, err
		}
		proposed, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{next}})
		if err != nil {
			return resourceResult{}, configurationValidationFailure(err)
		}
		currentTenant, nextTenant := effective.Tenants()[0], proposed.Tenants()[0]
		if !bytes.Equal(currentTenant.SigningKey(), nextTenant.SigningKey()) || currentTenant.SessionCookieName() != nextTenant.SessionCookieName() || currentTenant.RefreshCookieName() != nextTenant.RefreshCookieName() || currentTenant.CookieDomain() != nextTenant.CookieDomain() {
			return resourceResult{}, failure(409, "validator_contract_conflict")
		}
		next.RequireTenantHeader = active.RequireTenantHeader
		next.AllowInsecureHTTP = active.AllowInsecureHTTP
	}

	local := false
	for _, raw := range next.TenantOrigins {
		address, err := url.Parse(raw)
		if err != nil {
			return resourceResult{}, failure(422, "origin_invalid")
		}
		if address.Hostname() == "localhost" || address.Hostname() == "127.0.0.1" || address.Hostname() == "::1" {
			local = true
		}
	}
	if tenant.ActiveRevision == nil {
		next.RequireTenantHeader = local
		if local {
			next.AllowInsecureHTTP = true
		}
	}
	revision := current.Revision + 1
	if err := store.saveConfiguration(ctx.Request.Context(), next, revision, "gateway-draft"); err != nil {
		return resourceResult{}, err
	}
	if err := store.db.Model(&configurationRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenant.ID}, clause.Eq{Column: "revision", Value: revision}).Updates(map[string]any{"api_base_url": current.APIBaseURL, "local_development": local, "operator_integration": true}).Error; err != nil {
		return resourceResult{}, err
	}
	binding = provisioningBinding{TenantID: tenant.ID, ContributionOwner: projection.Owner, ContributionID: projection.ContributionID, Generation: input.Generation, Revision: revision, Digest: digest}
	// A contribution and a tenant have one stable binding across credential replacement.
	if err := store.db.Where(clause.Eq{Column: "tenant_id", Value: tenant.ID}).Delete(&provisioningBinding{}).Error; err != nil {
		return resourceResult{}, err
	}
	if err := store.db.Create(&binding).Error; err != nil {
		return resourceResult{}, failure(409, "contribution_binding_conflict")
	}
	if err := store.audit(ctx.Request.Context(), tenant.OwnerAccountID, tenant.ID, provisioningConfigurationOperation, "succeeded", revision); err != nil {
		return resourceResult{}, err
	}
	view, err := store.configurationView(ctx.Request.Context(), tenant.ID)
	return resourceResult{Status: 200, Body: view, ETag: configETag(revision)}, err
}

// keepsNonPolicySettings reports whether the input changes no setting outside the owner policies.
func keepsNonPolicySettings(file tenants.FileTenant, record configurationRecord, input configurationInput) bool {
	currentSessionTTL, _ := time.ParseDuration(file.SessionTTL)
	nextSessionTTL, _ := time.ParseDuration(input.SessionTTL)
	currentRefreshTTL, _ := time.ParseDuration(file.RefreshTTL)
	nextRefreshTTL, _ := time.ParseDuration(input.RefreshTTL)
	return input.GoogleWebClientID == file.GoogleWebClientID &&
		slices.Equal(input.FrontendOrigins, file.TenantOrigins) &&
		input.APIBaseURL == record.APIBaseURL &&
		input.LocalDevelopment == record.LocalDevelopment &&
		nextSessionTTL == currentSessionTTL &&
		nextRefreshTTL == currentRefreshTTL
}

// provisioningBound reports whether a provisioning contribution owns the tenant's configuration.
func (store *Store) provisioningBound(ctx context.Context, tenantID string) (bool, error) {
	var count int64
	err := store.db.WithContext(ctx).Model(&provisioningBinding{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}).Count(&count).Error
	return count > 0, err
}

func (store *Store) ownerPolicyBindingMayAdvance(ctx context.Context, tenantID string, revision int64) (bool, error) {
	var binding provisioningBinding
	err := store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: tenantID}).Take(&binding).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return binding.Revision == revision, nil
}

func (store *Store) advanceOwnerPolicyBinding(ctx context.Context, tenantID string, revision int64) error {
	update := store.db.WithContext(ctx).Model(&provisioningBinding{}).
		Where(clause.Eq{Column: "tenant_id", Value: tenantID}).
		Where(clause.Eq{Column: "revision", Value: revision - 1}).
		Update("revision", revision)
	if update.Error != nil {
		return update.Error
	}
	if update.RowsAffected != 1 {
		return failure(412, "provisioning_revision_conflict")
	}
	return nil
}
