package authkit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type databaseAccountErasure struct {
	AccountState         string                    `gorm:"not null;default:retained"`
	NotificationAudience string                    `gorm:"-"`
	ProviderSnapshot     bool                      `gorm:"not null;default:false"`
	Providers            []databaseErasureProvider `gorm:"-"`
	UserID               *string
	OperationID          string  `gorm:"primaryKey"`
	TenantID             string  `gorm:"uniqueIndex:idx_erasure_account;uniqueIndex:idx_erasure_status"`
	AccountID            *string `gorm:"uniqueIndex:idx_erasure_account"`
	StatusHash           string  `gorm:"uniqueIndex:idx_erasure_status;not null"`
	State                string  `gorm:"index;not null"`
	Reason               string  `gorm:"not null"`
	Phase                string  `gorm:"not null"`
	LeaseToken           string  `gorm:"not null"`
	LeaseUntilUnix       int64   `gorm:"not null"`
	NextAttemptUnix      int64   `gorm:"index;not null"`
	AttemptCount         int     `gorm:"not null"`
	CreatedUnix          int64   `gorm:"not null"`
	UpdatedUnix          int64   `gorm:"not null"`
	ExpiresUnix          int64   `gorm:"index;not null"`
}

func (databaseAccountErasure) TableName() string { return "account_erasures" }

func (store *DatabaseUserStore) erasureByKey(ctx context.Context, tenantID, keyHash string) (databaseAccountErasure, error) {
	var job databaseAccountErasure
	now := store.now().UTC().Unix()
	err := store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "status_hash", Value: keyHash}, clause.Or(clause.Eq{Column: "expires_unix", Value: 0}, clause.Gt{Column: "expires_unix", Value: now})).Take(&job).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return job, errErasureNotFound
	}
	if err != nil {
		return job, fmt.Errorf("account.erasure.status: %w", err)
	}
	if err := store.db.WithContext(ctx).Where(clause.Eq{Column: "operation_id", Value: job.OperationID}).Order(clause.OrderByColumn{Column: clause.Column{Name: "provider"}}).Find(&job.Providers).Error; err != nil {
		return job, err
	}
	return job, nil
}

func (store *DatabaseUserStore) beginAccountErasure(ctx context.Context, tenantID, userID, keyHash, notificationAudience string) (databaseAccountErasure, error) {
	operationID, err := newOpaqueAccountID()
	if err != nil {
		return databaseAccountErasure{}, err
	}
	now := store.now().UTC().Unix()
	var job databaseAccountErasure
	err = store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// The first write obtains the database reservation before the account reads.
		changed := tx.Model(&databaseAccountRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "user_id", Value: userID}, clause.IN{Column: "account_state", Values: []any{accountStateActive, accountStateDisabled, accountStateDisabling}}).Update("account_state", accountStateErasing)
		if changed.Error != nil {
			return changed.Error
		}
		if changed.RowsAffected != 1 {
			lookup := tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "status_hash", Value: keyHash}, clause.Or(clause.Eq{Column: "expires_unix", Value: 0}, clause.Gt{Column: "expires_unix", Value: now})).Take(&job).Error
			if lookup == nil {
				return nil
			}
			if !errors.Is(lookup, gorm.ErrRecordNotFound) {
				return lookup
			}
			lookup = tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "user_id", Value: userID}, clause.Neq{Column: "account_id", Value: nil}).Take(&job).Error
			if lookup == nil {
				return errErasureKeyConflict
			}
			if !errors.Is(lookup, gorm.ErrRecordNotFound) {
				return lookup
			}
			return ErrAccountNotActive
		}
		profile, profileErr := store.accountProfileForUserWithTx(ctx, tx, tenantID, userID)
		if profileErr != nil {
			return profileErr
		}
		accountID := profile.AccountID
		lookup := tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "account_id", Value: accountID}).Take(&job).Error
		if lookup == nil {
			if job.StatusHash != keyHash {
				return errErasureKeyConflict
			}
			return nil
		}
		if !errors.Is(lookup, gorm.ErrRecordNotFound) {
			return lookup
		}
		var configured int64
		passwordEmails := newSubquery(tx).Model(&databaseAccountIdentityRecord{}).Select("provider_id").Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "account_id", Value: accountID}, clause.Eq{Column: "provider", Value: accountProviderPassword})
		if err := tx.Model(&passwordCredentialRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "managed_by_config", Value: true}, clause.Or(clause.Eq{Column: "account_id", Value: accountID}, inSubquery("user_email", passwordEmails))).Count(&configured).Error; err != nil {
			return err
		}
		if configured != 0 {
			return errErasureConfigured
		}
		job = databaseAccountErasure{UserID: &userID, OperationID: operationID, TenantID: tenantID, AccountID: &accountID, StatusHash: keyHash, AccountState: erasureAccountRetained, NotificationAudience: notificationAudience, ProviderSnapshot: true, State: erasurePending, Phase: erasureProviderPhase, CreatedUnix: now, UpdatedUnix: now}
		if err := tx.Create(&job).Error; err != nil {
			return err
		}
		return store.captureErasureProviders(ctx, tx, job)
	})
	if err != nil {
		return databaseAccountErasure{}, fmt.Errorf("account.erasure.begin: %w", err)
	}
	return job, nil
}

func (store *DatabaseUserStore) claimErasure(ctx context.Context, operationID string) (databaseAccountErasure, bool, error) {
	token, err := newOpaqueAccountID()
	if err != nil {
		return databaseAccountErasure{}, false, err
	}
	now := store.now().UTC().Unix()
	changed := store.db.WithContext(ctx).Model(&databaseAccountErasure{}).Where(clause.Eq{Column: "operation_id", Value: operationID}, clause.Neq{Column: "state", Value: erasureCompleted}, clause.Lte{Column: "next_attempt_unix", Value: now}, clause.Lte{Column: "lease_until_unix", Value: now}).
		Updates(map[string]any{"state": erasureRunning, "reason": "", "lease_token": token, "lease_until_unix": now + int64(erasureLeaseTTL/time.Second), "updated_unix": now})
	if changed.Error != nil {
		return databaseAccountErasure{}, false, fmt.Errorf("account.erasure.claim: %w", changed.Error)
	}
	if changed.RowsAffected != 1 {
		return databaseAccountErasure{}, false, nil
	}
	var job databaseAccountErasure
	if err := store.db.WithContext(ctx).Where(clause.Eq{Column: "operation_id", Value: operationID}, clause.Eq{Column: "lease_token", Value: token}).Take(&job).Error; err != nil {
		return job, false, fmt.Errorf("account.erasure.claim_read: %w", err)
	}
	return job, true, nil
}

func (store *DatabaseUserStore) advanceErasure(ctx context.Context, job databaseAccountErasure, next string) error {
	now := store.now().UTC().Unix()
	changed := store.db.WithContext(ctx).Model(&databaseAccountErasure{}).Where(clause.Eq{Column: "operation_id", Value: job.OperationID}, clause.Eq{Column: "state", Value: erasureRunning}, clause.Eq{Column: "lease_token", Value: job.LeaseToken}, clause.Gt{Column: "lease_until_unix", Value: now}).
		Updates(map[string]any{"phase": next, "lease_until_unix": now + int64(erasureLeaseTTL/time.Second), "updated_unix": now})
	if changed.Error != nil {
		return fmt.Errorf("account.erasure.phase_advance: %w", changed.Error)
	}
	if changed.RowsAffected != 1 {
		return errErasureLeaseLost
	}
	return nil
}

func (store *DatabaseUserStore) blockErasure(ctx context.Context, job databaseAccountErasure, reason string) error {
	now := store.now().UTC().Unix()
	attempts := job.AttemptCount + 1
	exponent := attempts - 1
	if exponent > 7 {
		exponent = 7
	}
	backoff := int64(erasureScanInterval/time.Second) << exponent
	if backoff > 3600 {
		backoff = 3600
	}
	changed := store.db.WithContext(ctx).Model(&databaseAccountErasure{}).Where(clause.Eq{Column: "operation_id", Value: job.OperationID}, clause.Eq{Column: "state", Value: erasureRunning}, clause.Eq{Column: "lease_token", Value: job.LeaseToken}).
		Updates(map[string]any{"state": erasureBlocked, "reason": reason, "attempt_count": attempts, "lease_token": "", "lease_until_unix": 0, "next_attempt_unix": now + backoff, "updated_unix": now})
	if changed.Error != nil {
		return fmt.Errorf("account.erasure.block: %w", changed.Error)
	}
	if changed.RowsAffected != 1 {
		return errErasureLeaseLost
	}
	return nil
}

func (store *DatabaseUserStore) completeAccountErasure(ctx context.Context, job databaseAccountErasure) error {
	now := store.now().UTC().Unix()
	return store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		fenced := tx.Model(&databaseAccountErasure{}).Where(clause.And(
			clause.Eq{Column: "operation_id", Value: job.OperationID},
			clause.Eq{Column: "state", Value: erasureRunning},
			clause.Eq{Column: "phase", Value: erasureUserPhase},
			clause.Eq{Column: "lease_token", Value: job.LeaseToken},
			clause.Gt{Column: "lease_until_unix", Value: now},
		)).Update("updated_unix", now)
		if fenced.Error != nil {
			return fenced.Error
		}
		if fenced.RowsAffected != 1 {
			return errErasureLeaseLost
		}
		accountID := *job.AccountID
		profile, err := store.accountProfileWithTx(ctx, tx, job.TenantID, accountID)
		if err != nil {
			return err
		}
		// Remove the account's accepted link and recipient history in this tenant.
		recipient := clause.Or(clause.Eq{Column: "account_id", Value: accountID}, clause.Eq{Column: "email", Value: normalizeUserEmail(profile.UserEmail)})
		invitations := newSubquery(tx).Model(&passwordInvitationRecord{}).Select("id").Where(invitationTenant(job.TenantID), recipient)
		if err := tx.Where(invitationTenant(job.TenantID), inSubquery("invitation_id", invitations)).Delete(&applicationInvitationAttempt{}).Error; err != nil {
			return fmt.Errorf("account.erasure.invitation_attempt_purge: %w", err)
		}
		if err := tx.Where(invitationTenant(job.TenantID), recipient).Delete(&passwordInvitationRecord{}).Error; err != nil {
			return fmt.Errorf("account.erasure.invitation_purge: %w", err)
		}
		models := []struct {
			model   any
			subject string
		}{
			{&databaseAppleGrant{}, "account_id"}, {&githubTransaction{}, "account_id"}, {&databaseAccountChallengeRecord{}, "account_id"}, {&passwordCredentialRecord{}, "account_id"}, {&databaseAccountIdentityRecord{}, "account_id"}, {&databaseGitHubCredential{}, "user_id"}, {&userProfileRecord{}, "user_id"}, {&databaseAccountRecord{}, "account_id"},
		}
		for _, model := range models {
			subject := accountID
			if model.subject == "user_id" {
				subject = profile.UserID
			}
			if err := tx.Where(clause.Eq{Column: "tenant_id", Value: job.TenantID}).Where(clause.Eq{Column: model.subject, Value: subject}).Delete(model.model).Error; err != nil {
				return fmt.Errorf("account.erasure.user_purge: %w", err)
			}
		}
		return tx.Model(&databaseAccountErasure{}).Where(clause.Eq{Column: "operation_id", Value: job.OperationID}).Where(clause.Eq{Column: "lease_token", Value: job.LeaseToken}).
			Updates(map[string]any{"account_state": erasureAccountRemoved, "phase": erasureRevokePhase, "account_id": nil, "user_id": nil, "updated_unix": now}).Error
	})
}

func (store *DatabaseUserStore) cleanupErasureReceipts(ctx context.Context) error {
	now := store.now().UTC().Unix()
	if err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		expiredOperations := func() *gorm.DB {
			return newSubquery(tx).Model(&databaseAccountErasure{}).Select("operation_id").Where(clause.Eq{Column: "state", Value: erasureCompleted}, clause.Gt{Column: "expires_unix", Value: 0}, clause.Lte{Column: "expires_unix", Value: now})
		}
		if err := tx.Where(inSubquery("operation_id", expiredOperations())).Delete(&databaseErasureProvider{}).Error; err != nil {
			return err
		}
		if err := tx.Where(inSubquery("operation_id", expiredOperations())).Delete(&databaseAppleErasureSubject{}).Error; err != nil {
			return err
		}
		return tx.Where(clause.Eq{Column: "state", Value: erasureCompleted}, clause.Gt{Column: "expires_unix", Value: 0}, clause.Lte{Column: "expires_unix", Value: now}).Delete(&databaseAccountErasure{}).Error
	}); err != nil {
		return fmt.Errorf("account.erasure.receipt_cleanup: %w", err)
	}
	return nil
}
