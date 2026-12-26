package authkit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func invitationTenant(tenantID string) clause.Eq {
	return clause.Eq{Column: "tenant_id", Value: tenantID}
}

func invitationAccountConflict(tx *gorm.DB, tenantID, email string) error {
	for _, model := range []any{&databaseAccountRecord{}, &passwordCredentialRecord{}} {
		var count int64
		if err := tx.Model(model).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "user_email", Value: email}).Count(&count).Error; err != nil {
			return err
		}
		if count != 0 {
			return ErrAccountExists
		}
	}
	var count int64
	if err := tx.Model(&databaseAccountIdentityRecord{}).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "provider", Value: accountProviderPassword}).Where(clause.Eq{Column: "provider_id", Value: email}).Count(&count).Error; err != nil {
		return err
	}
	if count != 0 {
		return ErrAccountExists
	}
	return nil
}

// IssuePasswordInvitation durably reserves the recipient and returns the dispatch token only once.
func (store *DatabaseUserStore) IssuePasswordInvitation(ctx context.Context, tenantID, ownerID, key, email string, expiresAt time.Time) (IssuedPasswordInvitation, error) {
	now := store.now().UTC()
	record, err := newPasswordInvitation(tenantID, ownerID, key, email, expiresAt, now)
	if err != nil {
		return IssuedPasswordInvitation{}, err
	}
	var issued IssuedPasswordInvitation
	err = store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockAccountCapacity(tx); err != nil {
			return err
		}
		var previous passwordInvitationRecord
		err := tx.Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "purpose", Value: passwordInvitationPurpose}).Where(clause.Eq{Column: "owner_id", Value: ownerID}).Where(clause.Eq{Column: "idempotency_key", Value: key}).Take(&previous).Error
		if err == nil {
			if previous.Email != record.Email {
				return ErrPasswordInvitationConflict
			}
			issued.Invitation = previous.metadata(now)
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err := admitPasswordInvitation(tx, record, now); err != nil {
			return err
		}
		token, err := record.issueToken()
		if err != nil {
			return err
		}
		if err := tx.Create(&record).Error; err != nil {
			return err
		}
		issued = IssuedPasswordInvitation{Invitation: record.metadata(now), Token: token}
		return nil
	})
	if err != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("password_invitation.issue: %w", err)
	}
	return issued, nil
}

func pendingInvitations(tx *gorm.DB, now time.Time) *gorm.DB {
	return tx.Model(&passwordInvitationRecord{}).Where(clause.Eq{Column: "accepted_at", Value: nil}).Where(clause.Eq{Column: "invalidated_at", Value: nil}).Where(clause.Gt{Column: "expires_at", Value: now})
}

// Manual and application issuance share the capacity lock, pending rows and budgets.
// Either kind replaces a manual invitation that failed before it reached Pingwin.
// The caller's transaction restores that invitation if admission or issuance fails.
func admitPasswordInvitation(tx *gorm.DB, record passwordInvitationRecord, now time.Time) error {
	if err := pendingInvitations(tx, now).Where(invitationTenant(record.TenantID)).Where(clause.Eq{Column: "purpose", Value: passwordInvitationPurpose}).Where(clause.Eq{Column: "email", Value: record.Email}).Where(clause.Eq{Column: "delivery_status", Value: PasswordInvitationDeliveryFailed}).Where(clause.Eq{Column: "notification_id", Value: ""}).Update("invalidated_at", now).Error; err != nil {
		return err
	}
	pending := func() *gorm.DB {
		query := pendingInvitations(tx, now)
		if record.ID != "" {
			query = query.Where(clause.Neq{Column: "id", Value: record.ID})
		}
		return query
	}
	var count int64
	if err := pending().Where(invitationTenant(record.TenantID)).Where(clause.Eq{Column: "email", Value: record.Email}).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return ErrPasswordInvitationConflict
	}
	if err := cleanupDatabaseAccounts(tx, now.Unix()); err != nil {
		return err
	}
	if err := invitationAccountConflict(tx, record.TenantID, record.Email); err != nil {
		return err
	}
	if err := pending().Count(&count).Error; err != nil {
		return err
	}
	if count >= transientGlobalCapacity {
		return ErrTransientCapacity
	}
	if err := pending().Where(invitationTenant(record.TenantID)).Count(&count).Error; err != nil {
		return err
	}
	if count >= transientTenantCapacity {
		return ErrTransientCapacity
	}
	return reservePasswordInvitationBudget(tx, record.TenantID, record.OwnerID, now)
}

func reservePasswordInvitationBudget(tx *gorm.DB, tenantID, ownerID string, now time.Time) error {
	budgets := passwordInvitationBudgets(tenantID, ownerID)
	var retained int64
	if err := tx.Model(&abuseBudgetRecord{}).Count(&retained).Error; err != nil {
		return err
	}
	for _, budget := range budgets {
		var record abuseBudgetRecord
		err := tx.Where(clause.Eq{Column: "key", Value: budget.key}).Take(&record).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if record.ExpiresUnix <= now.Unix() {
			record = abuseBudgetRecord{Key: budget.key, ExpiresUnix: now.Add(time.Minute).Unix()}
		}
		if record.Attempts >= budget.limit {
			return ErrAuthenticationRateLimited
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			retained++
			if retained > maximumAbuseBudgetRecords {
				return ErrAuthenticationRateLimited
			}
		}
		record.Attempts++
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "key"}}, DoUpdates: clause.AssignmentColumns([]string{"attempts", "expires_unix"})}).Create(&record).Error; err != nil {
			return err
		}
	}
	return nil
}

// GetPasswordInvitation retrieves one record without exposing its token digest.
func (store *DatabaseUserStore) GetPasswordInvitation(ctx context.Context, tenantID, invitationID string) (PasswordInvitation, error) {
	var record passwordInvitationRecord
	err := store.db.WithContext(ctx).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "id", Value: invitationID}).Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return PasswordInvitation{}, ErrAccountNotFound
	}
	if err != nil {
		return PasswordInvitation{}, fmt.Errorf("password_invitation.get: %w", err)
	}
	return record.metadata(store.now().UTC()), nil
}

// RecordPasswordInvitationDelivery commits dispatch status without changing the invitation token.
func (store *DatabaseUserStore) RecordPasswordInvitationDelivery(ctx context.Context, tenantID, invitationID string, status PasswordInvitationDeliveryStatus, notificationID string) (PasswordInvitation, error) {
	var record passwordInvitationRecord
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockAccountCapacity(tx); err != nil {
			return err
		}
		if err := tx.Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "purpose", Value: passwordInvitationPurpose}).Where(clause.Eq{Column: "id", Value: invitationID}).Take(&record).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAccountChallengeInvalid
			}
			return err
		}
		if err := invitationDeliveryChange(record, status, notificationID); err != nil {
			return err
		}
		record.DeliveryStatus, record.NotificationID = status, notificationID
		return tx.Model(&passwordInvitationRecord{}).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "id", Value: invitationID}).Updates(map[string]any{"delivery_status": status, "notification_id": notificationID}).Error
	})
	if err != nil {
		return PasswordInvitation{}, fmt.Errorf("password_invitation.delivery: %w", err)
	}
	return record.metadata(store.now().UTC()), nil
}

// ListPasswordInvitations returns newest metadata without token hashes or dispatch tokens.
func (store *DatabaseUserStore) ListPasswordInvitations(ctx context.Context, tenantID string, limit int) ([]PasswordInvitation, error) {
	if limit < 1 || limit > maximumPasswordInvitationListLimit {
		return nil, ErrPasswordInvitationInvalid
	}
	var records []passwordInvitationRecord
	if err := store.db.WithContext(ctx).Where(invitationTenant(tenantID)).Order(clause.OrderByColumn{Column: clause.Column{Name: "created_at"}, Desc: true}).Order(clause.OrderByColumn{Column: clause.Column{Name: "id"}, Desc: true}).Limit(limit).Find(&records).Error; err != nil {
		return nil, fmt.Errorf("password_invitation.list: %w", err)
	}
	result := make([]PasswordInvitation, 0, len(records))
	for _, record := range records {
		result = append(result, record.metadata(store.now().UTC()))
	}
	return result, nil
}

// PreviewPasswordInvitation reads an eligible recipient without consuming its invitation.
func (store *DatabaseUserStore) PreviewPasswordInvitation(ctx context.Context, tenantID, token string, allowedUsers map[string]struct{}) (string, error) {
	if err := store.reserveAuthenticationBudget(ctx, passwordInvitationPreviewOperation, tenantID, "", 60, 30); err != nil {
		return "", fmt.Errorf("password_invitation.preview_budget: %w", err)
	}
	database := store.db.WithContext(ctx)
	record, err := validDatabasePasswordInvitation(database, tenantID, token, store.now().UTC())
	if err != nil {
		return "", fmt.Errorf("password_invitation.preview: %w", err)
	}
	if !isAllowedUser(record.Email, allowedUsers) {
		return "", ErrAccountChallengeInvalid
	}
	if err := invitationAccountConflict(database, tenantID, record.Email); err != nil {
		if errors.Is(err, ErrAccountExists) {
			return "", ErrAccountChallengeInvalid
		}
		return "", fmt.Errorf("password_invitation.preview_account: %w", err)
	}
	return record.Email, nil
}

// CompletePasswordInvitation creates a verified credential and consumes the invitation in one transaction.
func (store *DatabaseUserStore) CompletePasswordInvitation(ctx context.Context, tenantID, token, password string, allowedUsers map[string]struct{}) (AccountProfile, error) {
	_, preflightErr := validDatabasePasswordInvitation(store.db.WithContext(ctx), tenantID, token, store.now().UTC())
	if preflightErr != nil && !errors.Is(preflightErr, ErrAccountChallengeInvalid) {
		return AccountProfile{}, fmt.Errorf("password_invitation.preflight: %w", preflightErr)
	}
	if err := store.reserveAuthenticationBudget(ctx, passwordInvitationAcceptanceOperation, tenantID, "", 60, 30); err != nil {
		return AccountProfile{}, err
	}
	if preflightErr != nil {
		return AccountProfile{}, preflightErr
	}
	passwordHash, err := store.passwordWork.hash(ctx, password)
	if err != nil {
		return AccountProfile{}, err
	}
	var profile AccountProfile
	err = store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockAccountCapacity(tx); err != nil {
			return err
		}
		now := store.now().UTC()
		record, err := validDatabasePasswordInvitation(tx, tenantID, token, now)
		if err != nil {
			return err
		}
		if !isAllowedUser(record.Email, allowedUsers) {
			return ErrPasswordInvitationNotAllowed
		}
		if err := cleanupDatabaseAccounts(tx, now.Unix()); err != nil {
			return err
		}
		if err := invitationAccountConflict(tx, tenantID, record.Email); err != nil {
			return err
		}
		accountID, err := store.newUniqueOpaqueAccountID(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		displayName := defaultDisplayName("", record.Email)
		account := databaseAccountRecord{TenantID: tenantID, AccountID: accountID, UserID: accountID, UserEmail: record.Email, UserDisplayName: displayName, AccountState: accountStateActive, UserRoles: roleList{defaultUserRole}, CreatedAtUnix: now.Unix(), LastUpdatedUnix: now.Unix()}
		if err := tx.Create(&account).Error; err != nil {
			return err
		}
		identity := databaseAccountIdentityRecord{TenantID: tenantID, Provider: accountProviderPassword, ProviderID: record.Email, AccountID: accountID, CreatedAtUnix: now.Unix(), LastUpdatedUnix: now.Unix()}
		if err := tx.Create(&identity).Error; err != nil {
			return err
		}
		credential := passwordCredentialRecord{TenantID: tenantID, UserEmail: record.Email, UserID: accountID, AccountID: accountID, UserDisplayName: displayName, PasswordHash: passwordHash, EmailVerified: true, ManagedByConfig: false, CreatedAtUnix: now.Unix(), LastUpdatedUnix: now.Unix()}
		// Explicit field selection preserves false despite the model's config-seed default.
		if err := tx.Select("*").Create(&credential).Error; err != nil {
			return err
		}
		if err := tx.Model(&passwordCredentialRecord{}).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "user_email", Value: record.Email}).Update("managed_by_config", false).Error; err != nil {
			return err
		}
		if err := tx.Model(&passwordInvitationRecord{}).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "email", Value: record.Email}).Update("account_id", accountID).Error; err != nil {
			return err
		}
		result := tx.Model(&passwordInvitationRecord{}).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "id", Value: record.ID}).Where(clause.Eq{Column: "accepted_at", Value: nil}).Where(clause.Eq{Column: "invalidated_at", Value: nil}).Updates(map[string]any{"accepted_at": now, "account_id": accountID})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrAccountChallengeInvalid
		}
		profile = AccountProfile{UserID: accountID, AccountID: accountID, UserEmail: record.Email, DisplayName: displayName, Roles: []string{defaultUserRole}, State: accountStateActive}
		return nil
	})
	if err != nil {
		return AccountProfile{}, fmt.Errorf("password_invitation.accept: %w", err)
	}
	return profile, nil
}

func validDatabasePasswordInvitation(tx *gorm.DB, tenantID, token string, now time.Time) (passwordInvitationRecord, error) {
	var record passwordInvitationRecord
	err := pendingInvitations(tx, now).Where(invitationTenant(tenantID)).Where(clause.Eq{Column: "token_hash", Value: hashOpaque(strings.TrimSpace(token))}).Where(clause.IN{Column: "purpose", Values: []any{passwordInvitationPurpose, applicationInvitationPurpose}}).Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return passwordInvitationRecord{}, ErrAccountChallengeInvalid
	}
	return record, err
}
