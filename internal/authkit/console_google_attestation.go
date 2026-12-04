package authkit

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const consoleGoogleAttestationMigration = "console_google_email_attestation"

type retainedConsoleOwnerSubject struct {
	Subject string `gorm:"primaryKey"`
}

func (retainedConsoleOwnerSubject) TableName() string { return "owner_login_bindings" }

// ConfirmConsoleGoogleIdentity records a verified email for a matching active console account within the caller's transaction.
func ConfirmConsoleGoogleIdentity(ctx context.Context, tx *gorm.DB, publicSubject string, identity GoogleAccountIdentity) (bool, error) {
	verified, err := normalizeAccountProviderIdentity(googleProviderIdentity(identity))
	if err != nil {
		return false, nil
	}
	db := tx.WithContext(ctx)
	activeAccount := db.Model(&databaseAccountRecord{}).Select("account_id").Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "user_id", Value: publicSubject},
		clause.Eq{Column: "account_state", Value: accountStateActive},
	)
	result := db.Model(&databaseAccountIdentityRecord{}).Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "account_id", Value: []any{activeAccount}},
		clause.Eq{Column: "provider", Value: verified.Provider},
		clause.Eq{Column: "provider_id", Value: verified.Subject},
	).Update("verified_email", verified.UserEmail)
	if result.Error != nil {
		return false, fmt.Errorf("account.console_google_attestation.confirm: %w", result.Error)
	}
	return result.RowsAffected == 1, nil
}

// ConfirmConsoleGoogleIdentity records a verified Google email for a matching active console account.
func (store *DatabaseUserStore) ConfirmConsoleGoogleIdentity(ctx context.Context, publicSubject string, identity GoogleAccountIdentity) (bool, error) {
	return ConfirmConsoleGoogleIdentity(ctx, store.db, publicSubject, identity)
}

// BackfillConsoleGoogleAttestations records provider evidence from retained Google-only owner accounts once.
func (store *DatabaseUserStore) BackfillConsoleGoogleAttestations(ctx context.Context, issuer string) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Claim the migration before reading. A failed backfill rolls back the claim.
		marker := schemaMigrationRecord{StoreName: consoleGoogleAttestationMigration, Version: 1}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&marker)
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}
		var owners []retainedConsoleOwnerSubject
		return tx.Where(
			clause.Eq{Column: "issuer", Value: issuer},
			clause.Eq{Column: "console_tenant_id", Value: tenants.ConsoleTenantID},
		).FindInBatches(&owners, 100, func(batch *gorm.DB, _ int) error {
			for _, owner := range owners {
				if err := backfillGoogleIdentityEmail(batch, owner.Subject); err != nil {
					return err
				}
			}
			return nil
		}).Error
	})
	if err != nil {
		return fmt.Errorf("account.console_google_attestation.migrate: %w", err)
	}
	return nil
}

func backfillGoogleIdentityEmail(tx *gorm.DB, subject string) error {
	var account databaseAccountRecord
	if err := tx.Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "user_id", Value: subject},
		clause.Eq{Column: "account_state", Value: accountStateActive},
	).Take(&account).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	var identities []databaseAccountIdentityRecord
	if err := tx.Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "account_id", Value: account.AccountID},
	).Limit(2).Find(&identities).Error; err != nil {
		return err
	}
	if len(identities) != 1 || identities[0].Provider != accountProviderGoogle || identities[0].VerifiedEmail != "" {
		return nil
	}
	var profile userProfileRecord
	if err := tx.Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "user_id", Value: subject},
	).Take(&profile).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	email, err := normalizePasswordEmail(profile.UserEmail)
	if err != nil || !strings.EqualFold(email, account.UserEmail) {
		return nil
	}
	return tx.Model(&identities[0]).Update("verified_email", email).Error
}

// ConsoleGoogleVerifiedEmails returns current Google attestations keyed by active console public subjects.
func (store *DatabaseUserStore) ConsoleGoogleVerifiedEmails(ctx context.Context, subjects []string) (map[string][]string, error) {
	emails := make(map[string][]string, len(subjects))
	if len(subjects) == 0 {
		return emails, nil
	}
	var accounts []databaseAccountRecord
	query := store.db.WithContext(ctx)
	if err := query.Select("account_id", "user_id").Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "account_state", Value: accountStateActive},
		clause.Eq{Column: "user_id", Value: subjects},
	).Find(&accounts).Error; err != nil {
		return nil, fmt.Errorf("account.console_google_attestation.accounts: %w", err)
	}
	if len(accounts) == 0 {
		return emails, nil
	}
	accountIDs := make([]string, 0, len(accounts))
	subjectByAccount := make(map[string]string, len(accounts))
	for _, account := range accounts {
		accountIDs = append(accountIDs, account.AccountID)
		subjectByAccount[account.AccountID] = account.UserID
	}
	var identities []databaseAccountIdentityRecord
	if err := query.Select("account_id", "verified_email").Where(
		clause.Eq{Column: "tenant_id", Value: tenants.ConsoleTenantID},
		clause.Eq{Column: "provider", Value: accountProviderGoogle},
		clause.Eq{Column: "account_id", Value: accountIDs},
		clause.Neq{Column: "verified_email", Value: ""},
	).Find(&identities).Error; err != nil {
		return nil, fmt.Errorf("account.console_google_attestation.identities: %w", err)
	}
	for _, identity := range identities {
		subject := subjectByAccount[identity.AccountID]
		emails[subject] = append(emails[subject], identity.VerifiedEmail)
	}
	return emails, nil
}

func consoleGoogleVerifiedEmail(tenantID string, identity AccountProviderIdentity) string {
	if tenantID == tenants.ConsoleTenantID && identity.Provider == accountProviderGoogle {
		return identity.UserEmail
	}
	return ""
}
