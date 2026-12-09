package authkit

import (
	"context"
	"fmt"

	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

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
