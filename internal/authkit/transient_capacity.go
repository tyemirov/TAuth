package authkit

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrTransientCapacity means the retained transient state reached its storage ceiling.
var ErrTransientCapacity = errors.New("auth.transient_capacity")

const transientTenantCapacity = 1000
const transientGlobalCapacity = 10000
const refreshTenantCapacity = 100000
const refreshGlobalCapacity = 1000000

type transientCapacityLock struct {
	Category string `gorm:"primaryKey"`
}

func (transientCapacityLock) TableName() string { return "auth_transient_capacity_locks" }
func lockTransientCapacity(tx *gorm.DB, category string) error {
	result := tx.Model(&transientCapacityLock{}).Where(clause.Eq{Column: "category", Value: category}).Update("category", category)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return fmt.Errorf("capacity lock missing: %s", category)
	}
	return nil
}
func checkTransientCapacity(tx *gorm.DB, model interface{}, tenantID string, tenantCap, globalCap int64) error {
	var total, tenant int64
	if err := tx.Model(model).Count(&total).Error; err != nil {
		return err
	}
	if err := tx.Model(model).Where(clause.Eq{Column: "tenant_id", Value: tenantID}).Count(&tenant).Error; err != nil {
		return err
	}
	if total >= globalCap || tenant >= tenantCap {
		return ErrTransientCapacity
	}
	return nil
}
func (store *memoryNonceStore) CleanupExpired(ctx context.Context, nowUnix int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.cleanupExpiredLocked(nowUnix)
	return nil
}
func (store *memoryNonceStore) cleanupExpiredLocked(nowUnix int64) {
	for tenant, entries := range store.entries {
		for token, expiry := range entries {
			if expiry.Unix() <= nowUnix {
				delete(entries, token)
			}
		}
		if len(entries) == 0 {
			delete(store.entries, tenant)
		}
	}
}

// CleanupExpired removes all expired nonce records.
func (store *DatabaseNonceStore) CleanupExpired(ctx context.Context, nowUnix int64) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, nonceStoreErrorPrefix); err != nil {
			return err
		}
		return tx.Where(clause.Lte{Column: "expires_unix", Value: nowUnix}).Delete(&nonceRecord{}).Error
	})
	if err != nil {
		return fmt.Errorf("nonce_store.cleanup: %w", err)
	}
	return nil
}

func (store *MemoryPasswordCredentialStore) cleanupExpiredLocked(nowUnix int64) {
	for tenant, accounts := range store.accounts {
		for id, account := range accounts {
			if account.state != accountStatePendingVerification {
				continue
			}
			expired, live := false, false
			for _, challenge := range store.challenges[tenant] {
				if challenge.accountID == id && challenge.kind == accountChallengeEmailVerification {
					if challenge.expiresUnix <= nowUnix {
						expired = true
					}
					if challenge.expiresUnix > nowUnix && !challenge.consumed {
						live = true
					}
				}
			}
			if !expired || live {
				continue
			}
			removable := false
			protected := false
			for _, credential := range store.tenants[tenant] {
				if credential.accountID == id && (credential.verified || credential.managedByConfig) {
					protected = true
				}
				if credential.accountID == id && !credential.verified && !credential.managedByConfig {
					removable = true
				}
			}
			if removable && !protected {
				delete(accounts, id)
				for email, credential := range store.tenants[tenant] {
					if credential.accountID == id && !credential.verified && !credential.managedByConfig {
						delete(store.tenants[tenant], email)
					}
				}
			}
		}
	}
	for _, challenges := range store.challenges {
		for hash, challenge := range challenges {
			if challenge.expiresUnix <= nowUnix || challenge.consumed {
				delete(challenges, hash)
			}
		}
	}
	for key, record := range store.abuseBudgets {
		if record.ExpiresUnix <= nowUnix {
			delete(store.abuseBudgets, key)
		}
	}
	for key, record := range store.passwordFailures {
		if record.ExpiresUnixNano <= nowUnix*1000000000 {
			delete(store.passwordFailures, key)
		}
	}
}

// CleanupExpired removes expired account challenges, abandoned signups, and abuse state.
func (store *MemoryPasswordCredentialStore) CleanupExpired(ctx context.Context, nowUnix int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.cleanupExpiredLocked(nowUnix)
	return nil
}
func (store *MemoryPasswordCredentialStore) checkAccountCapacityLocked(tenantID string, signup bool) error {
	total, tenant, pendingTotal, pendingTenant := 0, 0, 0, 0
	for storedTenant, challenges := range store.challenges {
		total += len(challenges)
		if storedTenant == tenantID {
			tenant += len(challenges)
		}
	}
	if total >= transientGlobalCapacity || tenant >= transientTenantCapacity {
		return ErrTransientCapacity
	}
	if signup {
		for storedTenant, accounts := range store.accounts {
			for _, account := range accounts {
				if account.state == accountStatePendingVerification {
					pendingTotal++
					if storedTenant == tenantID {
						pendingTenant++
					}
				}
			}
		}
		if pendingTotal >= transientGlobalCapacity || pendingTenant >= transientTenantCapacity {
			return ErrTransientCapacity
		}
	}
	return nil
}
func lockAccountCapacity(tx *gorm.DB) error {
	return tx.Model(&abuseBudgetLock{}).Where(clause.Eq{Column: "id", Value: 1}).Update("id", 1).Error
}

const cleanupAccountBatchSize = 250

func cleanupDatabaseAccounts(tx *gorm.DB, nowUnix int64) error {
	eligibleAccounts := func() *gorm.DB {
		// Negated subqueries select only non-NULL keys, so negated membership matches absence of a matching row.
		// Only pending accounts can be swept, so protection is checked only for them.
		pendingAccounts := newSubquery(tx).Model(&databaseAccountRecord{}).Select("tenant_id", "account_id").Where(clause.Eq{Column: "account_state", Value: accountStatePendingVerification})
		protectedCredentials := newSubquery(tx).Model(&passwordCredentialRecord{}).Select("tenant_id", "account_id").Where(clause.Neq{Column: "tenant_id", Value: nil}, clause.Neq{Column: "account_id", Value: nil}, clause.Or(clause.Eq{Column: "email_verified", Value: true}, clause.Eq{Column: "managed_by_config", Value: true}), inSubquery(accountKeyColumns, pendingAccounts))
		pendingCredentials := newSubquery(tx).Model(&passwordCredentialRecord{}).Select("tenant_id", "account_id").Where(clause.Eq{Column: "email_verified", Value: false}, clause.Eq{Column: "managed_by_config", Value: false})
		expiredEvidence := newSubquery(tx).Model(&databaseAccountChallengeRecord{}).Select("tenant_id", "account_id").Where(clause.Eq{Column: "challenge_kind", Value: accountChallengeEmailVerification}, clause.Lte{Column: "expires_unix", Value: nowUnix})
		liveChallenges := newSubquery(tx).Model(&databaseAccountChallengeRecord{}).Select("tenant_id", "account_id").Where(clause.Neq{Column: "tenant_id", Value: nil}, clause.Eq{Column: "challenge_kind", Value: accountChallengeEmailVerification}, clause.Eq{Column: "consumed_at_unix", Value: 0}, clause.Gt{Column: "expires_unix", Value: nowUnix})
		return tx.Model(&databaseAccountRecord{}).Where(clause.Eq{Column: "account_state", Value: accountStatePendingVerification}, notInSubquery(accountKeyColumns, protectedCredentials), inSubquery(accountKeyColumns, pendingCredentials), inSubquery(accountKeyColumns, expiredEvidence), notInSubquery(accountKeyColumns, liveChallenges))
	}
	for {
		var abandoned []databaseAccountRecord
		if err := eligibleAccounts().Select("tenant_id", "account_id").Order(clause.OrderByColumn{Column: clause.Column{Name: "tenant_id"}}).Order(clause.OrderByColumn{Column: clause.Column{Name: "account_id"}}).Limit(cleanupAccountBatchSize).Find(&abandoned).Error; err != nil {
			return err
		}
		if len(abandoned) == 0 {
			break
		}
		keys := make([][]any, len(abandoned))
		for index, account := range abandoned {
			keys[index] = []any{account.TenantID, account.AccountID}
		}
		// Recheck eligibility in the deletion statement. Concurrent durable account changes remain authoritative.
		if err := eligibleAccounts().Where(accountKeyValues(keys)).Delete(&databaseAccountRecord{}).Error; err != nil {
			return err
		}
		// A credential belongs to this sweep only after its pending account was removed.
		retainedAccounts := newSubquery(tx).Model(&databaseAccountRecord{}).Select("tenant_id", "account_id").Where(clause.Neq{Column: "tenant_id", Value: nil}, clause.Neq{Column: "account_id", Value: nil}, accountKeyValues(keys))
		if err := tx.Where(accountKeyValues(keys), clause.Eq{Column: "email_verified", Value: false}, clause.Eq{Column: "managed_by_config", Value: false}, notInSubquery(accountKeyColumns, retainedAccounts)).Delete(&passwordCredentialRecord{}).Error; err != nil {
			return err
		}
	}

	if err := tx.Where(clause.Or(clause.Lte{Column: "expires_unix", Value: nowUnix}, clause.Neq{Column: "consumed_at_unix", Value: 0})).Delete(&databaseAccountChallengeRecord{}).Error; err != nil {
		return err
	}
	if err := tx.Where(clause.Lte{Column: "expires_unix", Value: nowUnix}).Delete(&abuseBudgetRecord{}).Error; err != nil {
		return err
	}
	return tx.Where(clause.Lte{Column: "expires_unix_nano", Value: nowUnix * 1000000000}).Delete(&passwordFailureRecord{}).Error
}

// CleanupExpired removes expired account challenges, abandoned signups, and abuse state.
func (store *DatabaseUserStore) CleanupExpired(ctx context.Context, nowUnix int64) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockAccountCapacity(tx); err != nil {
			return err
		}
		return cleanupDatabaseAccounts(tx, nowUnix)
	})
	if err != nil {
		return fmt.Errorf("account.cleanup: %w", err)
	}
	return nil
}
func checkDatabaseAccountCapacity(tx *gorm.DB, tenantID string, signup bool) error {
	if err := checkTransientCapacity(tx, &databaseAccountChallengeRecord{}, tenantID, transientTenantCapacity, transientGlobalCapacity); err != nil {
		return err
	}
	if signup {
		var total, tenant int64
		query := tx.Model(&databaseAccountRecord{}).Where(clause.Eq{Column: "account_state", Value: accountStatePendingVerification})
		if err := query.Count(&total).Error; err != nil {
			return err
		}
		if err := query.Where(clause.Eq{Column: "tenant_id", Value: tenantID}).Count(&tenant).Error; err != nil {
			return err
		}
		if total >= transientGlobalCapacity || tenant >= transientTenantCapacity {
			return ErrTransientCapacity
		}
	}
	return nil
}
func validateSignupRequest(request AccountPasswordRequest) (string, error) {
	email, err := normalizePasswordEmail(request.UserEmail)
	if err != nil {
		return "", ErrPasswordCredentialInvalid
	}
	if request.Password == "" {
		return "", ErrPasswordCredentialInvalid
	}
	return email, nil
}

func isAccountAdmissionError(err error) bool {
	return errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrAccountDisabled) || errors.Is(err, ErrAccountNotFound) || errors.Is(err, ErrAccountExists)
}
