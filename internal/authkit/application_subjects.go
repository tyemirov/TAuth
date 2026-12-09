package authkit

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ResolveAccountForUser resolves one exact application subject to its internal account.
func (store *DatabaseUserStore) ResolveAccountForUser(ctx context.Context, tenantID, userID string) (AccountProfile, error) {
	return store.accountProfileForUserWithTx(ctx, store.db, tenantID, userID)
}

func (store *DatabaseUserStore) accountProfileForUserWithTx(ctx context.Context, db *gorm.DB, tenantID, userID string) (AccountProfile, error) {
	var record databaseAccountRecord
	err := db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "user_id", Value: userID}).Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AccountProfile{}, ErrAccountNotFound
	}
	if err != nil {
		return AccountProfile{}, fmt.Errorf("account.public_subject: %w", err)
	}
	return store.accountProfileWithTx(ctx, db, tenantID, record.AccountID)
}
