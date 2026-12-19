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

const refreshTokenTableName = "refresh_tokens"

// DatabaseRefreshTokenStore persists rotating refresh tokens using GORM.
type DatabaseRefreshTokenStore struct {
	db               *gorm.DB
	driverLabel      string
	databaseIdentity string
	now              func() time.Time
}

// Driver exposes the selected database driver label.
func (store *DatabaseRefreshTokenStore) Driver() string {
	return store.driverLabel
}

type refreshTokenRecord struct {
	TokenID       string `gorm:"column:token_id;primaryKey"`
	TenantID      string `gorm:"column:tenant_id;index;not null"`
	UserID        string `gorm:"column:user_id;index;not null"`
	TokenHash     string `gorm:"column:token_hash;uniqueIndex;not null"`
	ExpiresUnix   int64  `gorm:"column:expires_unix;index;index:idx_refresh_root_expiry,priority:2;not null"`
	RevokedAtUnix int64  `gorm:"column:revoked_at_unix;not null;default:0"`
	// RotatedAtUnix records the use of the token for its successor. A revocation leaves it unchanged.
	RotatedAtUnix   int64  `gorm:"column:rotated_at_unix;not null;default:0"`
	PreviousTokenID string `gorm:"column:previous_token_id;index:idx_refresh_root_expiry,priority:1;not null;default:''"`
	// RootTokenID names the first token of the rotation chain. Every token of one family shares it.
	RootTokenID  string `gorm:"column:root_token_id;index:idx_refresh_family;not null"`
	IssuedAtUnix int64  `gorm:"column:issued_at_unix;not null"`
}

func (refreshTokenRecord) TableName() string {
	return refreshTokenTableName
}

// NewDatabaseRefreshTokenStore constructs a GORM-backed store.
func NewDatabaseRefreshTokenStore(ctx context.Context, databaseURL string) (*DatabaseRefreshTokenStore, error) {
	databaseHandle, driverLabel, openErr := openDatabase(ctx, databaseURL, refreshStoreErrorPrefix)
	if openErr != nil {
		return nil, openErr
	}
	return &DatabaseRefreshTokenStore{
		db:               databaseHandle,
		driverLabel:      driverLabel,
		databaseIdentity: hashOpaque(databaseURL),
		now:              time.Now,
	}, nil
}

// Issue inserts a new refresh token record and returns its identifiers.
func (store *DatabaseRefreshTokenStore) Issue(ctx context.Context, tenantID string, applicationUserID string, expiresUnix int64, previousTokenID string) (string, string, error) {
	now := store.now().UTC()
	tokenID := newRefreshTokenID(now)
	opaqueToken, hashValue, randomErr := generateRefreshOpaque()
	if randomErr != nil {
		return "", "", fmt.Errorf("refresh_store.issue.%s: %w", store.driverLabel, randomErr)
	}
	record := refreshTokenRecord{
		TenantID:        tenantID,
		TokenID:         tokenID,
		UserID:          applicationUserID,
		TokenHash:       hashValue,
		ExpiresUnix:     expiresUnix,
		RevokedAtUnix:   0,
		PreviousTokenID: previousTokenID,
		RootTokenID:     tokenID,
		IssuedAtUnix:    now.Unix(),
	}
	var rotationErr error
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
			return err
		}
		if err := cleanupDatabaseRefresh(tx, now.Unix()); err != nil {
			return err
		}
		rotationErr = checkTransientCapacity(tx, &refreshTokenRecord{}, tenantID, refreshTenantCapacity, refreshGlobalCapacity)
		if errors.Is(rotationErr, ErrTransientCapacity) {
			return nil
		}
		if rotationErr != nil {
			return rotationErr
		}
		if err := RequireActiveAccountWrite(ctx, tx, tenantID, applicationUserID); err != nil {
			return err
		}
		if previousTokenID != "" {
			if err := lockRefreshFamily(tx, tenantID, previousTokenID).Error; err != nil {
				return err
			}
			// The locks can wait for another transaction, so the rotation and its window use a new clock read.
			rotationUnix := store.now().UTC().Unix()
			result := tx.Model(&refreshTokenRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_id", Value: previousTokenID}, clause.Eq{Column: "user_id", Value: applicationUserID}, clause.Eq{Column: "revoked_at_unix", Value: 0}, clause.Eq{Column: "rotated_at_unix", Value: 0}, clause.Gt{Column: "expires_unix", Value: rotationUnix}).Update("rotated_at_unix", rotationUnix)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				rotationErr = resolveRefreshReuse(tx, tenantID, applicationUserID, previousTokenID, rotationUnix)
				if errors.Is(rotationErr, ErrRefreshTokenOverlap) || errors.Is(rotationErr, ErrRefreshTokenRevoked) {
					return nil
				}
				return rotationErr
			}
			var previous refreshTokenRecord
			if err := tx.Select("root_token_id").Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_id", Value: previousTokenID}).Take(&previous).Error; err != nil {
				return err
			}
			record.RootTokenID = previous.RootTokenID
		}
		return tx.Create(&record).Error
	})
	if err != nil {
		return "", "", fmt.Errorf("refresh_store.issue.%s: %w", store.driverLabel, err)
	}
	if rotationErr != nil {
		return "", "", rotationErr
	}
	return tokenID, opaqueToken, nil
}

// Validate locates a refresh token by its opaque value.
func (store *DatabaseRefreshTokenStore) Validate(ctx context.Context, tenantID string, tokenOpaque string) (string, string, int64, error) {
	if strings.TrimSpace(tokenOpaque) == "" {
		return "", "", 0, fmt.Errorf("refresh_store.validate.%s: %w", store.driverLabel, ErrRefreshTokenEmptyOpaque)
	}
	hashValue := hashOpaque(tokenOpaque)
	var record refreshTokenRecord
	err := store.db.WithContext(ctx).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_hash", Value: hashValue}).Take(&record).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			if cleanupErr := store.CleanupExpired(ctx, store.now().Unix()); cleanupErr != nil {
				return "", "", 0, cleanupErr
			}
			return "", "", 0, fmt.Errorf("refresh_store.validate.%s: %w", store.driverLabel, ErrRefreshTokenNotFound)
		}
		return "", "", 0, fmt.Errorf("refresh_store.validate.%s: %w", store.driverLabel, err)
	}
	if cleanupErr := store.CleanupExpired(ctx, store.now().Unix()); cleanupErr != nil {
		return "", "", 0, cleanupErr
	}
	now := store.now().UTC()
	if record.RevokedAtUnix != 0 || record.RotatedAtUnix != 0 {
		var reuse error
		if err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
				return err
			}
			if err := lockRefreshFamily(tx, tenantID, record.TokenID).Error; err != nil {
				return err
			}
			reuse = resolveRefreshReuse(tx, tenantID, record.UserID, record.TokenID, store.now().UTC().Unix())
			if errors.Is(reuse, ErrRefreshTokenOverlap) || errors.Is(reuse, ErrRefreshTokenRevoked) {
				return nil
			}
			return reuse
		}); err != nil {
			return "", "", 0, fmt.Errorf("refresh_store.reuse.%s: %w", store.driverLabel, err)
		}
		if errors.Is(reuse, ErrRefreshTokenOverlap) {
			return record.UserID, record.TokenID, record.ExpiresUnix, nil
		}
		return "", "", 0, fmt.Errorf("refresh_store.validate.%s: %w", store.driverLabel, ErrRefreshTokenRevoked)
	}
	if record.ExpiresUnix <= now.Unix() {
		return "", "", 0, fmt.Errorf("refresh_store.validate.%s: %w", store.driverLabel, ErrRefreshTokenExpired)
	}
	return record.UserID, record.TokenID, record.ExpiresUnix, nil
}

// resolveRefreshReuse classifies a token that cannot rotate and revokes its family unless the token
// overlaps its rotation. It returns ErrRefreshTokenOverlap, ErrRefreshTokenRevoked, or a database error.
// Call it after lockRefreshFamily in the same transaction.
func resolveRefreshReuse(tx *gorm.DB, tenantID, userID, tokenID string, nowUnix int64) error {
	var records []refreshTokenRecord
	if err := tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_id", Value: tokenID}, clause.Eq{Column: "user_id", Value: userID}, clause.Eq{Column: "revoked_at_unix", Value: 0}).Limit(1).Find(&records).Error; err != nil {
		return err
	}
	if len(records) == 1 && insideRefreshOverlap(records[0].RotatedAtUnix, nowUnix) {
		var successors int64
		if err := tx.Model(&refreshTokenRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "previous_token_id", Value: tokenID}, clause.Eq{Column: "revoked_at_unix", Value: 0}, clause.Eq{Column: "rotated_at_unix", Value: 0}).Count(&successors).Error; err != nil {
			return err
		}
		if successors == 1 {
			return ErrRefreshTokenOverlap
		}
	}
	if err := revokeRefreshFamily(tx, tenantID, tokenID, nowUnix).Error; err != nil {
		return err
	}
	return ErrRefreshTokenRevoked
}

// lockRefreshFamily serializes rotations and reuse revocation on the immutable root.
// One write statement acquires the root lock before later reads on both SQLite and PostgreSQL.
func lockRefreshFamily(tx *gorm.DB, tenantID, tokenID string) *gorm.DB {
	return tx.Model(&refreshTokenRecord{}).
		Where(clause.Eq{Column: "tenant_id", Value: tenantID}, inSubquery("token_id", familyRoot(tx, tenantID, tokenID))).
		Update("issued_at_unix", clause.Column{Name: "issued_at_unix"})
}

// revokeRefreshFamily revokes every token that shares the root of tokenID.
// Run it as a separate statement after lockRefreshFamily in the same transaction. On PostgreSQL
// READ COMMITTED, the separate statement sees a rotation that committed while the lock waited.
func revokeRefreshFamily(tx *gorm.DB, tenantID, tokenID string, nowUnix int64) *gorm.DB {
	return tx.Model(&refreshTokenRecord{}).
		Where(clause.Eq{Column: "tenant_id", Value: tenantID}, inSubquery("root_token_id", familyRoot(tx, tenantID, tokenID))).
		Update("revoked_at_unix", nowUnix)
}

// familyRoot selects the root token ID of one token.
func familyRoot(tx *gorm.DB, tenantID, tokenID string) *gorm.DB {
	return newSubquery(tx).Model(&refreshTokenRecord{}).Select("root_token_id").Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_id", Value: tokenID})
}

// Revoke marks the family of a refresh token as revoked. The token can have rotated after the caller
// read it, so a revocation of one row would leave its successor active.
func (store *DatabaseRefreshTokenStore) Revoke(ctx context.Context, tenantID string, tokenID string) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
			return err
		}
		if err := lockRefreshFamily(tx, tenantID, tokenID).Error; err != nil {
			return err
		}
		var record refreshTokenRecord
		err := tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "token_id", Value: tokenID}).Take(&record).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrRefreshTokenNotFound
		}
		if err != nil {
			return err
		}
		if record.RevokedAtUnix != 0 {
			return ErrRefreshTokenAlreadyRevoked
		}
		return revokeRefreshFamily(tx, tenantID, tokenID, store.now().UTC().Unix()).Error
	})
	if err != nil {
		return fmt.Errorf("refresh_store.revoke.%s: %w", store.driverLabel, err)
	}
	return nil
}

// RevokeUser marks all unrevoked refresh tokens for an application user as revoked. The capacity lock
// orders it with rotations, so it revokes a concurrent successor and cannot deadlock on family rows.
func (store *DatabaseRefreshTokenStore) RevokeUser(ctx context.Context, tenantID string, applicationUserID string) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
			return err
		}
		return tx.Model(&refreshTokenRecord{}).
			Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "user_id", Value: applicationUserID}, clause.Eq{Column: "revoked_at_unix", Value: 0}).
			Update("revoked_at_unix", store.now().UTC().Unix()).Error
	})
	if err != nil {
		return fmt.Errorf("refresh_store.revoke_user.%s: %w", store.driverLabel, err)
	}
	return nil
}

// RevokeTenantSessions participates in the tenant suspension transaction. Call it before the other
// writes of that transaction, because it takes the refresh capacity lock first.
func RevokeTenantSessions(ctx context.Context, db *gorm.DB, tenantID string) error {
	if err := lockTransientCapacity(db.WithContext(ctx), refreshStoreErrorPrefix); err != nil {
		return fmt.Errorf("refresh_store.suspend tenant=%s: %w", tenantID, err)
	}
	if err := db.WithContext(ctx).Model(&refreshTokenRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "revoked_at_unix", Value: 0}).Update("revoked_at_unix", time.Now().UTC().Unix()).Error; err != nil {
		return fmt.Errorf("refresh_store.suspend tenant=%s: %w", tenantID, err)
	}
	return nil
}

// PurgeUser removes all application refresh-token rows for one tenant and user.
func (store *DatabaseRefreshTokenStore) PurgeUser(ctx context.Context, tenantID, userID string) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
			return err
		}
		return tx.Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "user_id", Value: userID}).Delete(&refreshTokenRecord{}).Error
	})
	if err != nil {
		return fmt.Errorf("refresh_store.user_purge: %w", err)
	}
	return nil
}

// ErasureDatabaseIdentity identifies the selected database without disclosing its URL.
func (store *DatabaseRefreshTokenStore) ErasureDatabaseIdentity() string {
	return store.databaseIdentity
}

// CleanupExpired removes whole refresh families after every retained member expires.
func (store *DatabaseRefreshTokenStore) CleanupExpired(ctx context.Context, nowUnix int64) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, refreshStoreErrorPrefix); err != nil {
			return err
		}
		return cleanupDatabaseRefresh(tx, nowUnix)
	})
	if err != nil {
		return fmt.Errorf("refresh_store.cleanup: %w", err)
	}
	return nil
}

func cleanupDatabaseRefresh(tx *gorm.DB, nowUnix int64) error {
	var expiredRoots []refreshTokenRecord
	if err := tx.Select("token_id").Where(clause.Eq{Column: "previous_token_id", Value: ""}, clause.Lte{Column: "expires_unix", Value: nowUnix}).Limit(1).Find(&expiredRoots).Error; err != nil {
		return err
	}
	if len(expiredRoots) == 0 {
		return nil
	}
	return deleteExpiredRefreshFamilies(tx, nowUnix).Error
}

// deleteExpiredRefreshFamilies deletes the families in which no token is live. Both sides consider
// only families whose root expired, so the statement reads those families instead of the whole table.
// root_token_id is not null, so NOT IN is exact.
func deleteExpiredRefreshFamilies(tx *gorm.DB, nowUnix int64) *gorm.DB {
	expiredRootIDs := func() *gorm.DB {
		return newSubquery(tx).Model(&refreshTokenRecord{}).Select("token_id").Where(clause.Eq{Column: "previous_token_id", Value: ""}, clause.Lte{Column: "expires_unix", Value: nowUnix})
	}
	live := newSubquery(tx).Model(&refreshTokenRecord{}).Select("root_token_id").Where(clause.Gt{Column: "expires_unix", Value: nowUnix}, inSubquery("root_token_id", expiredRootIDs()))
	return tx.Where(clause.Lte{Column: "expires_unix", Value: nowUnix}, inSubquery("root_token_id", expiredRootIDs()), notInSubquery("root_token_id", live)).Delete(&refreshTokenRecord{})
}
