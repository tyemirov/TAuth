// Package databaseschema owns the schema migration sequence of the TAuth database. All six stores
// (control, refresh, user, nonce, OAuth, and GitHub login) share this one sequence.
//
// The package uses only frozen model copies, so every store package and its tests can apply the
// sequence. Callers supply the current models for the schema check.
package databaseschema

import (
	"fmt"
	"strings"

	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/tyemirov/tauth/internal/schemamigration"
	"gorm.io/gorm"
)

const (
	baselineMigrationID          = "202612110000_baseline_v2_2_38"
	dropDeploymentMigrationsID   = "202612110001_drop_deployment_migrations"
	refreshRotationID            = "202612190000_refresh_rotation"
	applicationInvitationsID     = "202612200000_application_invitations"
	requireHTTPSID               = "202701020000_require_https"
	refreshRotationField         = "RotatedAtUnix"
	deploymentMigrationsTable    = "deployment_migrations"
	legacyStoreNameColumn        = "store_name"
	historyIDField               = "ID"
	legacyStoreVersionsCondition = "the database has per-store schema versions from v2.2.38 or earlier"
	migrationIDSeparator         = ", "
)

// legacyStoreVersion is the per-store schema version table that v2.2.38 and earlier kept under the
// migration history name.
type legacyStoreVersion struct {
	StoreName string `gorm:"column:store_name;primaryKey"`
	Version   int    `gorm:"column:version;not null"`
}

func (legacyStoreVersion) TableName() string { return schemamigration.HistoryTable }

// Migrations returns the ordered TAuth schema migrations. Append new schema migrations. Do not
// change, move, or remove a released schema migration. encryptionKey decrypts stored tenant
// configurations. A database without them, and a comparison of migration IDs, need no key.
func Migrations(encryptionKey string) []*gormigrate.Migration {
	return []*gormigrate.Migration{
		{ID: baselineMigrationID, Migrate: migrateBaseline},
		{ID: dropDeploymentMigrationsID, Migrate: dropDeploymentMigrations},
		{ID: refreshRotationID, Migrate: addRefreshRotation},
		{ID: applicationInvitationsID, Migrate: addApplicationInvitations},
		{ID: requireHTTPSID, Migrate: requireHTTPS(encryptionKey)},
	}
}

// Migrate applies the pending TAuth schema migrations in transaction. It does not run the schema
// check against the current models; use MigrateAndCheck for that.
//
// A database from v2.2.38 or earlier keeps per-store schema versions in a table with the migration
// history name and no migration ID column. Migrate drops that table first, and the baseline schema
// migration then checks the schema that those versions described. Remove this adoption step when
// the baseline schema migration is folded.
func Migrate(transaction *gorm.DB, encryptionKey string) error {
	if err := dropLegacyStoreVersions(transaction); err != nil {
		return err
	}
	return schemamigration.ApplyMigrations(transaction, Migrations(encryptionKey))
}

// MigrateAndCheck applies the pending TAuth schema migrations in transaction, rejects a recorded
// schema migration that the sequence does not contain, and compares the resulting schema with models.
func MigrateAndCheck(transaction *gorm.DB, encryptionKey string, models []interface{}) error {
	if err := Migrate(transaction, encryptionKey); err != nil {
		return err
	}
	return schemamigration.Verify(transaction, Migrations(encryptionKey), models)
}

// Initialize applies the TAuth schema migrations to a new database and compares the result with
// models. A new database has no tables. For any other database, Initialize runs Verify.
func Initialize(transaction *gorm.DB, models []interface{}) error {
	tables, err := transaction.Migrator().GetTables()
	if err != nil {
		return fmt.Errorf("list tables: %w", err)
	}
	if len(tables) == 0 {
		return MigrateAndCheck(transaction, "", models)
	}
	return Verify(transaction, models)
}

// Verify compares the migration history with the TAuth sequence and the schema with models.
// It changes nothing.
func Verify(database *gorm.DB, models []interface{}) error {
	if hasLegacyStoreVersions(database) {
		return fmt.Errorf("%w: %s (%s)", schemamigration.ErrPendingMigrations, strings.Join(migrationIDs(), migrationIDSeparator), legacyStoreVersionsCondition)
	}
	return schemamigration.Verify(database, Migrations(""), models)
}

func migrationIDs() []string {
	migrations := Migrations("")
	ids := make([]string, 0, len(migrations))
	for _, migration := range migrations {
		ids = append(ids, migration.ID)
	}
	return ids
}

// migrateBaseline makes the baseline tables in a database without application tables, and checks
// the baseline tables of a database that has them.
func migrateBaseline(transaction *gorm.DB) error {
	tables, err := schemamigration.ApplicationTables(transaction)
	if err != nil {
		return err
	}
	if len(tables) == 0 {
		return transaction.Migrator().AutoMigrate(baselineModels()...)
	}
	return schemamigration.Check(transaction, baselineModels())
}

func dropDeploymentMigrations(transaction *gorm.DB) error {
	return transaction.Migrator().DropTable(&baselineDeploymentMigration{})
}

// refreshRotationColumn is the column that separates a rotated refresh token from a revoked one.
type refreshRotationColumn struct {
	RotatedAtUnix int64 `gorm:"column:rotated_at_unix;not null;default:0"`
}

func (refreshRotationColumn) TableName() string { return baselineRefreshTokenRecord{}.TableName() }

// addRefreshRotation keeps every existing row unchanged. Earlier releases recorded a rotation as a
// revocation, so tokens that they rotated stay revoked.
func addRefreshRotation(transaction *gorm.DB) error {
	return transaction.Migrator().AddColumn(&refreshRotationColumn{}, refreshRotationField)
}

// hasLegacyStoreVersions reports a history table in the v2.2.38 shape: a store_name column and no
// migration ID column. A start of v2.2.38 on a migrated database adds a store_name column to the
// migration history and then stops; that table keeps its migration IDs.
func hasLegacyStoreVersions(database *gorm.DB) bool {
	migrator := database.Migrator()
	return migrator.HasTable(&legacyStoreVersion{}) &&
		migrator.HasColumn(&legacyStoreVersion{}, legacyStoreNameColumn) &&
		!migrator.HasColumn(&schemamigration.HistoryRecord{}, historyIDField)
}

func dropLegacyStoreVersions(transaction *gorm.DB) error {
	if !hasLegacyStoreVersions(transaction) {
		return nil
	}
	if err := transaction.Migrator().DropTable(&legacyStoreVersion{}); err != nil {
		return fmt.Errorf("drop per-store schema versions: %w", err)
	}
	return nil
}

// baselineModels lists the frozen baseline tables. The control-plane models keep the order of the
// v2.2.38 control store, which declares has-many relations before their child tables.
func baselineModels() []interface{} {
	return []interface{}{
		&baselineOwner{}, &baselineOwnerBinding{}, &baselineConsoleBootstrap{}, &baselineAppRecord{},
		&baselineTenantRecord{}, &baselineConfigurationRecord{}, &baselineSecretRecord{},
		&baselineOriginRecord{}, &baselineProvisioningCredential{}, &baselineReceiptRecord{},
		&baselineAccountAuditEvent{}, &baselineOriginProof{}, &baselineOriginVerification{},
		&baselineActivation{}, &baselineProvisioningBinding{}, &baselineReauthentication{},
		&baselineKeyExport{}, &baselineSetupCheck{},
		&baselineRefreshTokenRecord{},
		&baselineUserProfileRecord{}, &baselinePasswordCredentialRecord{}, &baselineDatabaseAccountRecord{},
		&baselineDatabaseAccountIdentityRecord{}, &baselineDatabaseAccountChallengeRecord{},
		&baselineDatabaseAccountErasure{}, &baselineDatabaseAppleGrant{}, &baselineDatabaseErasureProvider{},
		&baselineDatabaseAppleEventReceipt{}, &baselineDatabaseAppleErasureSubject{},
		&baselineGithubTransaction{}, &baselineDatabaseGitHubCredential{}, &baselineAbuseBudgetRecord{},
		&baselineAbuseBudgetLock{}, &baselinePasswordFailureRecord{}, &baselinePasswordInvitationRecord{},
		&baselineNonceRecord{}, &baselineTransientCapacityLock{},
		&baselineDatabaseAuthorizationRequest{}, &baselineDatabaseAuthorizationCode{},
		&baselineDatabaseConsent{}, &baselineDatabaseOAuthRefreshToken{}, &baselineDatabaseCapacityLock{},
		&baselineReceipt{}, &baselineDeploymentMigration{},
	}
}
