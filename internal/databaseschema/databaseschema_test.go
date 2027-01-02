package databaseschema

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sqliteDialector "github.com/glebarez/sqlite"
	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/tyemirov/tauth/internal/schemamigration"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openSchemaTestDatabase(t *testing.T) *gorm.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tauth.db")
	database, err := gorm.Open(sqliteDialector.Open("file:"+path+"?_pragma=foreign_keys(0)"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if connection, err := database.DB(); err == nil {
			connection.Close()
		}
	})
	return database
}

// currentRefreshTokenRecord is the refresh token table after every schema migration.
type currentRefreshTokenRecord struct {
	TokenID         string `gorm:"column:token_id;primaryKey"`
	TenantID        string `gorm:"column:tenant_id;index;not null"`
	UserID          string `gorm:"column:user_id;index;not null"`
	TokenHash       string `gorm:"column:token_hash;uniqueIndex;not null"`
	ExpiresUnix     int64  `gorm:"column:expires_unix;index;index:idx_refresh_root_expiry,priority:2;not null"`
	RevokedAtUnix   int64  `gorm:"column:revoked_at_unix;not null;default:0"`
	PreviousTokenID string `gorm:"column:previous_token_id;index:idx_refresh_root_expiry,priority:1;not null;default:''"`
	RootTokenID     string `gorm:"column:root_token_id;index:idx_refresh_family;not null"`
	IssuedAtUnix    int64  `gorm:"column:issued_at_unix;not null"`
	RotatedAtUnix   int64  `gorm:"column:rotated_at_unix;not null;default:0"`
}

func (currentRefreshTokenRecord) TableName() string { return baselineRefreshTokenRecord{}.TableName() }

type currentPasswordInvitation struct {
	Original          baselinePasswordInvitationRecord `gorm:"embedded"`
	DeliveryAttemptID string                           `gorm:"not null;default:''"`
	ReleasedAt        *time.Time
}

func (currentPasswordInvitation) TableName() string {
	return baselinePasswordInvitationRecord{}.TableName()
}

// currentBaselineModels lists the baseline tables as they are after every schema migration.
func currentBaselineModels() []interface{} {
	var models []interface{}
	for _, model := range baselineModels() {
		switch model.(type) {
		case *baselineDeploymentMigration:
		case *baselineRefreshTokenRecord:
			models = append(models, &currentRefreshTokenRecord{})
		case *baselinePasswordInvitationRecord:
			models = append(models, &currentPasswordInvitation{})
		default:
			models = append(models, model)
		}
	}
	return append(models, &frozenApplicationIssuer{}, &frozenApplicationAttempt{})
}

func TestApplicationInvitationMigrationPreservesManualLinks(t *testing.T) {
	database := openSchemaTestDatabase(t)
	sequence := Migrations("")
	before := slices.IndexFunc(sequence, func(migration *gormigrate.Migration) bool { return migration.ID == applicationInvitationsID })
	if err := database.Transaction(func(tx *gorm.DB) error {
		return schemamigration.ApplyMigrations(tx, sequence[:before])
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	manual := baselinePasswordInvitationRecord{
		ID: "manual", TenantID: "tenant", OwnerID: "owner", IdempotencyKey: "request",
		Email: "recipient@example.com", Purpose: "password_invitation", TokenHash: "fixture",
		CreatedAt: now, ExpiresAt: now.Add(48 * time.Hour), DeliveryStatus: "sent", NotificationID: "receipt",
	}
	if err := database.Create(&manual).Error; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := database.Transaction(func(tx *gorm.DB) error {
			return MigrateAndCheck(tx, "", currentBaselineModels())
		}); err != nil {
			t.Fatal(err)
		}
	}
	var migrated currentPasswordInvitation
	if err := database.Take(&migrated).Error; err != nil {
		t.Fatal(err)
	}
	if migrated.Original != manual || migrated.DeliveryAttemptID != "" || migrated.ReleasedAt != nil {
		t.Fatal("the application invitation migration changed an existing manual invitation")
	}
}

// seedV2238Database makes the production schema of v2.2.38: the baseline tables, the per-store
// schema versions, and rows in parent, child, and orphaned tables.
func seedV2238Database(t *testing.T, database *gorm.DB) {
	t.Helper()
	if err := database.Migrator().AutoMigrate(append(baselineModels(), &legacyStoreVersion{})...); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	rows := []interface{}{
		&[]legacyStoreVersion{{StoreName: "control_store", Version: 2}, {StoreName: "user_store", Version: 14}, {StoreName: "oauth_store", Version: 3}},
		&baselineOwner{ID: "owner-1", DisplayName: "Owner", ContactEmail: "owner@example.com", State: "active", CreatedAt: created},
		&baselineTenantRecord{AppID: "app-1", ID: "tenant-1", OwnerAccountID: "owner-1", Name: "Tenant", State: "active"},
		&baselineNonceRecord{TenantID: "tenant-1", TokenHash: "nonce-hash", ExpiresUnix: 2, IssuedAtUnix: 1},
		&baselineRefreshTokenRecord{TokenID: "rotated-by-v2.2.38", TenantID: "tenant-1", UserID: "user-1", TokenHash: "refresh-hash", ExpiresUnix: 9, RevokedAtUnix: 7, RootTokenID: "rotated-by-v2.2.38", IssuedAtUnix: 1},
		&baselineReceipt{ID: "import-1", SourceDigest: "digest", OwnerAccountID: "owner-1", TenantIDs: "tenant-1", CompletedAt: created},
		&baselineDeploymentMigration{ID: "plan-1", PlanDigest: "plan", KeyID: "key", CompletedAt: created},
	}
	for _, row := range rows {
		if err := database.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func countRows(t *testing.T, database *gorm.DB, model interface{}) int64 {
	t.Helper()
	var count int64
	if err := database.Model(model).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	return count
}

func recordedMigrations(t *testing.T, database *gorm.DB) []string {
	t.Helper()
	var records []schemamigration.HistoryRecord
	if err := database.Order("id").Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.ID)
	}
	return ids
}

func TestMigrateMakesTheBaselineOnANewDatabase(t *testing.T) {
	database := openSchemaTestDatabase(t)
	if err := database.Transaction(func(transaction *gorm.DB) error {
		return MigrateAndCheck(transaction, "", currentBaselineModels())
	}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(recordedMigrations(t, database), ","); got != strings.Join(migrationIDs(), ",") {
		t.Fatalf("recorded migrations = %s", got)
	}
	if err := Verify(database, currentBaselineModels()); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateAdoptsAV2238Database(t *testing.T) {
	database := openSchemaTestDatabase(t)
	seedV2238Database(t, database)
	for range 2 {
		if err := database.Transaction(func(transaction *gorm.DB) error {
			return MigrateAndCheck(transaction, "", currentBaselineModels())
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(recordedMigrations(t, database), ","); got != strings.Join(migrationIDs(), ",") {
		t.Fatalf("recorded migrations = %s", got)
	}
	if database.Migrator().HasTable(deploymentMigrationsTable) {
		t.Fatal("deployment_migrations remains")
	}
	var refresh currentRefreshTokenRecord
	if err := database.Take(&refresh).Error; err != nil {
		t.Fatal(err)
	}
	if refresh.RevokedAtUnix != 7 || refresh.RotatedAtUnix != 0 {
		t.Fatalf("token from an earlier release: revoked %d, rotated %d", refresh.RevokedAtUnix, refresh.RotatedAtUnix)
	}
	for _, model := range []interface{}{&baselineOwner{}, &baselineTenantRecord{}, &baselineNonceRecord{}, &baselineReceipt{}} {
		if count := countRows(t, database, model); count != 1 {
			t.Fatalf("%T rows = %d, want 1", model, count)
		}
	}
	if err := Verify(database, currentBaselineModels()); err != nil {
		t.Fatal(err)
	}
}

// A start of v2.2.38 on a migrated database adds a store_name column to the migration history
// and then stops. The history keeps its migration IDs.
func TestMigrateKeepsHistoryAfterAV2238StartAttempt(t *testing.T) {
	database := openSchemaTestDatabase(t)
	seedV2238Database(t, database)
	migrate := func() error {
		return database.Transaction(func(transaction *gorm.DB) error {
			return MigrateAndCheck(transaction, "", currentBaselineModels())
		})
	}
	if err := migrate(); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrator().AddColumn(&legacyStoreVersion{}, "StoreName"); err != nil {
		t.Fatal(err)
	}
	if err := migrate(); err != nil {
		t.Fatalf("MigrateAndCheck() after a v2.2.38 start attempt = %v", err)
	}
	if got := strings.Join(recordedMigrations(t, database), ","); got != strings.Join(migrationIDs(), ",") {
		t.Fatalf("recorded migrations = %s", got)
	}
	if err := Verify(database, currentBaselineModels()); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateRollsBackWhenTheBaselineDiffers(t *testing.T) {
	database := openSchemaTestDatabase(t)
	seedV2238Database(t, database)
	if err := database.Migrator().AddColumn(&baselineOwnerWithNote{}, "Note"); err != nil {
		t.Fatal(err)
	}
	err := database.Transaction(func(transaction *gorm.DB) error {
		return MigrateAndCheck(transaction, "", currentBaselineModels())
	})
	if !errors.Is(err, schemamigration.ErrSchemaMismatch) || !strings.Contains(err.Error(), baselineMigrationID) || !strings.Contains(err.Error(), "owner_accounts: undeclared column note") {
		t.Fatalf("MigrateAndCheck() = %v", err)
	}
	if count := countRows(t, database, &legacyStoreVersion{}); count != 3 {
		t.Fatalf("per-store schema versions after rollback = %d, want 3", count)
	}
	if !database.Migrator().HasTable(deploymentMigrationsTable) {
		t.Fatal("rollback lost deployment_migrations")
	}
}

type baselineOwnerWithNote struct {
	Note string
}

func (baselineOwnerWithNote) TableName() string { return "owner_accounts" }

func TestVerifyReportsPerStoreSchemaVersions(t *testing.T) {
	database := openSchemaTestDatabase(t)
	seedV2238Database(t, database)
	err := Verify(database, currentBaselineModels())
	if !errors.Is(err, schemamigration.ErrPendingMigrations) || !strings.Contains(err.Error(), legacyStoreVersionsCondition) {
		t.Fatalf("Verify() = %v", err)
	}
}

func TestInitializeMakesOnlyANewDatabase(t *testing.T) {
	database := openSchemaTestDatabase(t)
	if err := database.Transaction(func(transaction *gorm.DB) error {
		return Initialize(transaction, currentBaselineModels())
	}); err != nil {
		t.Fatal(err)
	}
	if err := Verify(database, currentBaselineModels()); err != nil {
		t.Fatal(err)
	}
	existing := openSchemaTestDatabase(t)
	seedV2238Database(t, existing)
	err := existing.Transaction(func(transaction *gorm.DB) error {
		return Initialize(transaction, currentBaselineModels())
	})
	if !errors.Is(err, schemamigration.ErrPendingMigrations) {
		t.Fatalf("Initialize() on a v2.2.38 database = %v", err)
	}
	if count := countRows(t, existing, &legacyStoreVersion{}); count != 3 {
		t.Fatalf("Initialize changed the per-store schema versions: %d rows", count)
	}
}

// PostgreSQL rejects a foreign key to a table that does not exist yet; SQLite accepts it.
func TestBaselineModelsCreateReferencedTablesFirst(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 port=1 user=x dbname=x sslmode=disable"}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	models := baselineModels()
	created := map[string]bool{}
	for _, model := range db.Migrator().(postgres.Migrator).ReorderModels(models, true) {
		statement := &gorm.Statement{DB: db}
		if err := statement.Parse(model); err != nil {
			t.Fatal(err)
		}
		for _, relation := range statement.Schema.Relationships.Relations {
			constraint := relation.ParseConstraint()
			if constraint != nil && constraint.Schema == statement.Schema && constraint.ReferenceSchema != statement.Schema && !created[constraint.ReferenceSchema.Table] {
				t.Errorf("%s is created before %s, which its foreign key %s references", statement.Schema.Table, constraint.ReferenceSchema.Table, constraint.Name)
			}
		}
		created[statement.Schema.Table] = true
	}
	if len(created) != len(models) {
		t.Fatalf("ordered %d tables, want %d", len(created), len(models))
	}
}
