package databasemigration_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	sqliteDialector "github.com/glebarez/sqlite"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/schemamigration"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testconfig"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const requireHTTPSMigration = "202701020000_require_https"

type storedConsole struct {
	ID            string `gorm:"primaryKey"`
	Configuration []byte
	Digest        string
}

func (storedConsole) TableName() string { return "console_bootstraps" }

type storedRevision struct {
	TenantID   string `gorm:"primaryKey"`
	Revision   int64  `gorm:"primaryKey"`
	APIBaseURL string
}

func (storedRevision) TableName() string { return "tenant_configurations" }

type storedOrigin struct {
	TenantID   string `gorm:"primaryKey"`
	Revision   int64  `gorm:"primaryKey"`
	Origin     string `gorm:"primaryKey"`
	Provenance string
}

func (storedOrigin) TableName() string { return "tenant_origins" }

// earlierDatabase is a database that v2.2 wrote: tenant "local" used the insecure HTTP setting,
// and tenant "website" did not use it.
type earlierDatabase struct {
	t      *testing.T
	url    string
	key    string
	tables *gorm.DB
}

func newEarlierDatabase(t *testing.T) *earlierDatabase {
	t.Helper()
	tenant := func(id string, origins ...string) tenants.FileTenant {
		return tenants.FileTenant{
			ID: id, DisplayName: id, TenantOrigins: origins, GoogleWebClientID: id + "-google", JWTSigningKey: id + "-key",
			SessionCookieName: id + "_session", RefreshCookieName: id + "_refresh", SessionTTL: "15m", RefreshTTL: "720h",
		}
	}
	config := testconfig.Prepare(t, appconfig.ApplicationConfig{Tenants: []tenants.FileTenant{
		tenant("local", "https://localhost:4443"), tenant("website", "https://website.example.com", "http://website.localhost:8000"),
	}})
	tables, err := gorm.Open(sqliteDialector.Open(strings.TrimPrefix(config.Server.DatabaseURL, "sqlite://")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	connection, err := tables.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	database := &earlierDatabase{t: t, url: config.Server.DatabaseURL, key: config.Server.TenantEncryptionKey, tables: tables}
	database.change(database.tables.Delete(&schemamigration.HistoryRecord{ID: requireHTTPSMigration}))
	database.editTenant("local", func(document map[string]any) {
		document["allow_insecure_http"] = true
		document["tenant_origins"] = []string{"http://localhost:3000", "http://localhost:4443", "https://localhost:4443"}
		document["account_management"] = map[string]any{"enabled": true, "email_delivery": map[string]any{
			"api_key": "mail-key", "email_verification_url": "http://localhost:3000/verify",
			"password_reset_url": "HTTP://localhost:3000/reset", "password_link_url": "http://localhost:3000/link",
		}}
	})
	database.editTenant("website", func(document map[string]any) { document["allow_insecure_http"] = false })
	database.change(database.tables.Model(&storedRevision{}).Where(clause.Eq{Column: "tenant_id", Value: "local"}).Update("api_base_url", "http://localhost:3001"))
	database.change(database.tables.Where(clause.Eq{Column: "tenant_id", Value: "local"}).Delete(&storedOrigin{}))
	for _, origin := range []string{"http://localhost:3000", "http://localhost:4443", "https://localhost:4443"} {
		database.change(database.tables.Create(&storedOrigin{TenantID: "local", Revision: 1, Origin: origin, Provenance: "import"}))
	}
	return database
}

func (database *earlierDatabase) change(result *gorm.DB) {
	database.t.Helper()
	if result.Error != nil {
		database.t.Fatal(result.Error)
	}
	if result.RowsAffected == 0 {
		database.t.Fatal("the fixture changed no rows")
	}
}

func (database *earlierDatabase) open() *controlplane.Store {
	database.t.Helper()
	store, err := controlplane.OpenExisting(context.Background(), database.url, database.key)
	if err != nil {
		database.t.Fatal(err)
	}
	return store
}

func (database *earlierDatabase) reference(tenant string) controlplane.SecretReference {
	database.t.Helper()
	reference, err := controlplane.NewSecretReference(tenant, "configuration-1", "configuration")
	if err != nil {
		database.t.Fatal(err)
	}
	return reference
}

func (database *earlierDatabase) document(tenant string) map[string]any {
	database.t.Helper()
	store := database.open()
	defer store.Close()
	encoded, err := store.LoadSecret(context.Background(), database.reference(tenant))
	if err != nil {
		database.t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		database.t.Fatal(err)
	}
	return document
}

func (database *earlierDatabase) editTenant(tenant string, edit func(map[string]any)) {
	database.t.Helper()
	document := database.document(tenant)
	edit(document)
	encoded, err := json.Marshal(document)
	if err != nil {
		database.t.Fatal(err)
	}
	store := database.open()
	defer store.Close()
	if err := store.SaveSecret(context.Background(), database.reference(tenant), encoded); err != nil {
		database.t.Fatal(err)
	}
}

// editConsole changes the sealed console document. The store has no operation that changes it.
func (database *earlierDatabase) editConsole(edit func(map[string]any)) {
	database.t.Helper()
	key, err := base64.StdEncoding.DecodeString(database.key)
	if err != nil {
		database.t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		database.t.Fatal(err)
	}
	sealer, err := cipher.NewGCM(block)
	if err != nil {
		database.t.Fatal(err)
	}
	var console storedConsole
	if err := database.tables.Take(&console).Error; err != nil {
		database.t.Fatal(err)
	}
	nonce := console.Configuration[:sealer.NonceSize()]
	plain, err := sealer.Open(nil, nonce, console.Configuration[sealer.NonceSize():], []byte(console.ID))
	if err != nil {
		database.t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(plain, &document); err != nil {
		database.t.Fatal(err)
	}
	edit(document)
	encoded, err := json.Marshal(document)
	if err != nil {
		database.t.Fatal(err)
	}
	database.change(database.tables.Model(&console).Update("configuration", sealer.Seal(bytes.Clone(nonce), nonce, encoded, []byte(console.ID))))
}

func (database *earlierDatabase) origins(tenant string) string {
	database.t.Helper()
	var origins []storedOrigin
	if err := database.tables.Where(clause.Eq{Column: "tenant_id", Value: tenant}).Order("origin").Find(&origins).Error; err != nil {
		database.t.Fatal(err)
	}
	values := []string{}
	for _, origin := range origins {
		values = append(values, origin.Origin)
	}
	return strings.Join(values, " ")
}

func (database *earlierDatabase) pending() bool {
	database.t.Helper()
	var count int64
	if err := database.tables.Model(&schemamigration.HistoryRecord{}).Where(clause.Eq{Column: "id", Value: requireHTTPSMigration}).Count(&count).Error; err != nil {
		database.t.Fatal(err)
	}
	return count == 0
}

func TestMigrateMovesInsecureTenantsToHTTPS(t *testing.T) {
	database := newEarlierDatabase(t)
	database.editConsole(func(document map[string]any) {
		document["allow_insecure_http"] = true
		document["tenant_origins"] = []string{"http://localhost:8000"}
	})
	for range 2 {
		if err := databasemigration.Migrate(context.Background(), database.url, database.key); err != nil {
			t.Fatal(err)
		}
	}
	local, website := database.document("local"), database.document("website")
	for name, document := range map[string]map[string]any{"local": local, "website": website} {
		if _, present := document["allow_insecure_http"]; present {
			t.Errorf("tenant %s kept the insecure HTTP setting", name)
		}
	}
	store := database.open()
	defer store.Close()
	active, err := store.RuntimeTenants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tenant, _ := active.TenantByID("local")
	if got := strings.Join(tenant.Origins(), " "); got != "https://localhost:3000 https://localhost:4443" {
		t.Errorf("local origins = %s", got)
	}
	delivery := tenant.AccountManagement().EmailDelivery()
	if got := delivery.EmailVerificationURL() + " " + delivery.PasswordResetURL() + " " + delivery.PasswordLinkURL(); got != "https://localhost:3000/verify https://localhost:3000/reset https://localhost:3000/link" {
		t.Errorf("local account pages = %s", got)
	}
	if got := database.origins("local"); got != "https://localhost:3000 https://localhost:4443" {
		t.Errorf("stored local origins = %s", got)
	}
	var revision storedRevision
	if err := database.tables.Where(clause.Eq{Column: "tenant_id", Value: "local"}).Take(&revision).Error; err != nil {
		t.Fatal(err)
	}
	if revision.APIBaseURL != "https://localhost:3001" {
		t.Errorf("local API base URL = %s", revision.APIBaseURL)
	}
	// A tenant that did not use the setting keeps its page origins.
	other, _ := active.TenantByID("website")
	if got := strings.Join(other.Origins(), " "); got != "https://website.example.com http://website.localhost:8000" {
		t.Errorf("website origins = %s", got)
	}
	if got := database.origins("website"); got != "http://website.localhost:8000 https://website.example.com" {
		t.Errorf("stored website origins = %s", got)
	}
	console, err := store.Console(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(console.TenantOrigins, " "); got != "https://localhost:8000" {
		t.Errorf("console origins = %s", got)
	}
	// The stored digest covers the changed document, so an identical console file still matches.
	if err := store.Bootstrap(context.Background(), console); err != nil {
		t.Errorf("bootstrap the migrated console: %v", err)
	}
}

func TestMigrateKeepsTheDatabaseWhenATenantCannotUseHTTPS(t *testing.T) {
	for _, scenario := range []struct {
		name, want string
		prepare    func(*earlierDatabase) (encryptionKey string)
	}{
		{"wrong encryption key", "decrypt the configuration", func(database *earlierDatabase) string {
			return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		}},
		{"account page outside the tenant origins", "tenant.invalid_password_reset_url tenant=local", func(database *earlierDatabase) string {
			database.editTenant("local", func(document map[string]any) {
				delivery := document["account_management"].(map[string]any)["email_delivery"].(map[string]any)
				delivery["password_reset_url"] = "http://localhost:9999/reset"
			})
			return database.key
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			database := newEarlierDatabase(t)
			key := scenario.prepare(database)
			before := database.document("local")
			err := databasemigration.Migrate(context.Background(), database.url, key)
			if err == nil || !strings.Contains(err.Error(), scenario.want) {
				t.Fatalf("Migrate() = %v, want %q", err, scenario.want)
			}
			after := database.document("local")
			encodedBefore, _ := json.Marshal(before)
			encodedAfter, _ := json.Marshal(after)
			if !database.pending() || !bytes.Equal(encodedBefore, encodedAfter) || !strings.Contains(database.origins("local"), "http://localhost:3000") {
				t.Fatal("the failed migration changed the database")
			}
		})
	}
}
