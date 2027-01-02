package authkit

import (
	"path/filepath"
	"testing"

	"github.com/tyemirov/tauth/internal/databaseschema"
	"gorm.io/gorm"
)

// sqliteDatabaseURL returns a new SQLite database with the TAuth schema migrations applied.
func sqliteDatabaseURL(testContext testing.TB) string {
	testContext.Helper()
	databaseURL := "sqlite://" + filepath.Join(testContext.TempDir(), "tauth.db")
	migrateTestDatabase(testContext, databaseURL)
	return databaseURL
}

// migrateTestDatabase applies the TAuth schema migrations, as the tauth-api service does at startup.
func migrateTestDatabase(testContext testing.TB, databaseURL string) {
	testContext.Helper()
	database, _, err := OpenSchemaDatabase(databaseURL)
	if err != nil {
		testContext.Fatal(err)
	}
	if err := database.Transaction(func(transaction *gorm.DB) error { return databaseschema.Migrate(transaction, "") }); err != nil {
		testContext.Fatal(err)
	}
	connection, err := database.DB()
	if err != nil {
		testContext.Fatal(err)
	}
	if err := connection.Close(); err != nil {
		testContext.Fatal(err)
	}
}
