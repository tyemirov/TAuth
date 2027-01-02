package oauthserver

import (
	"path/filepath"
	"testing"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/databaseschema"
	"gorm.io/gorm"
)

// migratedSQLiteURL returns a new SQLite database with the TAuth schema migrations applied.
func migratedSQLiteURL(testingHandle testing.TB) string {
	testingHandle.Helper()
	databaseURL := "sqlite://" + filepath.Join(testingHandle.TempDir(), "tauth.db")
	database, _, err := authkit.OpenSchemaDatabase(databaseURL)
	if err != nil {
		testingHandle.Fatal(err)
	}
	if err := database.Transaction(func(transaction *gorm.DB) error { return databaseschema.Migrate(transaction, "") }); err != nil {
		testingHandle.Fatal(err)
	}
	connection, err := database.DB()
	if err != nil {
		testingHandle.Fatal(err)
	}
	if err := connection.Close(); err != nil {
		testingHandle.Fatal(err)
	}
	return databaseURL
}
