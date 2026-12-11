package controlplane

import (
	"testing"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/databaseschema"
)

// migrateTestDatabase applies the TAuth schema migrations, as the tauth-api service does at startup.
func migrateTestDatabase(t testing.TB, databaseURL string) {
	t.Helper()
	database, _, err := authkit.OpenSchemaDatabase(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Transaction(databaseschema.Migrate); err != nil {
		t.Fatal(err)
	}
	connection, err := database.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
}
