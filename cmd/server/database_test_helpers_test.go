package main

import (
	"context"
	"testing"

	"github.com/tyemirov/tauth/internal/databasemigration"
)

// migrateTestDatabase applies the TAuth schema migrations, as the tauth-api service does at startup.
func migrateTestDatabase(t testing.TB, databaseURL string) string {
	t.Helper()
	if err := databasemigration.Migrate(context.Background(), databaseURL, ""); err != nil {
		t.Fatal(err)
	}
	return databaseURL
}
