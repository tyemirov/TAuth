package databasemigration

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/schemamigration"
)

// TestNewDatabaseMatchesCurrentModels fails when a model changes without a schema migration.
func TestNewDatabaseMatchesCurrentModels(t *testing.T) {
	ctx := context.Background()
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "tauth.db")
	if err := Migrate(ctx, databaseURL, ""); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, databaseURL, ""); err != nil {
		t.Fatalf("second Migrate() = %v", err)
	}
	if err := Initialize(ctx, databaseURL); err != nil {
		t.Fatalf("Initialize() on a migrated database = %v", err)
	}
}

func TestInitializeMakesANewDatabase(t *testing.T) {
	ctx := context.Background()
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "tauth.db")
	if err := Initialize(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyNamesTheDatabaseSchemaError(t *testing.T) {
	ctx := context.Background()
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "tauth.db")
	err := Verify(ctx, databaseURL)
	if !errors.Is(err, schemamigration.ErrNoHistory) || !strings.HasPrefix(err.Error(), "database_schema.verify: ") {
		t.Fatalf("Verify() on an empty database = %v", err)
	}
}
