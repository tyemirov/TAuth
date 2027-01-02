// Package databasemigration applies and checks the TAuth schema migrations on the configured
// database with the current models of every TAuth table.
package databasemigration

import (
	"context"
	"fmt"

	"github.com/tyemirov/tauth/deployment/migrations"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databaseschema"
	"github.com/tyemirov/tauth/internal/oauthserver"
	"gorm.io/gorm"
)

const errorPrefix = "database_schema"

// Models returns the current models of every table in the TAuth database.
func Models() []interface{} {
	models := controlplane.SchemaModels()
	models = append(models, authkit.SchemaModels()...)
	models = append(models, oauthserver.SchemaModels()...)
	return append(models, &migrations.Receipt{})
}

// Migrate applies the pending schema migrations, runs the schema check, and loads every active
// tenant in one transaction. A tenant that this release cannot load rolls back the migrations.
// The tauth-api service calls it at startup.
func Migrate(ctx context.Context, databaseURL string, encryptionKey string) error {
	return inTransaction(ctx, databaseURL, "migrate", func(transaction *gorm.DB) error {
		if err := databaseschema.MigrateAndCheck(transaction, encryptionKey, Models()); err != nil {
			return err
		}
		return controlplane.CheckTenants(ctx, transaction, encryptionKey)
	})
}

// Initialize applies the schema migrations to a new database, which has no tables, and runs the
// schema check in one transaction. For any other database it runs Verify. console-bootstrap
// --tenant-file calls it.
func Initialize(ctx context.Context, databaseURL string) error {
	return inTransaction(ctx, databaseURL, "initialize", func(transaction *gorm.DB) error {
		return databaseschema.Initialize(transaction, Models())
	})
}

// Verify compares the migration history with the schema migrations and runs the schema check.
// It changes nothing.
func Verify(ctx context.Context, databaseURL string) error {
	database, err := authkit.OpenControlDatabase(ctx, databaseURL, false)
	if err != nil {
		return err
	}
	verifyErr := databaseschema.Verify(database.WithContext(ctx), Models())
	closeErr := closeDatabase(database)
	if verifyErr != nil {
		return fmt.Errorf("%s.verify: %w", errorPrefix, verifyErr)
	}
	return closeErr
}

func inTransaction(ctx context.Context, databaseURL string, operation string, apply func(*gorm.DB) error) error {
	database, driverLabel, err := authkit.OpenSchemaDatabase(databaseURL)
	if err != nil {
		return err
	}
	applyErr := database.WithContext(ctx).Transaction(apply)
	closeErr := closeDatabase(database)
	if applyErr != nil {
		return fmt.Errorf("%s.%s.%s: %w", errorPrefix, operation, driverLabel, applyErr)
	}
	return closeErr
}

func closeDatabase(database *gorm.DB) error {
	connection, err := database.DB()
	if err != nil {
		return fmt.Errorf("%s.close: %w", errorPrefix, err)
	}
	if err := connection.Close(); err != nil {
		return fmt.Errorf("%s.close: %w", errorPrefix, err)
	}
	return nil
}
