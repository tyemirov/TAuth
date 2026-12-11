package authkit

import (
	"context"
	"testing"

	"gorm.io/gorm"
)

// A schema migration on SQLite can rebuild a table that other tables reference only on a
// connection with foreign keys off. The service connections keep them on.
func TestSchemaConnectionTurnsSQLiteForeignKeysOff(t *testing.T) {
	databaseURL := sqliteDatabaseURL(t)
	orphanBinding := map[string]any{"issuer": "issuer", "console_tenant_id": "tauth-console", "subject": "subject", "owner_account_id": "missing-owner"}
	control, err := OpenControlDatabase(context.Background(), databaseURL, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.Table("owner_login_bindings").Create(orphanBinding).Error; err == nil {
		t.Fatal("control connection accepted a binding without an owner")
	}
	schema, driverLabel, err := OpenSchemaDatabase(databaseURL)
	if err != nil || driverLabel != "sqlite" {
		t.Fatalf("OpenSchemaDatabase() = %s, %v", driverLabel, err)
	}
	if err := schema.Table("owner_login_bindings").Create(orphanBinding).Error; err != nil {
		t.Fatalf("schema connection enforced foreign keys: %v", err)
	}
	for _, database := range []*gorm.DB{control, schema} {
		connection, err := database.DB()
		if err != nil {
			t.Fatal(err)
		}
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
