package controlplane

import (
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// PostgreSQL rejects a foreign key to a table that does not exist yet; SQLite accepts it.
func TestControlModelsCreateReferencedTablesFirst(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 port=1 user=x dbname=x sslmode=disable"}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	created := map[string]bool{}
	for _, model := range db.Migrator().(postgres.Migrator).ReorderModels(controlModels, true) {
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
	if len(created) != len(controlModels) {
		t.Fatalf("ordered %d tables, want %d", len(created), len(controlModels))
	}
}
