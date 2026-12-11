package schemamigration

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	sqliteDialector "github.com/glebarez/sqlite"
	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type checkParent struct {
	ID   string `gorm:"primaryKey"`
	Name string `gorm:"not null;uniqueIndex"`
}

func (checkParent) TableName() string { return "check_parents" }

type checkChild struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    int64        `gorm:"not null;default:0"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (checkChild) TableName() string { return "check_children" }

// Each drift type below changes one column, index, or foreign key of checkChild.

type childWithoutLabel struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Count    int64        `gorm:"not null;default:0"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithoutLabel) TableName() string { return "check_children" }

type childWithExtraColumn struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    int64        `gorm:"not null;default:0"`
	Note     string       `gorm:"not null;default:''"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithExtraColumn) TableName() string { return "check_children" }

type childWithTextCount struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    string       `gorm:"not null;default:'0'"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithTextCount) TableName() string { return "check_children" }

type childWithNullableParent struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"index:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    int64        `gorm:"not null;default:0"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithNullableParent) TableName() string { return "check_children" }

type childWithUniqueIndex struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;uniqueIndex:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"uniqueIndex:idx_check_children_parent_label,priority:2"`
	Count    int64        `gorm:"not null;default:0"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithUniqueIndex) TableName() string { return "check_children" }

type childWithReorderedIndex struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:2"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:1"`
	Count    int64        `gorm:"not null;default:0"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithReorderedIndex) TableName() string { return "check_children" }

type childWithExtraIndex struct {
	ID       string       `gorm:"primaryKey"`
	ParentID string       `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Label    string       `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    int64        `gorm:"not null;default:0;index"`
	Parent   *checkParent `gorm:"foreignKey:ParentID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (childWithExtraIndex) TableName() string { return "check_children" }

type childWithoutParent struct {
	ID       string `gorm:"primaryKey"`
	ParentID string `gorm:"not null;index:idx_check_children_parent_label,priority:1"`
	Label    string `gorm:"index:idx_check_children_parent_label,priority:2"`
	Count    int64  `gorm:"not null;default:0"`
}

func (childWithoutParent) TableName() string { return "check_children" }

type checkExtraTable struct {
	ID string `gorm:"primaryKey"`
}

func (checkExtraTable) TableName() string { return "check_extras" }

func openTestDatabase(t *testing.T) *gorm.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "schema.db")
	database, err := gorm.Open(sqliteDialector.Open("file:"+path+"?_pragma=foreign_keys(0)"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		connection, err := database.DB()
		if err == nil {
			connection.Close()
		}
	})
	return database
}

func createSchema(t *testing.T, database *gorm.DB, models ...interface{}) {
	t.Helper()
	if err := database.Migrator().AutoMigrate(models...); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAcceptsMatchingSchema(t *testing.T) {
	database := openTestDatabase(t)
	createSchema(t, database, &checkParent{}, &checkChild{})
	if err := Check(database, []interface{}{&checkParent{}, &checkChild{}}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReportsEachDifference(t *testing.T) {
	expected := []interface{}{&checkParent{}, &checkChild{}}
	for _, testCase := range []struct {
		name    string
		models  []interface{}
		problem string
	}{
		{"missing table", []interface{}{&checkParent{}}, "missing table check_children"},
		{"undeclared table", []interface{}{&checkParent{}, &checkChild{}, &checkExtraTable{}}, "undeclared table check_extras"},
		{"missing column", []interface{}{&checkParent{}, &childWithoutLabel{}}, "check_children: missing column label"},
		{"undeclared column", []interface{}{&checkParent{}, &childWithExtraColumn{}}, "check_children: undeclared column note"},
		{"column type", []interface{}{&checkParent{}, &childWithTextCount{}}, `check_children.count: type "text", model "integer`},
		{"nullability", []interface{}{&checkParent{}, &childWithNullableParent{}}, "check_children.parent_id: nullable true, model nullable false"},
		{"index uniqueness", []interface{}{&checkParent{}, &childWithUniqueIndex{}}, "index idx_check_children_parent_label unique true, model false"},
		{"index columns", []interface{}{&checkParent{}, &childWithReorderedIndex{}}, "index idx_check_children_parent_label columns [label parent_id], model [parent_id label]"},
		{"missing foreign key", []interface{}{&checkParent{}, &childWithoutParent{}}, "check_children: missing foreign key fk_check_children_parent"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			database := openTestDatabase(t)
			createSchema(t, database, testCase.models...)
			err := Check(database, expected)
			if !errors.Is(err, ErrSchemaMismatch) || !strings.Contains(err.Error(), testCase.problem) {
				t.Fatalf("Check() = %v, want %q", err, testCase.problem)
			}
		})
	}
}

func TestCheckReportsIndexPresence(t *testing.T) {
	database := openTestDatabase(t)
	createSchema(t, database, &checkParent{}, &childWithExtraIndex{})
	err := Check(database, []interface{}{&checkParent{}, &checkChild{}})
	if !errors.Is(err, ErrSchemaMismatch) || !strings.Contains(err.Error(), "check_children: undeclared index idx_check_children_count") {
		t.Fatalf("Check() = %v", err)
	}
	database = openTestDatabase(t)
	createSchema(t, database, &checkParent{}, &checkChild{})
	err = Check(database, []interface{}{&checkParent{}, &childWithExtraIndex{}})
	if !errors.Is(err, ErrSchemaMismatch) || !strings.Contains(err.Error(), "check_children: missing index idx_check_children_count") {
		t.Fatalf("Check() = %v", err)
	}
}

func testMigrations(applied *[]string) []*gormigrate.Migration {
	return []*gormigrate.Migration{
		{ID: "202612110000_parents", Migrate: func(transaction *gorm.DB) error {
			*applied = append(*applied, "202612110000_parents")
			return transaction.Migrator().CreateTable(&checkParent{})
		}},
		{ID: "202612110001_children", Migrate: func(transaction *gorm.DB) error {
			*applied = append(*applied, "202612110001_children")
			return transaction.Migrator().CreateTable(&checkChild{})
		}},
	}
}

func TestApplyRecordsEachMigrationOnce(t *testing.T) {
	database := openTestDatabase(t)
	var applied []string
	models := []interface{}{&checkParent{}, &checkChild{}}
	for range 2 {
		if err := database.Transaction(func(transaction *gorm.DB) error {
			return Apply(transaction, testMigrations(&applied), models)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(applied, ",") != "202612110000_parents,202612110001_children" {
		t.Fatalf("applied %v", applied)
	}
	if err := Verify(database, testMigrations(&applied), models); err != nil {
		t.Fatal(err)
	}
}

func TestApplyRollsBackWhenTheSchemaCheckFails(t *testing.T) {
	database := openTestDatabase(t)
	var applied []string
	err := database.Transaction(func(transaction *gorm.DB) error {
		return Apply(transaction, testMigrations(&applied), []interface{}{&checkParent{}, &childWithExtraColumn{}})
	})
	if !errors.Is(err, ErrSchemaMismatch) {
		t.Fatalf("Apply() = %v", err)
	}
	tables, err := database.Migrator().GetTables()
	if err != nil || len(tables) != 0 {
		t.Fatalf("rolled back tables = %v, %v", tables, err)
	}
}

func TestApplyNamesTheFailedMigration(t *testing.T) {
	database := openTestDatabase(t)
	failure := errors.New("fixture failure")
	migrations := []*gormigrate.Migration{{ID: "202612110000_fails", Migrate: func(*gorm.DB) error { return failure }}}
	err := database.Transaction(func(transaction *gorm.DB) error {
		return ApplyMigrations(transaction, migrations)
	})
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "schema migration 202612110000_fails") {
		t.Fatalf("ApplyMigrations() = %v", err)
	}
}

func TestVerifyReportsHistoryDifferences(t *testing.T) {
	models := []interface{}{&checkParent{}, &checkChild{}}
	var applied []string
	t.Run("no history", func(t *testing.T) {
		database := openTestDatabase(t)
		createSchema(t, database, models...)
		if err := Verify(database, testMigrations(&applied), models); !errors.Is(err, ErrNoHistory) {
			t.Fatalf("Verify() = %v", err)
		}
	})
	t.Run("pending", func(t *testing.T) {
		database := openTestDatabase(t)
		if err := database.Transaction(func(transaction *gorm.DB) error {
			return ApplyMigrations(transaction, testMigrations(&applied)[:1])
		}); err != nil {
			t.Fatal(err)
		}
		err := Verify(database, testMigrations(&applied), models)
		if !errors.Is(err, ErrPendingMigrations) || !strings.Contains(err.Error(), "202612110001_children") {
			t.Fatalf("Verify() = %v", err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		database := openTestDatabase(t)
		if err := database.Transaction(func(transaction *gorm.DB) error {
			return ApplyMigrations(transaction, testMigrations(&applied))
		}); err != nil {
			t.Fatal(err)
		}
		err := Verify(database, testMigrations(&applied)[:1], []interface{}{&checkParent{}, &checkChild{}})
		if !errors.Is(err, ErrUnknownMigrations) || !strings.Contains(err.Error(), "202612110001_children") {
			t.Fatalf("Verify() = %v", err)
		}
	})
}

type checkOwner struct {
	ID    string      `gorm:"primaryKey"`
	Items []checkItem `gorm:"foreignKey:OwnerID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (checkOwner) TableName() string { return "check_owners" }

type checkItem struct {
	ID      string `gorm:"primaryKey"`
	OwnerID string `gorm:"not null"`
}

func (checkItem) TableName() string { return "check_items" }

type checkOwnerWithoutItems struct {
	ID string `gorm:"primaryKey"`
}

func (checkOwnerWithoutItems) TableName() string { return "check_owners" }

// GORM adds a has-many foreign key to the child table only when it parses the parent model.
func TestCheckReportsAHasManyForeignKeyInAnyModelOrder(t *testing.T) {
	database := openTestDatabase(t)
	createSchema(t, database, &checkOwnerWithoutItems{}, &checkItem{})
	err := Check(database, []interface{}{&checkItem{}, &checkOwner{}})
	if !errors.Is(err, ErrSchemaMismatch) || !strings.Contains(err.Error(), "check_items: missing foreign key fk_check_owners_items") {
		t.Fatalf("Check() = %v", err)
	}
}

func TestApplyRejectsAnUnknownRecordedMigration(t *testing.T) {
	database := openTestDatabase(t)
	var applied []string
	models := []interface{}{&checkParent{}, &checkChild{}}
	if err := database.Transaction(func(transaction *gorm.DB) error {
		return Apply(transaction, testMigrations(&applied), models)
	}); err != nil {
		t.Fatal(err)
	}
	err := database.Transaction(func(transaction *gorm.DB) error {
		return Apply(transaction, testMigrations(&applied)[:1], models)
	})
	if !errors.Is(err, ErrUnknownMigrations) || !strings.Contains(err.Error(), "202612110001_children") {
		t.Fatalf("Apply() with an earlier sequence = %v", err)
	}
}
