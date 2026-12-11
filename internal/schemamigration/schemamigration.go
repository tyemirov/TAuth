// Package schemamigration applies versioned GORM schema migrations with gormigrate and compares a
// database schema with GORM models.
package schemamigration

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

const (
	// HistoryTable is the gormigrate migration history table.
	HistoryTable          = "schema_migrations"
	historyIDColumn       = "id"
	historyIDSize         = 255
	sqliteDialect         = "sqlite"
	sqliteInternalPrefix  = "sqlite_"
	uniqueIndexClass      = "UNIQUE"
	problemListSeparator  = "; "
	migrationIDListJoiner = ", "
)

var (
	// ErrSchemaMismatch reports a database schema that differs from the expected models.
	ErrSchemaMismatch = errors.New("schema mismatch")
	// ErrNoHistory reports a database without a migration history table.
	ErrNoHistory = errors.New("no schema migration history")
	// ErrPendingMigrations reports schema migrations that the database has not recorded.
	ErrPendingMigrations = errors.New("pending schema migrations")
	// ErrUnknownMigrations reports recorded schema migrations that the migration list does not contain.
	ErrUnknownMigrations = errors.New("unknown schema migrations")
)

// HistoryRecord is one row of the migration history. gormigrate writes these rows.
type HistoryRecord struct {
	ID string `gorm:"primaryKey;column:id;size:255"`
}

// TableName returns the migration history table.
func (HistoryRecord) TableName() string { return HistoryTable }

// Apply applies each schema migration that the history does not record, then runs Verify. Call it
// inside the transaction that owns the whole operation, so a failed migration, an unknown recorded
// migration, or a failed comparison rolls back every change.
func Apply(transaction *gorm.DB, migrations []*gormigrate.Migration, models []interface{}) error {
	if err := ApplyMigrations(transaction, migrations); err != nil {
		return err
	}
	return Verify(transaction, migrations, models)
}

// ApplyMigrations applies each schema migration that the history does not record, in list order.
// It does not compare the result with models.
func ApplyMigrations(transaction *gorm.DB, migrations []*gormigrate.Migration) error {
	runner := gormigrate.New(transaction, &gormigrate.Options{
		TableName:                 HistoryTable,
		IDColumnName:              historyIDColumn,
		IDColumnSize:              historyIDSize,
		UseTransaction:            false,
		ValidateUnknownMigrations: false,
	}, withMigrationContext(migrations))
	if err := runner.Migrate(); err != nil {
		return fmt.Errorf("apply schema migrations: %w", err)
	}
	return nil
}

// Verify compares the migration history with migrations and the schema with models. It changes nothing.
func Verify(database *gorm.DB, migrations []*gormigrate.Migration, models []interface{}) error {
	if !database.Migrator().HasTable(&HistoryRecord{}) {
		return ErrNoHistory
	}
	var records []HistoryRecord
	if err := database.Find(&records).Error; err != nil {
		return fmt.Errorf("read schema migration history: %w", err)
	}
	recorded := make(map[string]struct{}, len(records))
	for _, record := range records {
		recorded[record.ID] = struct{}{}
	}
	listed := make(map[string]struct{}, len(migrations))
	var pending []string
	for _, migration := range migrations {
		listed[migration.ID] = struct{}{}
		if _, found := recorded[migration.ID]; !found {
			pending = append(pending, migration.ID)
		}
	}
	if len(pending) > 0 {
		return fmt.Errorf("%w: %s", ErrPendingMigrations, strings.Join(pending, migrationIDListJoiner))
	}
	var unknown []string
	for id := range recorded {
		if _, found := listed[id]; !found {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("%w: %s", ErrUnknownMigrations, strings.Join(unknown, migrationIDListJoiner))
	}
	return Check(database, models)
}

// ApplicationTables returns the tables that the schema check covers: every table except the
// migration history and the engine's own tables.
func ApplicationTables(database *gorm.DB) (map[string]struct{}, error) {
	names, err := database.Migrator().GetTables()
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	sqlite := database.Dialector.Name() == sqliteDialect
	tables := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == HistoryTable || (sqlite && strings.HasPrefix(name, sqliteInternalPrefix)) {
			continue
		}
		tables[name] = struct{}{}
	}
	return tables, nil
}

// Check compares the tables, columns, column types, nullability, primary keys, indexes, index
// columns, and index uniqueness of the database with models. It confirms each declared foreign key
// by name with HasConstraint.
func Check(database *gorm.DB, models []interface{}) error {
	database = database.Session(&gorm.Session{Logger: fixedLevelLogger{database.Logger}})
	tables, err := ApplicationTables(database)
	if err != nil {
		return err
	}
	// GORM adds a has-many foreign key to the child table only when it parses the parent model, so
	// the check parses every model before it compares any table.
	schemas := make([]*schema.Schema, 0, len(models))
	expectedTables := make(map[string]struct{}, len(models))
	for _, model := range models {
		statement := &gorm.Statement{DB: database}
		if err := statement.Parse(model); err != nil {
			return fmt.Errorf("parse model %T: %w", model, err)
		}
		if _, duplicate := expectedTables[statement.Schema.Table]; duplicate {
			return fmt.Errorf("models declare table %s more than once", statement.Schema.Table)
		}
		expectedTables[statement.Schema.Table] = struct{}{}
		schemas = append(schemas, statement.Schema)
	}
	migrator := database.Migrator()
	var problems []string
	for index, model := range models {
		modelSchema := schemas[index]
		if _, found := tables[modelSchema.Table]; !found {
			problems = append(problems, "missing table "+modelSchema.Table)
			continue
		}
		tableProblems, err := checkTable(migrator, model, modelSchema, orderedIndexColumns(database))
		if err != nil {
			return err
		}
		problems = append(problems, tableProblems...)
	}
	for table := range tables {
		if _, found := expectedTables[table]; !found {
			problems = append(problems, "undeclared table "+table)
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("%w: %s", ErrSchemaMismatch, strings.Join(problems, problemListSeparator))
}

// orderedIndexColumns reports whether the driver lists index columns in index order. The
// PostgreSQL driver lists them in table column order, so the check compares them as a set there.
func orderedIndexColumns(database *gorm.DB) bool {
	return database.Dialector.Name() == sqliteDialect
}

func checkTable(migrator gorm.Migrator, model interface{}, modelSchema *schema.Schema, orderedColumns bool) ([]string, error) {
	table := modelSchema.Table
	columnTypes, err := migrator.ColumnTypes(model)
	if err != nil {
		return nil, fmt.Errorf("read columns of %s: %w", table, err)
	}
	actualColumns := make(map[string]gorm.ColumnType, len(columnTypes))
	for _, columnType := range columnTypes {
		actualColumns[columnType.Name()] = columnType
	}
	var problems []string
	for _, column := range modelSchema.DBNames {
		field := modelSchema.FieldsByDBName[column]
		actual, found := actualColumns[column]
		if !found {
			problems = append(problems, fmt.Sprintf("%s: missing column %s", table, column))
			continue
		}
		problems = append(problems, checkColumn(migrator, table, field, actual)...)
	}
	for column := range actualColumns {
		if _, declared := modelSchema.FieldsByDBName[column]; !declared {
			problems = append(problems, fmt.Sprintf("%s: undeclared column %s", table, column))
		}
	}
	indexProblems, err := checkIndexes(migrator, model, modelSchema, orderedColumns)
	if err != nil {
		return nil, err
	}
	problems = append(problems, indexProblems...)
	for _, relationship := range modelSchema.Relationships.Relations {
		if relationship.Field.IgnoreMigration {
			continue
		}
		constraint := relationship.ParseConstraint()
		if constraint == nil || constraint.Schema != modelSchema {
			continue
		}
		if !migrator.HasConstraint(model, constraint.Name) {
			problems = append(problems, fmt.Sprintf("%s: missing foreign key %s", table, constraint.Name))
		}
	}
	return problems, nil
}

func checkColumn(migrator gorm.Migrator, table string, field *schema.Field, actual gorm.ColumnType) []string {
	var problems []string
	if primaryKey, reported := actual.PrimaryKey(); reported && primaryKey != field.PrimaryKey {
		problems = append(problems, fmt.Sprintf("%s.%s: primary key %t, model %t", table, field.DBName, primaryKey, field.PrimaryKey))
	}
	if !field.PrimaryKey {
		expectedType := strings.ToLower(strings.TrimSpace(migrator.FullDataTypeOf(field).SQL))
		if !sameDataType(migrator, expectedType, actual.DatabaseTypeName()) {
			problems = append(problems, fmt.Sprintf("%s.%s: type %q, model %q", table, field.DBName, actual.DatabaseTypeName(), expectedType))
		}
		if nullable, reported := actual.Nullable(); reported && nullable == field.NotNull {
			problems = append(problems, fmt.Sprintf("%s.%s: nullable %t, model nullable %t", table, field.DBName, nullable, !field.NotNull))
		}
	}
	if length, reported := actual.Length(); reported && length > 0 && field.Size > 0 && length != int64(field.Size) {
		problems = append(problems, fmt.Sprintf("%s.%s: size %d, model %d", table, field.DBName, length, field.Size))
	}
	if unique, reported := actual.Unique(); reported && unique != field.Unique {
		problems = append(problems, fmt.Sprintf("%s.%s: unique %t, model %t", table, field.DBName, unique, field.Unique))
	}
	return problems
}

// sameDataType applies the GORM AutoMigrate type comparison: the model type starts with the
// database type or with one of its driver aliases.
func sameDataType(migrator gorm.Migrator, expectedType string, databaseType string) bool {
	actualType := strings.ToLower(strings.TrimSpace(databaseType))
	if actualType == "" {
		return expectedType == ""
	}
	if strings.HasPrefix(expectedType, actualType) {
		return true
	}
	for _, alias := range migrator.GetTypeAliases(actualType) {
		if strings.HasPrefix(expectedType, alias) {
			return true
		}
	}
	return false
}

// checkIndexes confirms each declared index with HasIndex and compares the columns and uniqueness
// of each index that the driver lists. The PostgreSQL driver does not list an index that a foreign
// key uses, and it does not list the primary key.
func checkIndexes(migrator gorm.Migrator, model interface{}, modelSchema *schema.Schema, orderedColumns bool) ([]string, error) {
	table := modelSchema.Table
	actualIndexes, err := migrator.GetIndexes(model)
	if err != nil {
		return nil, fmt.Errorf("read indexes of %s: %w", table, err)
	}
	actual := make(map[string]gorm.Index, len(actualIndexes))
	for _, index := range actualIndexes {
		if primaryKey, _ := index.PrimaryKey(); primaryKey {
			continue
		}
		actual[index.Name()] = index
	}
	var problems []string
	expected := make(map[string]struct{})
	for _, declared := range modelSchema.ParseIndexes() {
		expected[declared.Name] = struct{}{}
		if !migrator.HasIndex(model, declared.Name) {
			problems = append(problems, fmt.Sprintf("%s: missing index %s", table, declared.Name))
			continue
		}
		index, listed := actual[declared.Name]
		if !listed {
			continue
		}
		columns := make([]string, 0, len(declared.Fields))
		for _, option := range declared.Fields {
			columns = append(columns, option.DBName)
		}
		if !sameColumns(index.Columns(), columns, orderedColumns) {
			problems = append(problems, fmt.Sprintf("%s: index %s columns %v, model %v", table, declared.Name, index.Columns(), columns))
		}
		if unique, reported := index.Unique(); reported && unique != (declared.Class == uniqueIndexClass) {
			problems = append(problems, fmt.Sprintf("%s: index %s unique %t, model %t", table, declared.Name, unique, declared.Class == uniqueIndexClass))
		}
	}
	for name := range actual {
		if _, declared := expected[name]; !declared {
			problems = append(problems, fmt.Sprintf("%s: undeclared index %s", table, name))
		}
	}
	return problems, nil
}

func sameColumns(actual []string, expected []string, ordered bool) bool {
	if !ordered {
		actual = sortedCopy(actual)
		expected = sortedCopy(expected)
	}
	return strings.Join(actual, ",") == strings.Join(expected, ",")
}

func sortedCopy(values []string) []string {
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	return sorted
}

// fixedLevelLogger keeps the log level of the connection. The SQLite driver reads index lists
// through a debug session, which would otherwise log each statement of the schema check.
type fixedLevelLogger struct {
	logger.Interface
}

// LogMode returns the logger with its level unchanged.
func (fixed fixedLevelLogger) LogMode(logger.LogLevel) logger.Interface { return fixed }

// withMigrationContext adds the schema migration ID to each migration error.
func withMigrationContext(migrations []*gormigrate.Migration) []*gormigrate.Migration {
	wrapped := make([]*gormigrate.Migration, 0, len(migrations))
	for _, migration := range migrations {
		migrationID := migration.ID
		migrate := migration.Migrate
		wrapped = append(wrapped, &gormigrate.Migration{
			ID: migrationID,
			Migrate: func(transaction *gorm.DB) error {
				if err := migrate(transaction); err != nil {
					return fmt.Errorf("schema migration %s: %w", migrationID, err)
				}
				return nil
			},
		})
	}
	return wrapped
}
