package authkit

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	sqliteDialector "github.com/glebarez/sqlite"
)

func TestWritableSQLiteStoreAddsWALToConnectionString(t *testing.T) {
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "journal.db") + "?_pragma=" + url.QueryEscape("busy_timeout(5000)")
	dsn := func(writable bool) url.Values {
		t.Helper()
		dialector, driverLabel, err := storeDialector(databaseURL, userStoreErrorPrefix, writable)
		if err != nil || driverLabel != "sqlite" {
			t.Fatalf("dialector: %s %v", driverLabel, err)
		}
		_, query, _ := strings.Cut(dialector.(*sqliteDialector.Dialector).DSN, "?")
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		return values
	}
	if got := dsn(true)["_pragma"]; len(got) != 2 || got[0] != "busy_timeout(5000)" || got[1] != sqliteWALPragma {
		t.Fatalf("writable store pragmas = %q", got)
	}
	if got := dsn(false)["_pragma"]; len(got) != 1 || got[0] != "busy_timeout(5000)" {
		t.Fatalf("diagnostic open pragmas = %q", got)
	}
}

func TestDatabaseWritableSQLiteRejectsConflictingJournalPragmas(t *testing.T) {
	for _, pragma := range []string{"journal_mode(DELETE)", "journal_mode = MEMORY", "main.journal_mode(TRUNCATE)", `"journal_mode"(DELETE)`} {
		t.Run(pragma, func(t *testing.T) {
			databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "journal.db") + "?_pragma=" + url.QueryEscape(pragma)
			if _, err := NewDatabaseUserStore(context.Background(), databaseURL); err == nil || !strings.Contains(err.Error(), "conflicting SQLite journal pragma") {
				t.Fatalf("conflicting journal mode accepted: %v", err)
			}
		})
	}
}

func TestDatabaseReadOnlySQLiteRejectsWritesDuringWALActivity(t *testing.T) {
	ctx := context.Background()
	databaseURL := (&url.URL{Scheme: "sqlite", Path: filepath.Join(t.TempDir(), "read only #fixture.db")}).String()
	migrateTestDatabase(t, databaseURL)
	users, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	writer := users.db.Begin()
	if writer.Error != nil {
		t.Fatal(writer.Error)
	}
	t.Cleanup(func() { writer.Rollback() })
	if err := writer.Exec("CREATE TABLE uncommitted_fixture (id INTEGER)").Error; err != nil {
		t.Fatal(err)
	}
	readOnly, err := OpenControlDatabase(ctx, databaseURL+"?mode=ro", false)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := readOnly.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	var count int64
	if err := readOnly.Raw("SELECT count(*) FROM accounts").Scan(&count).Error; err != nil {
		t.Fatal(err)
	}
	if err := writer.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	if err := readOnly.Exec("CREATE TABLE forbidden_write (id INTEGER)").Error; err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("read-only database permitted a write: %v", err)
	}
}
