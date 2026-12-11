package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	sqliteDialector "github.com/glebarez/sqlite"
	"github.com/spf13/cobra"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/runtimeconfig"
	"github.com/tyemirov/tauth/internal/schemamigration"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newDatabasePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tauth.db")
}

func databaseTables(t *testing.T, path string) []string {
	t.Helper()
	database, err := gorm.Open(sqliteDialector.Open(path), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	tables, err := database.Migrator().GetTables()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := database.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	return tables
}

// The service applies the schema migrations before it reads the console configuration.
func TestRunServerAppliesSchemaMigrationsAtStartup(t *testing.T) {
	path := newDatabasePath(t)
	config := sampleApplicationConfig()
	config.Server.DatabaseURL = "sqlite://" + path
	config.Server.TenantEncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	command := &cobra.Command{}
	command.SetContext(context.WithValue(context.Background(), appConfigContextKey, &config))
	if err := runServer(command, nil); err == nil || !strings.Contains(err.Error(), "management.read_console") {
		t.Fatalf("runServer() on a new database = %v, want the missing console error", err)
	}
	if err := databasemigration.Verify(context.Background(), config.Server.DatabaseURL); err != nil {
		t.Fatalf("startup did not migrate the database: %v", err)
	}
}

// Commands other than the service and the first bootstrap change no schema.
func TestVerifyingCommandsRejectAnUnmigratedDatabase(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	for _, testCase := range []struct {
		name string
		run  func(t *testing.T, configPath string, config *appconfig.ApplicationConfig) error
	}{
		{"console-google-client-replace", func(t *testing.T, configPath string, _ *appconfig.ApplicationConfig) error {
			return executeCommandWithConfig(configPath, nil, "console-google-client-replace", "--expected-client-id", "console.apps.googleusercontent.com", "--client-id", "replacement.apps.googleusercontent.com")
		}},
		{"tenant-key-replace", func(t *testing.T, configPath string, _ *appconfig.ApplicationConfig) error {
			return executeCommandWithConfig(configPath, strings.NewReader(key), "tenant-key-replace", "--owner-id", "owner", "--tenant-id", "tenant", "--revision", "1")
		}},
		{"doctor and preflight", func(t *testing.T, _ string, config *appconfig.ApplicationConfig) error {
			_, err := runtimeconfig.Load(context.Background(), config)
			return err
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			path := newDatabasePath(t)
			configPath := writeTempConfig(t, "server:\n  database_url: sqlite://"+path+"\n  tenant_encryption_key: "+key+"\n"+testEmailDeliveryYAML)
			config, err := appconfig.LoadConfig(configPath)
			if err != nil {
				t.Fatal(err)
			}
			err = testCase.run(t, configPath, config)
			if !errors.Is(err, schemamigration.ErrNoHistory) || !strings.HasPrefix(err.Error(), "database_schema.verify: ") {
				t.Fatalf("%s on an unmigrated database = %v", testCase.name, err)
			}
			if tables := databaseTables(t, path); len(tables) != 0 {
				t.Fatalf("%s changed the schema: %v", testCase.name, tables)
			}
		})
	}
}

func executeCommandWithConfig(configPath string, input io.Reader, args ...string) error {
	command := newRootCommand()
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	if input != nil {
		command.SetIn(input)
	}
	command.SetArgs(append([]string{"--config", configPath}, args...))
	return command.Execute()
}
