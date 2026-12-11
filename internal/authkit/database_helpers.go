package authkit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"

	sqliteDialector "github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const (
	refreshStoreErrorPrefix = "refresh_store"
	userStoreErrorPrefix    = "user_store"
	nonceStoreErrorPrefix   = "nonce_store"
	oauthStoreErrorPrefix   = "oauth_store"
	schemaErrorPrefix       = "database_schema"
	controlErrorPrefix      = "control_store"
	sqliteForeignKeysOn     = "foreign_keys(1)"
	sqliteForeignKeysOff    = "foreign_keys(0)"
)

var (
	ErrUnsupportedDialect = errors.New("refresh_store.unsupported_dialect")

	errEmptyDatabaseURL      = errors.New("refresh_store.empty_database_url")
	errSQLiteEmptyPath       = errors.New("refresh_store.sqlite.empty_path")
	errSQLiteInvalidURL      = errors.New("refresh_store.sqlite.invalid_url")
	errSQLiteUnsupportedHost = errors.New("refresh_store.sqlite.unsupported_host")
	errUnsupportedNoScheme   = errors.New("refresh_store.unsupported_no_scheme")
)

// OpenControlDatabase opens the persistent owner and tenant repository. A writable connection
// puts a SQLite database in WAL mode. It does not change the schema.
func OpenControlDatabase(ctx context.Context, databaseURL string, writable bool) (*gorm.DB, error) {
	databaseURL, err := withSQLitePragma(databaseURL, controlErrorPrefix, sqliteForeignKeysOn)
	if err != nil {
		return nil, err
	}
	database, _, err := connectDatabase(databaseURL, controlErrorPrefix, writable)
	return database, err
}

// OpenOAuthDatabase opens the OAuth store connection. It does not change the schema.
func OpenOAuthDatabase(requestContext context.Context, databaseURL string) (*gorm.DB, string, error) {
	return openDatabase(requestContext, databaseURL, oauthStoreErrorPrefix)
}

// OpenSchemaDatabase opens the connection that applies the schema migrations and returns its
// driver label. A SQLite connection turns foreign keys off, so a schema migration can rebuild a
// table that other tables reference.
func OpenSchemaDatabase(databaseURL string) (*gorm.DB, string, error) {
	databaseURL, err := withSQLitePragma(databaseURL, schemaErrorPrefix, sqliteForeignKeysOff)
	if err != nil {
		return nil, "", err
	}
	return connectDatabase(databaseURL, schemaErrorPrefix, true)
}

// withSQLitePragma adds a connection pragma to a SQLite database URL.
func withSQLitePragma(databaseURL string, errorPrefix string, pragma string) (string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		return "", fmt.Errorf("%s.parse_url: %w", errorPrefix, err)
	}
	if parsed.Scheme != "sqlite" && parsed.Scheme != "sqlite3" {
		return databaseURL, nil
	}
	query := parsed.Query()
	query.Add("_pragma", pragma)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func connectDatabase(databaseURL string, errorPrefix string, writable bool) (*gorm.DB, string, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, "", fmt.Errorf("%s.open: %w", errorPrefix, errEmptyDatabaseURL)
	}
	dialector, driverLabel, resolveError := storeDialector(databaseURL, errorPrefix, writable)
	if resolveError != nil {
		return nil, "", resolveError
	}
	databaseHandle, openError := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if openError != nil {
		return nil, "", fmt.Errorf("%s.open.%s: %w", errorPrefix, driverLabel, openError)
	}
	return databaseHandle, driverLabel, nil
}

// openDatabase opens a writable store connection. It does not change the schema.
func openDatabase(requestContext context.Context, databaseURL string, errorPrefix string) (*gorm.DB, string, error) {
	databaseHandle, driverLabel, err := connectDatabase(databaseURL, errorPrefix, true)
	if err != nil {
		return nil, "", err
	}
	if errorPrefix == refreshStoreErrorPrefix || errorPrefix == nonceStoreErrorPrefix || errorPrefix == githubStoreErrorPrefix {
		if err := databaseHandle.WithContext(requestContext).Clauses(clause.OnConflict{DoNothing: true}).Create(&transientCapacityLock{Category: errorPrefix}).Error; err != nil {
			return nil, "", fmt.Errorf("%s.capacity_init: %w", errorPrefix, err)
		}
	}
	return databaseHandle, driverLabel, nil
}

// CheckDatabaseConnectivity opens the configured database and pings it without migrating schema.
func CheckDatabaseConnectivity(requestContext context.Context, databaseURL string) (string, error) {
	trimmedDatabaseURL := strings.TrimSpace(databaseURL)
	if trimmedDatabaseURL == "" {
		return "", fmt.Errorf("%s.open: %w", refreshStoreErrorPrefix, errEmptyDatabaseURL)
	}
	dialector, driverLabel, resolveError := resolveDialector(trimmedDatabaseURL, refreshStoreErrorPrefix)
	if resolveError != nil {
		return "", resolveError
	}
	databaseHandle, openError := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if openError != nil {
		return "", fmt.Errorf("%s.open.%s: %w", refreshStoreErrorPrefix, driverLabel, openError)
	}
	rawHandle, rawError := databaseHandle.DB()
	if rawError != nil {
		return "", fmt.Errorf("%s.open.%s: %w", refreshStoreErrorPrefix, driverLabel, rawError)
	}
	pingError := rawHandle.PingContext(requestContext)
	if pingError != nil {
		return "", fmt.Errorf("%s.ping.%s: %w", refreshStoreErrorPrefix, driverLabel, pingError)
	}
	closeError := rawHandle.Close()
	if closeError != nil {
		return "", fmt.Errorf("%s.close.%s: %w", refreshStoreErrorPrefix, driverLabel, closeError)
	}
	return driverLabel, nil
}

// sqliteWALPragma puts a writable SQLite store in WAL mode, so independent service pools can
// commit authentication writes while another pool holds a read snapshot.
const sqliteWALPragma = "journal_mode(WAL)"

// storeDialector selects the driver for a store. A writable SQLite store adds sqliteWALPragma to
// its connection string. Connectivity checks and diagnostic opens keep the stored journal mode.
func storeDialector(databaseURL string, errorPrefix string, writable bool) (gorm.Dialector, string, error) {
	dialector, driverLabel, err := resolveDialector(databaseURL, errorPrefix)
	if err != nil || driverLabel != "sqlite" || !writable {
		return dialector, driverLabel, err
	}
	parsed, _ := url.Parse(databaseURL) // resolveDialector already validated the URL.
	query := parsed.Query()
	for _, pragma := range query["_pragma"] {
		canonical := strings.ToLower(strings.Join(strings.Fields(pragma), ""))
		if strings.Contains(canonical, "journal_mode") && canonical != "journal_mode(wal)" && canonical != "journal_mode=wal" {
			return nil, "", fmt.Errorf("%s.journal_mode: conflicting SQLite journal pragma", errorPrefix)
		}
	}
	query.Add("_pragma", sqliteWALPragma)
	parsed.RawQuery = query.Encode()
	return resolveDialector(parsed.String(), errorPrefix)
}

func resolveDialector(databaseURL string, errorPrefix string) (gorm.Dialector, string, error) {
	parsed, parseErr := url.Parse(databaseURL)
	if parseErr != nil {
		return nil, "", fmt.Errorf("%s.parse_url: %w", errorPrefix, parseErr)
	}
	if parsed.Scheme == "" {
		return nil, "", fmt.Errorf("%s.dialect: %w", errorPrefix, errUnsupportedNoScheme)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "postgres", "postgresql":
		return postgres.Open(databaseURL), "postgres", nil
	case "sqlite", "sqlite3":
		dsn, dsnErr := buildSQLiteDSN(parsed)
		if dsnErr != nil {
			return nil, "", fmt.Errorf("%s.sqlite: %w", errorPrefix, dsnErr)
		}
		return sqliteDialector.Open(dsn), "sqlite", nil
	default:
		return nil, "", fmt.Errorf("%s.dialect.%s: %w", errorPrefix, strings.ToLower(parsed.Scheme), ErrUnsupportedDialect)
	}
}

func buildSQLiteDSN(parsed *url.URL) (string, error) {
	if parsed == nil {
		return "", errSQLiteInvalidURL
	}
	var builder strings.Builder
	switch {
	case parsed.Opaque != "":
		builder.WriteString(parsed.Opaque)
	case parsed.Host != "":
		host := parsed.Host
		normalizedHost := strings.TrimSuffix(host, ":")
		if strings.EqualFold(normalizedHost, "file") {
			return "", errSQLiteUnsupportedHost
		}
		builder.WriteString(host)
		if parsed.Path != "" {
			if !strings.HasPrefix(parsed.Path, "/") {
				builder.WriteString("/")
			}
			builder.WriteString(parsed.Path)
		}
	default:
		builder.WriteString(parsed.Path)
	}
	if builder.Len() == 0 {
		return "", errSQLiteEmptyPath
	}
	dsn := builder.String()
	if !strings.HasPrefix(dsn, "file:") {
		// SQLite URI options, including mode=ro, require the file: prefix.
		// Escape path delimiters before adding the caller's query options.
		dsn = "file:" + (&url.URL{Path: path.Clean(dsn)}).EscapedPath()
	}
	if parsed.RawQuery != "" {
		dsn += "?" + parsed.RawQuery
	}
	return dsn, nil
}
