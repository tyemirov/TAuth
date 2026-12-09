package authkit

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	sqliteDialector "github.com/glebarez/sqlite"
	"gorm.io/gorm/clause"
)

func TestResolveDialectorUnsupportedScheme(t *testing.T) {
	_, _, err := resolveDialector("mysql://user:pass@localhost/db", refreshStoreErrorPrefix)
	if err == nil {
		t.Fatalf("expected error for unsupported scheme")
	}
	if !errors.Is(err, ErrUnsupportedDialect) {
		t.Fatalf("expected ErrUnsupportedDialect, got %v", err)
	}
}

func TestResolveDialectorMissingScheme(t *testing.T) {
	_, _, err := resolveDialector("localhost/db", refreshStoreErrorPrefix)
	if err == nil {
		t.Fatalf("expected error for missing scheme")
	}
	if !errors.Is(err, errUnsupportedNoScheme) {
		t.Fatalf("expected errUnsupportedNoScheme, got %v", err)
	}
}

func TestResolveDialectorSQLite(t *testing.T) {
	dialector, driverLabel, err := resolveDialector("sqlite://file::memory:?cache=shared", refreshStoreErrorPrefix)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if driverLabel != "sqlite" {
		t.Fatalf("expected driver label sqlite, got %s", driverLabel)
	}
	if _, ok := dialector.(*sqliteDialector.Dialector); !ok {
		t.Fatalf("expected sqlite dialector, got %T", dialector)
	}
}

func TestNewDatabaseRefreshTokenStoreLifecycle(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), "sqlite://file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("failed to create store: %v", err)
	}

	if store.Driver() != "sqlite" {
		t.Fatalf("expected sqlite driver label, got %s", store.Driver())
	}

	seedApplicationSubject(t, store.db, "tenant-a", "user-123")
	expiry := time.Now().Add(10 * time.Minute).Unix()
	tokenID, opaqueToken, issueErr := store.Issue(context.Background(), "tenant-a", "user-123", expiry, "")
	if issueErr != nil {
		t.Fatalf("issue error: %v", issueErr)
	}
	if tokenID == "" || opaqueToken == "" {
		t.Fatalf("expected non-empty token id and opaque token")
	}

	applicationUserID, storedTokenID, expiresUnix, validateErr := store.Validate(context.Background(), "tenant-a", opaqueToken)
	if validateErr != nil {
		t.Fatalf("validate error: %v", validateErr)
	}
	if applicationUserID != "user-123" {
		t.Fatalf("expected user-123, got %s", applicationUserID)
	}
	if storedTokenID != tokenID {
		t.Fatalf("expected token id %s, got %s", tokenID, storedTokenID)
	}
	if expiresUnix != expiry {
		t.Fatalf("expected expiry %d, got %d", expiry, expiresUnix)
	}

	if _, _, _, mismatchedValidateErr := store.Validate(context.Background(), "tenant-b", opaqueToken); mismatchedValidateErr == nil {
		t.Fatalf("expected tenant mismatch validation error")
	}

	revokeErr := store.Revoke(context.Background(), "tenant-a", tokenID)
	if revokeErr != nil {
		t.Fatalf("revoke error: %v", revokeErr)
	}

	_, _, _, postRevokeErr := store.Validate(context.Background(), "tenant-a", opaqueToken)
	if postRevokeErr == nil {
		t.Fatalf("expected error after revocation")
	}

	secondRevokeErr := store.Revoke(context.Background(), "tenant-a", tokenID)
	if !errors.Is(secondRevokeErr, ErrRefreshTokenAlreadyRevoked) {
		t.Fatalf("expected ErrRefreshTokenAlreadyRevoked, got %v", secondRevokeErr)
	}

	if wrongTenantRevokeErr := store.Revoke(context.Background(), "tenant-b", tokenID); !errors.Is(wrongTenantRevokeErr, ErrRefreshTokenNotFound) {
		t.Fatalf("expected tenant mismatch revoke to report not found, got %v", wrongTenantRevokeErr)
	}

	missingRevokeErr := store.Revoke(context.Background(), "tenant-a", "missing-token")
	if !errors.Is(missingRevokeErr, ErrRefreshTokenNotFound) {
		t.Fatalf("expected ErrRefreshTokenNotFound, got %v", missingRevokeErr)
	}
}

func TestBuildSQLiteDSNVariants(t *testing.T) {
	_, _, err := resolveDialector("sqlite://localhost/tmp/test.db?mode=ro", refreshStoreErrorPrefix)
	if err != nil {
		t.Fatalf("unexpected error resolving host-based sqlite DSN: %v", err)
	}

	_, _, err = resolveDialector("sqlite://", refreshStoreErrorPrefix)
	if !errors.Is(err, errSQLiteEmptyPath) {
		t.Fatalf("expected errSQLiteEmptyPath, got %v", err)
	}
}

func TestBuildSQLiteDSNRejectsFileHost(t *testing.T) {
	parsed, err := url.Parse("sqlite://file:/data/tauth.db")
	if err != nil {
		t.Fatalf("failed to parse url: %v", err)
	}
	_, buildErr := buildSQLiteDSN(parsed)
	if buildErr == nil {
		t.Fatalf("expected error for file host")
	}
	if !errors.Is(buildErr, errSQLiteUnsupportedHost) {
		t.Fatalf("expected errSQLiteUnsupportedHost, got %v", buildErr)
	}

	parsed, err = url.Parse("sqlite:///data/alt.db")
	if err != nil {
		t.Fatalf("failed to parse triple slash url: %v", err)
	}
	dsn, buildErr := buildSQLiteDSN(parsed)
	if buildErr != nil {
		t.Fatalf("unexpected error for triple slash absolute path: %v", buildErr)
	}
	if dsn != "file:/data/alt.db" {
		t.Fatalf("expected file:/data/alt.db, got %s", dsn)
	}
}

func TestBuildSQLiteDSNCoversOpaqueAndHostPathVariants(t *testing.T) {
	opaqueParsed, err := url.Parse("sqlite:file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("failed to parse opaque sqlite url: %v", err)
	}
	opaqueDSN, opaqueErr := buildSQLiteDSN(opaqueParsed)
	if opaqueErr != nil {
		t.Fatalf("unexpected error building opaque dsn: %v", opaqueErr)
	}
	if opaqueDSN != "file::memory:?cache=shared" {
		t.Fatalf("unexpected opaque dsn: %s", opaqueDSN)
	}

	hostParsed := &url.URL{
		Scheme: "sqlite",
		Host:   "localhost",
		Path:   "tmp/test.db",
	}
	hostDSN, hostErr := buildSQLiteDSN(hostParsed)
	if hostErr != nil {
		t.Fatalf("unexpected error building host dsn: %v", hostErr)
	}
	if hostDSN != "file:localhost/tmp/test.db" {
		t.Fatalf("unexpected host dsn: %s", hostDSN)
	}

	if _, nilErr := buildSQLiteDSN(nil); nilErr == nil {
		t.Fatalf("expected error for nil url")
	}
}

func TestResolveDialectorRejectsFileHost(t *testing.T) {
	_, _, err := resolveDialector("sqlite://file:/data/tauth.db", refreshStoreErrorPrefix)
	if err == nil {
		t.Fatalf("expected error for file host DSN")
	}
	if !errors.Is(err, errSQLiteUnsupportedHost) {
		t.Fatalf("expected errSQLiteUnsupportedHost, got %v", err)
	}
}

func TestNewDatabaseRefreshTokenStoreEmptyURL(t *testing.T) {
	_, err := NewDatabaseRefreshTokenStore(context.Background(), "  ")
	if err == nil {
		t.Fatalf("expected error for empty database URL")
	}
	if !errors.Is(err, errEmptyDatabaseURL) {
		t.Fatalf("expected errEmptyDatabaseURL, got %v", err)
	}
}

func TestDatabaseRefreshTokenStoreValidateNotFound(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), "sqlite://file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("unexpected error creating store: %v", err)
	}
	_, _, _, validateErr := store.Validate(context.Background(), "tenant-a", "unknown")
	if validateErr == nil {
		t.Fatalf("expected error for unknown refresh token")
	}
	if !errors.Is(validateErr, ErrRefreshTokenNotFound) {
		t.Fatalf("expected ErrRefreshTokenNotFound, got %v", validateErr)
	}
}

func TestNewDatabaseRefreshTokenStoreUnsupportedScheme(t *testing.T) {
	_, err := NewDatabaseRefreshTokenStore(context.Background(), "mysql://user:pass@localhost/db")
	if err == nil {
		t.Fatalf("expected unsupported dialect error")
	}
	if !errors.Is(err, ErrUnsupportedDialect) {
		t.Fatalf("expected ErrUnsupportedDialect, got %v", err)
	}
}

func TestNewDatabaseRefreshTokenStoreOpenError(t *testing.T) {
	_, err := NewDatabaseRefreshTokenStore(context.Background(), "postgres://invalid:invalid@localhost:1/testdb?sslmode=disable")
	if err == nil {
		t.Fatalf("expected connection error for postgres dialector")
	}
}

func TestDatabaseRefreshTokenStoreIssueRandomFailure(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), "sqlite://file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("unexpected error creating store: %v", err)
	}
	original := refreshTokenRandomSource
	refreshTokenRandomSource = failingRandomSource{}
	defer func() { refreshTokenRandomSource = original }()

	_, _, issueErr := store.Issue(context.Background(), "tenant-a", "user", time.Now().Add(time.Minute).Unix(), "")
	if issueErr == nil {
		t.Fatalf("expected random source failure to bubble up")
	}
}

func TestDatabaseRefreshTokenStoreValidateEmptyToken(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), "sqlite://file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("unexpected error creating store: %v", err)
	}
	_, _, _, validateErr := store.Validate(context.Background(), "tenant-a", "   ")
	if !errors.Is(validateErr, ErrRefreshTokenEmptyOpaque) {
		t.Fatalf("expected ErrRefreshTokenEmptyOpaque, got %v", validateErr)
	}
}

func TestRefreshTokenStoreReplayRevokesWholeChain(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), sqliteDatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSubject(t, store.db, "tenant", "user")
	expiry := time.Now().Add(time.Hour).Unix()
	chain := make([]string, 0, 4)
	opaques := make([]string, 0, 4)
	previous := ""
	for range 4 {
		tokenID, opaque, err := store.Issue(context.Background(), "tenant", "user", expiry, previous)
		if err != nil {
			t.Fatal(err)
		}
		chain, opaques, previous = append(chain, tokenID), append(opaques, opaque), tokenID
	}
	_, otherOpaque, err := store.Issue(context.Background(), "tenant", "user", expiry, "")
	if err != nil {
		t.Fatal(err)
	}
	var roots []string
	if err := store.db.Model(&refreshTokenRecord{}).Where(clause.IN{Column: "token_id", Values: []any{chain[0], chain[1], chain[2], chain[3]}}).Distinct().Pluck("root_token_id", &roots).Error; err != nil || len(roots) != 1 || roots[0] != chain[0] {
		t.Fatalf("chain roots = %v, %v", roots, err)
	}
	if _, _, _, err := store.Validate(context.Background(), "tenant", opaques[1]); !errors.Is(err, ErrRefreshTokenRevoked) {
		t.Fatalf("replayed middle token: %v", err)
	}
	if _, _, _, err := store.Validate(context.Background(), "tenant", opaques[3]); !errors.Is(err, ErrRefreshTokenRevoked) {
		t.Fatalf("newest token survived a replay of its chain: %v", err)
	}
	if _, _, _, err := store.Validate(context.Background(), "tenant", otherOpaque); err != nil {
		t.Fatalf("replay revoked another family: %v", err)
	}
	if _, _, err := store.Issue(context.Background(), "tenant", "user", expiry, chain[3]); !errors.Is(err, ErrRefreshTokenRevoked) {
		t.Fatalf("rotation of a revoked chain: %v", err)
	}
}
