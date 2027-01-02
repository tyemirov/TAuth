package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	sqliteDriver "github.com/glebarez/go-sqlite"
	"gorm.io/gorm"
)

func TestNonceHTTPRetryableWriterContention(t *testing.T) {
	for _, transactionMode := range []string{"deferred", "immediate"} {
		t.Run(transactionMode, func(t *testing.T) {
			parameters := url.Values{"_pragma": {"busy_timeout(20)"}, "_txlock": {transactionMode}}
			store, err := NewDatabaseNonceStore(context.Background(), sqliteDatabaseURL(t)+"?"+parameters.Encode(), time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			pool, err := store.db.DB()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pool.Close() })
			server := newNonceRetryHTTPServer(t, store)
			writer := store.db.Begin()
			if writer.Error != nil {
				t.Fatal(writer.Error)
			}
			released := false
			t.Cleanup(func() {
				if !released {
					writer.Rollback()
				}
			})
			if err := writer.Model(&transientCapacityLock{}).
				Where(&transientCapacityLock{Category: nonceStoreErrorPrefix}).
				Update("category", nonceStoreErrorPrefix).Error; err != nil {
				t.Fatal(err)
			}
			response, err := server.Client().Post(server.URL+"/auth/nonce", "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			var failure map[string]string
			decodeErr := json.NewDecoder(response.Body).Decode(&failure)
			response.Body.Close()
			if response.StatusCode != http.StatusServiceUnavailable || decodeErr != nil || failure["error"] != "nonce_temporarily_unavailable" || len(failure) != 1 {
				t.Fatalf("writer contention status=%d payload=%v decode=%v", response.StatusCode, failure, decodeErr)
			}
			if len(response.Cookies()) != 0 {
				t.Fatal("nonce failure issued cookies")
			}
			var count int64
			if err := store.db.Model(&nonceRecord{}).Count(&count).Error; err != nil || count != 0 {
				t.Fatalf("rejected nonce changed storage: count=%d error=%v", count, err)
			}
			if err := writer.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			released = true
			response, err = server.Client().Post(server.URL+"/auth/nonce", "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			var issued struct {
				Nonce string `json:"nonce"`
			}
			decodeErr = json.NewDecoder(response.Body).Decode(&issued)
			response.Body.Close()
			if response.StatusCode != http.StatusOK || decodeErr != nil || issued.Nonce == "" {
				t.Fatalf("nonce after writer release: status=%d decode=%v", response.StatusCode, decodeErr)
			}
			if err := store.db.Model(&nonceRecord{}).Count(&count).Error; err != nil || count != 1 {
				t.Fatalf("recovery stored nonce count=%d error=%v", count, err)
			}
			tenantID := newTestServerConfig().TenantID
			if err := store.Consume(context.Background(), tenantID, issued.Nonce); err != nil {
				t.Fatalf("recovered nonce cannot be consumed: %v", err)
			}
			if err := store.Consume(context.Background(), tenantID, issued.Nonce); !errors.Is(err, ErrNonceNotFound) {
				t.Fatalf("recovered nonce replay result: %v", err)
			}
		})
	}
}

type rejectedNonceIssuer struct {
	NonceStore
	err error
}

func (store rejectedNonceIssuer) Issue(context.Context, string) (string, error) {
	return "", store.err
}

func TestNonceHTTPTerminalStorageFailures(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		err    error
		status int
	}{
		{"unexpected storage failure", errors.New("injected storage failure"), http.StatusInternalServerError},
		{"untyped lock message", errors.New("database is locked (5) (SQLITE_BUSY)"), http.StatusInternalServerError},
		{"capacity reached", ErrTransientCapacity, http.StatusTooManyRequests},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			server := newNonceRetryHTTPServer(t, rejectedNonceIssuer{err: scenario.err})
			response, err := server.Client().Post(server.URL+"/auth/nonce", "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != scenario.status || len(response.Cookies()) != 0 {
				t.Fatalf("storage failure status=%d cookies=%v", response.StatusCode, response.Cookies())
			}
		})
	}
}

func TestNonceStoreBusyAfterWriterAcquisitionRemainsTerminal(t *testing.T) {
	store, err := NewDatabaseNonceStore(context.Background(), sqliteDatabaseURL(t)+"?_pragma=busy_timeout(20)", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := store.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	writer := store.db.Begin()
	if writer.Error != nil {
		t.Fatal(writer.Error)
	}
	t.Cleanup(func() { writer.Rollback() })
	if err := writer.Model(&transientCapacityLock{}).
		Where(&transientCapacityLock{Category: nonceStoreErrorPrefix}).
		Update("category", nonceStoreErrorPrefix).Error; err != nil {
		t.Fatal(err)
	}
	_, busyError := store.Issue(context.Background(), "tenant-test")
	if !errors.Is(busyError, errNonceTemporarilyUnavailable) {
		t.Fatalf("writer acquisition was not classified as retryable: %v", busyError)
	}
	var driverError *sqliteDriver.Error
	if !errors.As(busyError, &driverError) {
		t.Fatalf("writer contention lost its driver error: %v", busyError)
	}
	if err := writer.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	if err := store.db.Callback().Create().Before("gorm:create").Register("inject_nonce_write_failure", func(transaction *gorm.DB) {
		transaction.AddError(driverError)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Callback().Create().Remove("inject_nonce_write_failure") })
	server := newNonceRetryHTTPServer(t, store)
	response, err := server.Client().Post(server.URL+"/auth/nonce", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("post-acquisition failure status=%d", response.StatusCode)
	}
	var count int64
	if err := store.db.Model(&nonceRecord{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("post-acquisition failure stored nonce count=%d error=%v", count, err)
	}
}

func newNonceRetryHTTPServer(t *testing.T, nonces NonceStore) *httptest.Server {
	t.Helper()
	router := gin.New()
	MountAuthRoutes(router, NewSingleTenantRegistry(newTestServerConfig()), newTestUserStore(), NewMemoryRefreshTokenStore(), nonces, NewMemoryPasswordCredentialStore(), newTestPasswordResetDispatcher(t))
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	return server
}
