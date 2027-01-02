package authkit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// overlapPostgresURLVariable selects an empty disposable PostgreSQL database for the store contract tests.
const overlapPostgresURLVariable = "TAUTH_TEST_POSTGRES_URL"

const (
	overlapTenant = "overlap-tenant"
	overlapUser   = "overlap-user"
)

type overlapStore struct {
	RefreshTokenStore
	database *DatabaseRefreshTokenStore
	advance  func(time.Duration)
}

func (store overlapStore) issue(t *testing.T, previous string) (string, string) {
	t.Helper()
	tokenID, opaque, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Hour).Unix(), previous)
	if err != nil {
		t.Fatal(err)
	}
	return tokenID, opaque
}

func (store overlapStore) validate(opaque string) error {
	_, _, _, err := store.Validate(context.Background(), overlapTenant, opaque)
	return err
}

// rotate reports the result of a rotation attempt for a token that has already been used.
func (store overlapStore) rotate(previous string) error {
	_, _, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Hour).Unix(), previous)
	return err
}

func forEachOverlapStore(t *testing.T, test func(*testing.T, overlapStore)) {
	var mutex sync.Mutex
	clock := func() (func() time.Time, func(time.Duration)) {
		// The stores keep whole seconds, so a real clock can pass a second during a test and end the window early.
		// Token IDs come from the clock, so each read moves it by one microsecond.
		current := time.Now().Truncate(time.Second)
		return func() time.Time {
				mutex.Lock()
				defer mutex.Unlock()
				current = current.Add(time.Microsecond)
				return current
			},
			func(step time.Duration) { mutex.Lock(); defer mutex.Unlock(); current = current.Add(step) }
	}
	t.Run("memory", func(t *testing.T) {
		store := NewMemoryRefreshTokenStore()
		now, advance := clock()
		store.now = now
		test(t, overlapStore{RefreshTokenStore: store, advance: advance})
	})
	database := func(t *testing.T, databaseURL string) {
		store, err := NewDatabaseRefreshTokenStore(context.Background(), databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PurgeUser(context.Background(), overlapTenant, overlapUser); err != nil {
			t.Fatal(err)
		}
		if err := store.db.Where("tenant_id = ?", overlapTenant).Delete(&databaseAccountRecord{}).Error; err != nil {
			t.Fatal(err)
		}
		seedApplicationSubject(t, store.db, overlapTenant, overlapUser)
		now, advance := clock()
		store.now = now
		test(t, overlapStore{RefreshTokenStore: store, database: store, advance: advance})
	}
	t.Run("sqlite", func(t *testing.T) { database(t, sqliteDatabaseURL(t)) })
	t.Run("postgres", func(t *testing.T) {
		databaseURL := os.Getenv(overlapPostgresURLVariable)
		if databaseURL == "" {
			t.Skipf("%s selects the PostgreSQL database", overlapPostgresURLVariable)
		}
		migrateTestDatabase(t, databaseURL)
		database(t, databaseURL)
	})
}

func TestRefreshOverlapAcceptsPreviousToken(t *testing.T) {
	forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
		parent, parentOpaque := store.issue(t, "")
		_, successorOpaque := store.issue(t, parent)
		store.advance(refreshOverlapWindow - time.Second)
		for range 3 {
			if err := store.validate(parentOpaque); err != nil {
				t.Fatalf("previous token inside the window: %v", err)
			}
			if err := store.rotate(parent); !errors.Is(err, ErrRefreshTokenOverlap) {
				t.Fatalf("repeated rotation inside the window: %v", err)
			}
		}
		if err := store.validate(successorOpaque); err != nil {
			t.Fatalf("overlap revoked the successor: %v", err)
		}
	})
}

func TestRefreshOverlapEndsWithWindow(t *testing.T) {
	for _, entry := range []string{"validate", "rotate"} {
		t.Run(entry, func(t *testing.T) {
			forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
				parent, parentOpaque := store.issue(t, "")
				_, successorOpaque := store.issue(t, parent)
				store.advance(refreshOverlapWindow)
				err := store.rotate(parent)
				if entry == "validate" {
					err = store.validate(parentOpaque)
				}
				if !errors.Is(err, ErrRefreshTokenRevoked) {
					t.Fatalf("reuse at the end of the window: %v", err)
				}
				if err := store.validate(successorOpaque); !errors.Is(err, ErrRefreshTokenRevoked) {
					t.Fatalf("late reuse kept the family: %v", err)
				}
			})
		})
	}
}

func TestRefreshOverlapRejectsOlderAncestor(t *testing.T) {
	forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
		root, rootOpaque := store.issue(t, "")
		middle, _ := store.issue(t, root)
		_, newestOpaque := store.issue(t, middle)
		if err := store.validate(rootOpaque); !errors.Is(err, ErrRefreshTokenRevoked) {
			t.Fatalf("older ancestor: %v", err)
		}
		if err := store.validate(newestOpaque); !errors.Is(err, ErrRefreshTokenRevoked) {
			t.Fatalf("ancestor reuse kept the family: %v", err)
		}
	})
}

func TestRefreshOverlapRejectsRevokedSession(t *testing.T) {
	ctx := context.Background()
	for name, revoke := range map[string]func(store overlapStore, parent, successor string) error{
		"logout with the successor": func(store overlapStore, _, successor string) error {
			return store.Revoke(ctx, overlapTenant, successor)
		},
		"logout with the previous token": func(store overlapStore, parent, _ string) error {
			return store.Revoke(ctx, overlapTenant, parent)
		},
		"user revocation": func(store overlapStore, _, _ string) error {
			return store.RevokeUser(ctx, overlapTenant, overlapUser)
		},
		"tenant suspension": func(store overlapStore, _, _ string) error {
			if store.database == nil {
				return store.RevokeUser(ctx, overlapTenant, overlapUser)
			}
			return RevokeTenantSessions(ctx, store.database.db, overlapTenant)
		},
	} {
		t.Run(name, func(t *testing.T) {
			forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
				parent, parentOpaque := store.issue(t, "")
				successor, successorOpaque := store.issue(t, parent)
				if err := revoke(store, parent, successor); err != nil {
					t.Fatal(err)
				}
				if err := store.rotate(parent); !errors.Is(err, ErrRefreshTokenRevoked) {
					t.Errorf("rotation after revocation: %v", err)
				}
				for _, opaque := range []string{parentOpaque, successorOpaque} {
					if err := store.validate(opaque); !errors.Is(err, ErrRefreshTokenRevoked) {
						t.Errorf("token after revocation: %v", err)
					}
				}
			})
		})
	}
}

func TestRefreshOverlapConcurrentRotation(t *testing.T) {
	forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
		parent, _ := store.issue(t, "")
		const attempts = 8
		type outcome struct {
			opaque string
			err    error
		}
		outcomes := make(chan outcome, attempts)
		start := make(chan struct{})
		for range attempts {
			go func() {
				<-start
				_, opaque, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Hour).Unix(), parent)
				outcomes <- outcome{opaque, err}
			}()
		}
		close(start)
		var successor string
		overlaps := 0
		for range attempts {
			result := <-outcomes
			switch {
			case result.err == nil && successor == "":
				successor = result.opaque
			case errors.Is(result.err, ErrRefreshTokenOverlap):
				overlaps++
			default:
				t.Errorf("concurrent rotation: %v", result.err)
			}
		}
		if successor == "" || overlaps != attempts-1 {
			t.Fatalf("successor issued: %t, overlaps: %d", successor != "", overlaps)
		}
		if err := store.validate(successor); err != nil {
			t.Fatalf("concurrent rotation revoked the successor: %v", err)
		}
	})
}

type overlapHTTPFixture struct {
	server  *httptest.Server
	config  ServerConfig
	advance func(time.Duration)
	opaque  string
}

func (fixture overlapHTTPFixture) send(t *testing.T, path, opaque string) (int, authCookieState) {
	t.Helper()
	method := http.MethodPost
	if path == "/auth/session" {
		method = http.MethodGet
	}
	request, err := http.NewRequest(method, fixture.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: fixture.config.RefreshCookieName, Value: opaque})
	response, err := fixture.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode, captureAuthCookies(authCookieState{}, response.Cookies(), fixture.config)
}

func forEachOverlapRoute(t *testing.T, test func(t *testing.T, fixture overlapHTTPFixture, path string, accepted, rejected int)) {
	for _, backend := range []string{"memory", "database"} {
		for _, route := range []struct {
			path               string
			accepted, rejected int
		}{
			{"/auth/session", http.StatusOK, http.StatusNoContent},
			{"/auth/refresh", http.StatusNoContent, http.StatusUnauthorized},
		} {
			t.Run(backend+route.path, func(t *testing.T) {
				offset := time.Duration(0)
				now := func() time.Time { return time.Now().Add(offset) }
				memory := NewMemoryRefreshTokenStore()
				memory.now = now
				var store RefreshTokenStore = memory
				var accounts AccountManagementStore = NewMemoryPasswordCredentialStore()
				if backend == "database" {
					databaseURL := sqliteDatabaseURL(t)
					persistent, err := NewDatabaseRefreshTokenStore(context.Background(), databaseURL)
					if err != nil {
						t.Fatal(err)
					}
					persistent.now = now
					store = persistent
					if accounts, err = NewDatabaseUserStore(context.Background(), databaseURL); err != nil {
						t.Fatal(err)
					}
				}
				config := newTestServerConfig()
				profile, err := accounts.UpsertProviderAccount(context.Background(), config.TenantID, AccountProviderIdentity{Provider: "google", Subject: "overlap", UserEmail: "overlap@example.com", DisplayName: "Overlap"})
				if err != nil {
					t.Fatal(err)
				}
				_, opaque, err := store.Issue(context.Background(), config.TenantID, profile.UserID, time.Now().Add(time.Hour).Unix(), "")
				if err != nil {
					t.Fatal(err)
				}
				router := gin.New()
				MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), store, nil, accounts.(PasswordCredentialStore), newTestPasswordResetDispatcher(t), nil, nil)
				server := httptest.NewTLSServer(router)
				defer server.Close()
				test(t, overlapHTTPFixture{server, config, func(step time.Duration) { offset += step }, opaque}, route.path, route.accepted, route.rejected)
			})
		}
	}
}

func TestRefreshOverlapHTTPSetsOnlyTheSessionCookie(t *testing.T) {
	forEachOverlapRoute(t, func(t *testing.T, fixture overlapHTTPFixture, path string, accepted, rejected int) {
		status, rotated := fixture.send(t, path, fixture.opaque)
		if status != accepted || rotated.refresh == "" || rotated.session == "" {
			t.Fatalf("rotation: %d %+v", status, rotated)
		}
		if status, repeated := fixture.send(t, path, fixture.opaque); status != accepted || repeated.session == "" || repeated.refresh != "" {
			t.Fatalf("overlap: %d session=%t refresh=%t", status, repeated.session != "", repeated.refresh != "")
		}
		fixture.advance(refreshOverlapWindow)
		if status, late := fixture.send(t, path, fixture.opaque); status != rejected || late.session != "" || late.refresh != "" {
			t.Fatalf("late reuse: %d %+v", status, late)
		}
		if status, _ := fixture.send(t, path, rotated.refresh); status != rejected {
			t.Fatalf("late reuse kept the session: %d", status)
		}
	})
}

func TestRefreshOverlapHTTPLogoutEndsTheSession(t *testing.T) {
	forEachOverlapRoute(t, func(t *testing.T, fixture overlapHTTPFixture, path string, accepted, rejected int) {
		_, rotated := fixture.send(t, path, fixture.opaque)
		// A sign-out can carry the cookie that another tab rotated a moment earlier.
		if status, _ := fixture.send(t, "/auth/logout", fixture.opaque); status != http.StatusNoContent {
			t.Fatalf("logout: %d", status)
		}
		for _, opaque := range []string{fixture.opaque, rotated.refresh} {
			if status, cookies := fixture.send(t, path, opaque); status != rejected || cookies.session != "" {
				t.Fatalf("session after logout: %d %+v", status, cookies)
			}
		}
	})
}
