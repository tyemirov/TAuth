package authkit

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TestRefreshRevocationWithConcurrentSessionWrites runs a user revocation, as a password change does,
// together with a logout and a rotation of the same long session.
func TestRefreshRevocationWithConcurrentSessionWrites(t *testing.T) {
	// The root row moves behind its descendants only after many rotations.
	const rotations = 40
	for name, write := range map[string]func(store overlapStore, tokenID string) (string, error){
		"logout": func(store overlapStore, tokenID string) (string, error) {
			return "", store.Revoke(context.Background(), overlapTenant, tokenID)
		},
		"rotation": func(store overlapStore, tokenID string) (string, error) {
			_, successor, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Hour).Unix(), tokenID)
			return successor, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
				for range 10 {
					tokenID, opaque := store.issue(t, "")
					for range rotations {
						tokenID, opaque = store.issue(t, tokenID)
					}
					start := make(chan struct{})
					written := make(chan error, 1)
					var successor string
					revoked := make(chan error, 1)
					go func() {
						<-start
						var err error
						successor, err = write(store, tokenID)
						written <- err
					}()
					go func() {
						<-start
						revoked <- store.RevokeUser(context.Background(), overlapTenant, overlapUser)
					}()
					close(start)
					if err := <-written; err != nil && !errors.Is(err, ErrRefreshTokenRevoked) && !errors.Is(err, ErrRefreshTokenAlreadyRevoked) {
						t.Fatalf("concurrent %s: %v", name, err)
					}
					if err := <-revoked; err != nil {
						t.Fatalf("user revocation: %v", err)
					}
					if err := store.validate(opaque); !errors.Is(err, ErrRefreshTokenRevoked) {
						t.Fatalf("token after user revocation: %v", err)
					}
					if successor == "" {
						continue
					}
					if err := store.validate(successor); !errors.Is(err, ErrRefreshTokenRevoked) {
						t.Fatalf("successor after user revocation: %v", err)
					}
				}
			})
		})
	}
}

// TestRefreshOverlapStartsAfterLockWait covers a rotation that waits for the store locks longer than
// the window. The window must start when the rotation happens, not when its request arrived.
func TestRefreshOverlapStartsAfterLockWait(t *testing.T) {
	store, err := NewDatabaseRefreshTokenStore(context.Background(), sqliteDatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSubject(t, store.db, overlapTenant, overlapUser)
	fixture := overlapStore{RefreshTokenStore: store, database: store}
	parent, parentOpaque := fixture.issue(t, "")
	arrival := time.Now()
	calls := 0
	store.now = func() time.Time {
		calls++
		if calls == 1 {
			return arrival
		}
		return arrival.Add(refreshOverlapWindow)
	}
	_, successorOpaque := fixture.issue(t, parent)
	for _, opaque := range []string{parentOpaque, successorOpaque} {
		if err := fixture.validate(opaque); err != nil {
			t.Fatalf("token immediately after a delayed rotation: %v", err)
		}
	}
}

func TestMemoryRefreshTokenStoreRevokesExpiredToken(t *testing.T) {
	store := NewMemoryRefreshTokenStore()
	root, _, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Minute).Unix(), "")
	if err != nil {
		t.Fatal(err)
	}
	successor, _, err := store.Issue(context.Background(), overlapTenant, overlapUser, time.Now().Add(time.Minute).Unix(), root)
	if err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return time.Now().Add(time.Hour) }
	for _, tokenID := range []string{successor, root} {
		if err := store.Revoke(context.Background(), overlapTenant, tokenID); !errors.Is(err, ErrRefreshTokenNotFound) {
			t.Fatalf("revocation of an expired token: %v", err)
		}
	}
}

// TestRefreshRevocationReachesConcurrentSuccessor pauses a rotation before it inserts the successor,
// so a user revocation starts between the two writes of the rotation.
func TestRefreshRevocationReachesConcurrentSuccessor(t *testing.T) {
	databaseURL := os.Getenv(overlapPostgresURLVariable)
	if databaseURL == "" {
		t.Skipf("%s selects the PostgreSQL database", overlapPostgresURLVariable)
	}
	forEachOverlapStore(t, func(t *testing.T, store overlapStore) {
		if store.database == nil || store.database.Driver() != "postgres" {
			t.Skip("only PostgreSQL runs two write transactions at the same time")
		}
		database := store.database.db
		tokenID, _ := store.issue(t, "")
		revoked := make(chan error, 1)
		var pause sync.Once
		if err := database.Callback().Create().Before("gorm:create").Register("pause_rotation", func(*gorm.DB) {
			pause.Do(func() {
				go func() { revoked <- store.RevokeUser(context.Background(), overlapTenant, overlapUser) }()
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
					var waiting int64
					if err := database.Table("pg_stat_activity").Where(clause.Eq{Column: "wait_event_type", Value: "Lock"}).Count(&waiting).Error; err != nil {
						t.Error(err)
						return
					}
					if waiting != 0 {
						return
					}
				}
				t.Error("the user revocation did not wait for the rotation")
			})
		}); err != nil {
			t.Fatal(err)
		}
		_, successor := store.issue(t, tokenID)
		if err := <-revoked; err != nil {
			t.Fatal(err)
		}
		if err := store.validate(successor); !errors.Is(err, ErrRefreshTokenRevoked) {
			t.Fatalf("successor after user revocation: %v", err)
		}
	})
}
