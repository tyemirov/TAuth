package authkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm/clause"
)

const invitationTestPassword = "invitation secret passphrase"

type invitationTestStore interface {
	PasswordInvitationStore
	PasswordCredentialStore
	AccountManagementStore
}

func invitationStoreCases(t *testing.T, run func(*testing.T, invitationTestStore, *time.Time)) {
	t.Helper()
	for _, backend := range []string{"memory", "database"} {
		t.Run(backend, func(t *testing.T) {
			now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
			var store invitationTestStore
			if backend == "memory" {
				memory := NewMemoryPasswordCredentialStore()
				memory.now = func() time.Time { return now }
				store = memory
			} else {
				database, err := NewDatabaseUserStore(context.Background(), sqliteDatabaseURL(t))
				if err != nil {
					t.Fatal(err)
				}
				database.now = func() time.Time { return now }
				store = database
			}
			run(t, store, &now)
		})
	}
}

func TestPasswordInvitationIssueIdempotencyAndDelivery(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", " Recipient@Example.com ", now.Add(time.Hour))
		if err != nil || issued.Token == "" || issued.Invitation.Email != "recipient@example.com" || issued.Invitation.DeliveryStatus != PasswordInvitationDeliverySending {
			t.Fatalf("issue: %+v %v", issued, err)
		}
		retry, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(2*time.Hour))
		if err != nil || retry.Token != "" || retry.Invitation.ID != issued.Invitation.ID {
			t.Fatalf("retry: %+v %v", retry, err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "other@example.com", now.Add(time.Hour)); !errors.Is(err, ErrPasswordInvitationConflict) {
			t.Fatalf("conflicting body: %v", err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "other-owner", "another", issued.Invitation.Email, now.Add(time.Hour)); !errors.Is(err, ErrPasswordInvitationConflict) {
			t.Fatalf("duplicate pending: %v", err)
		}
		if _, err := store.AuthenticatePassword(ctx, "tenant", issued.Invitation.Email, invitationTestPassword); !errors.Is(err, ErrPasswordCredentialInvalid) {
			t.Fatalf("premature credential: %v", err)
		}
		queued, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", issued.Invitation.ID, PasswordInvitationDeliveryQueued, "notification")
		if err != nil || queued.NotificationID != "notification" || queued.DeliveryStatus != PasswordInvitationDeliveryQueued {
			t.Fatalf("delivery: %+v %v", queued, err)
		}
		if _, err := store.RecordPasswordInvitationDelivery(ctx, "other", issued.Invitation.ID, PasswordInvitationDeliverySent, "notification"); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("cross tenant delivery: %v", err)
		}
		listed, err := store.ListPasswordInvitations(ctx, "tenant", 10)
		if err != nil || len(listed) != 1 || listed[0].ID != issued.Invitation.ID {
			t.Fatalf("list: %+v %v", listed, err)
		}
	})
}

func TestPasswordInvitationAcceptanceIsAtomicAndTenantScoped(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "other", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("cross tenant: %v", err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, map[string]struct{}{}); !errors.Is(err, ErrPasswordInvitationNotAllowed) {
			t.Fatalf("allowlist: %v", err)
		}
		var wait sync.WaitGroup
		results := make(chan error, 2)
		for index := 0; index < 2; index++ {
			wait.Add(1)
			go func() {
				defer wait.Done()
				_, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil)
				results <- err
			}()
		}
		wait.Wait()
		close(results)
		accepted, rejected := 0, 0
		for err := range results {
			if err == nil {
				accepted++
			} else if errors.Is(err, ErrAccountChallengeInvalid) {
				rejected++
			} else {
				t.Fatal(err)
			}
		}
		if accepted != 1 || rejected != 1 {
			t.Fatalf("accepted=%d rejected=%d", accepted, rejected)
		}
		profile, err := store.AuthenticatePassword(ctx, "tenant", "recipient@example.com", invitationTestPassword)
		if err != nil || profile.AccountID == "" {
			t.Fatalf("normal sign in: %+v %v", profile, err)
		}
		if err := store.ReconcilePasswordCredentials(ctx, "tenant", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := store.EnsurePasswordAccount(ctx, "tenant", profile.UserEmail); err != nil {
			t.Fatalf("invitation credential must be unmanaged: %v", err)
		}
		listed, err := store.ListPasswordInvitations(ctx, "tenant", 10)
		if err != nil || len(listed) != 1 || listed[0].AcceptedAt == nil {
			t.Fatalf("accepted metadata: %+v %v", listed, err)
		}
	})
}

func TestPasswordInvitationExpiryAndReissue(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "first", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Hour)
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("expiry boundary: %v", err)
		}
		replacement, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "second", "recipient@example.com", now.Add(time.Hour))
		if err != nil || replacement.Token == "" || replacement.Invitation.ID == issued.Invitation.ID {
			t.Fatalf("replacement: %+v %v", replacement, err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", replacement.Token, invitationTestPassword, nil); err != nil {
			t.Fatalf("replacement acceptance: %v", err)
		}
		got, err := store.GetPasswordInvitation(ctx, "tenant", issued.Invitation.ID)
		if err != nil || got.AcceptedAt != nil {
			t.Fatalf("expired record: %+v %v", got, err)
		}
		if _, err := store.GetPasswordInvitation(ctx, "other", issued.Invitation.ID); !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("private get: %v", err)
		}
	})
}

func TestPasswordWorkCapacityPreservesInvitation(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		var work passwordWork
		switch store := store.(type) {
		case *MemoryPasswordCredentialStore:
			work = store.passwordWork
		case *DatabaseUserStore:
			work = store.passwordWork
		}
		for range cap(work) {
			if err := work.acquire(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.AuthenticatePassword(ctx, "tenant", issued.Invitation.Email, "x"); !errors.Is(err, ErrTransientCapacity) {
			t.Fatalf("login exceeded password capacity: %v", err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, "x", nil); !errors.Is(err, ErrTransientCapacity) {
			t.Fatalf("setup exceeded password capacity: %v", err)
		}
		for range cap(work) {
			work.release()
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, "x", nil); err != nil {
			t.Fatalf("setup should succeed after capacity is available: %v", err)
		}
		if _, err := store.AuthenticatePassword(ctx, "tenant", issued.Invitation.Email, "x"); err != nil {
			t.Fatalf("capacity rejection should leave login available: %v", err)
		}
	})
}

func TestPasswordInvitationRejectsExistingAccounts(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		before, err := store.UpsertProviderAccount(ctx, "tenant", AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "before", UserEmail: "before@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "before", "before@example.com", now.Add(time.Hour)); !errors.Is(err, ErrAccountExists) {
			t.Fatalf("existing provider account: %v", err)
		}
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "after", "after@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		after, err := store.UpsertProviderAccount(ctx, "tenant", AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "after", UserEmail: issued.Invitation.Email})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountExists) {
			t.Fatalf("acceptance conflict: %v", err)
		}
		if _, err := store.AuthenticatePassword(ctx, "tenant", issued.Invitation.Email, invitationTestPassword); !errors.Is(err, ErrPasswordCredentialInvalid) {
			t.Fatalf("conflicting account credential changed: %v", err)
		}
		for _, profile := range []AccountProfile{before, after} {
			if _, err := store.ResolveAccountProfile(ctx, "tenant", profile.AccountID); err != nil {
				t.Fatal(err)
			}
		}
		got, err := store.GetPasswordInvitation(ctx, "tenant", issued.Invitation.ID)
		if err != nil || got.AcceptedAt != nil {
			t.Fatalf("conflict consumed link: %+v %v", got, err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "other", "owner", "same-email", issued.Invitation.Email, now.Add(time.Hour)); err != nil {
			t.Fatalf("independent tenant: %v", err)
		}
	})
}

func TestPasswordInvitationOwnerBudgetAndReplay(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		var first IssuedPasswordInvitation
		for index := 0; index < 60; index++ {
			issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", fmt.Sprint(index), fmt.Sprintf("recipient%d@example.com", index), now.Add(time.Hour))
			if err != nil {
				t.Fatalf("fresh request %d: %v", index, err)
			}
			if index == 0 {
				first = issued
			}
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "61", "limited@example.com", now.Add(time.Hour)); !errors.Is(err, ErrAuthenticationRateLimited) {
			t.Fatalf("owner budget: %v", err)
		}
		replay, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "0", first.Invitation.Email, now.Add(time.Hour))
		if err != nil || replay.Token != "" || replay.Invitation.ID != first.Invitation.ID {
			t.Fatalf("rate limited replay: %+v %v", replay, err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "another-owner", "61", "independent@example.com", now.Add(time.Hour)); err != nil {
			t.Fatalf("independent owner: %v", err)
		}
		*now = now.Add(time.Minute)
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "62", "next-window@example.com", now.Add(time.Hour)); err != nil {
			t.Fatalf("budget reset: %v", err)
		}
	})
}

func TestPasswordInvitationDeliveryOutcomesAndInvalidInputs(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		for index, status := range []PasswordInvitationDeliveryStatus{PasswordInvitationDeliverySent, PasswordInvitationDeliveryFailed, PasswordInvitationDeliveryUncertain} {
			issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", fmt.Sprint(index), fmt.Sprintf("recipient%d@example.com", index), now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", issued.Invitation.ID, status, "notification")
			if err != nil || got.DeliveryStatus != status {
				t.Fatalf("outcome %s: %+v %v", status, got, err)
			}
			if _, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", issued.Invitation.ID, status, "changed"); !errors.Is(err, ErrPasswordInvitationConflict) {
				t.Fatalf("notification conflict: %v", err)
			}
			if _, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", issued.Invitation.ID, "unknown", "notification"); !errors.Is(err, ErrPasswordInvitationInvalid) {
				t.Fatalf("invalid delivery state: %v", err)
			}
		}
		for _, test := range []struct {
			tenant, owner, key, email string
			expires                   time.Time
		}{
			{"tenant", "owner", "key", "invalid", now.Add(time.Hour)},
			{"tenant", "owner", "", "recipient@example.com", now.Add(time.Hour)},
			{"tenant", "", "key", "recipient@example.com", now.Add(time.Hour)},
			{"", "owner", "key", "recipient@example.com", now.Add(time.Hour)},
			{"tenant", "owner", "key", "recipient@example.com", *now},
		} {
			if _, err := store.IssuePasswordInvitation(ctx, test.tenant, test.owner, test.key, test.email, test.expires); !errors.Is(err, ErrPasswordInvitationInvalid) {
				t.Fatalf("invalid request: %v", err)
			}
		}
		if _, err := store.ListPasswordInvitations(ctx, "tenant", 0); !errors.Is(err, ErrPasswordInvitationInvalid) {
			t.Fatalf("invalid limit: %v", err)
		}
	})
}

func TestPasswordInvitationRestartRetainsDigestAndBudget(t *testing.T) {
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	store, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var retained passwordInvitationRecord
	if err := store.db.Where(clause.Eq{Column: "id", Value: issued.Invitation.ID}).Take(&retained).Error; err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(retained)
	if err != nil || strings.Contains(string(encoded), issued.Token) || retained.TokenHash != hashOpaque(issued.Token) || retained.Purpose != passwordInvitationPurpose {
		t.Fatalf("persisted challenge must contain only digest: %v", err)
	}
	// Exhaust the owner's durable issue budget without generating unrelated invitations.
	key := passwordInvitationBudgets("tenant", "owner")[0].key
	if err := store.db.Model(&abuseBudgetRecord{}).Where(clause.Eq{Column: "key", Value: key}).Update("attempts", 60).Error; err != nil {
		t.Fatal(err)
	}
	pool, err := store.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	reopened.now = func() time.Time { return now }
	retry, err := reopened.IssuePasswordInvitation(ctx, "tenant", "owner", "request", issued.Invitation.Email, now.Add(time.Hour))
	if err != nil || retry.Token != "" || retry.Invitation.ID != issued.Invitation.ID {
		t.Fatalf("restart replay: %+v %v", retry, err)
	}
	if _, err := reopened.IssuePasswordInvitation(ctx, "tenant", "owner", "new", "new@example.com", now.Add(time.Hour)); !errors.Is(err, ErrAuthenticationRateLimited) {
		t.Fatalf("restart budget: %v", err)
	}
	if _, err := reopened.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); err != nil {
		t.Fatalf("restart acceptance: %v", err)
	}
	if _, err := reopened.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
		t.Fatalf("restart replay acceptance: %v", err)
	}
}

func TestPasswordInvitationReplayNeedsNoNewEntropy(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		previous := refreshTokenRandomSource
		refreshTokenRandomSource = failingRandomSource{}
		defer func() { refreshTokenRandomSource = previous }()
		replayed, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", issued.Invitation.Email, now.Add(time.Hour))
		if err != nil || replayed.Token != "" || replayed.Invitation.ID != issued.Invitation.ID {
			t.Fatalf("durable replay: %+v %v", replayed, err)
		}
	})
}

func TestPasswordInvitationTokenCollisionPreservesPriorLink(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		previous := refreshTokenRandomSource
		refreshTokenRandomSource = bytes.NewReader(bytes.Repeat([]byte{1}, 2*refreshOpaqueByteLength))
		defer func() { refreshTokenRandomSource = previous }()
		ctx := context.Background()
		first, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "first", "first@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "second", "second@example.com", now.Add(time.Hour)); err == nil {
			t.Fatal("token collision must reject new invitation")
		}
		profile, err := store.CompletePasswordInvitation(ctx, "tenant", first.Token, invitationTestPassword, nil)
		if err != nil || profile.UserEmail != first.Invitation.Email {
			t.Fatalf("retained link: %+v %v", profile, err)
		}
	})
}

func TestPasswordInvitationSchemaUpgradePreservesAccounts(t *testing.T) {
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	store, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := store.UpsertProviderAccount(ctx, "tenant", AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "retained", UserEmail: "retained@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Migrator().DropTable(&passwordInvitationRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Model(&schemaMigrationRecord{}).Where(clause.Eq{Column: "store_name", Value: userStoreErrorPrefix}).Update("version", 11).Error; err != nil {
		t.Fatal(err)
	}
	pool, err := store.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := reopened.ResolveAccountProfile(ctx, "tenant", profile.AccountID)
	if err != nil || retained.UserID != profile.UserID {
		t.Fatalf("retained account: %+v %v", retained, err)
	}
	if _, err := reopened.IssuePasswordInvitation(ctx, "tenant", "owner", "first", "invited@example.com", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("upgraded invitation schema: %v", err)
	}
}

func TestPasswordInvitationAcceptanceAcrossDatabaseHandles(t *testing.T) {
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	first, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := first.IssuePasswordInvitation(ctx, "tenant", "owner", "first", "invited@example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for _, store := range []*DatabaseUserStore{first, second} {
		wait.Add(1)
		go func(store *DatabaseUserStore) {
			defer wait.Done()
			_, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil)
			results <- err
		}(store)
	}
	wait.Wait()
	close(results)
	accepted, rejected := 0, 0
	for err := range results {
		if err == nil {
			accepted++
		} else if errors.Is(err, ErrAccountChallengeInvalid) {
			rejected++
		} else {
			t.Fatal(err)
		}
	}
	if accepted != 1 || rejected != 1 {
		t.Fatalf("accepted=%d rejected=%d", accepted, rejected)
	}
}
