package authkit

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm/clause"
)

func TestPasswordInvitationInvalidTokenBudgetAndRecovery(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.WithValue(context.Background(), requestSourceKey{}, "invitation-recipient")
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for index := 0; index < 30; index++ {
			// A deliberately invalid password demonstrates that rejection precedes hashing.
			if _, err := store.CompletePasswordInvitation(ctx, "tenant", fmt.Sprintf("invalid-%d", index), "short", nil); !errors.Is(err, ErrAccountChallengeInvalid) {
				t.Fatalf("invalid attempt %d: %v", index, err)
			}
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAuthenticationRateLimited) {
			t.Fatalf("saturated source: %v", err)
		}
		*now = now.Add(time.Minute)
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); err != nil {
			t.Fatalf("recovered source: %v", err)
		}
	})
}

func TestPasswordInvitationAcceptanceBudgetPersistsOnRestart(t *testing.T) {
	ctx := context.WithValue(context.Background(), requestSourceKey{}, "recipient")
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
	for index := 0; index < 30; index++ {
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", "invalid", invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("invalid attempt: %v", err)
		}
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
	if _, err := reopened.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAuthenticationRateLimited) {
		t.Fatalf("reopened budget: %v", err)
	}
	now = now.Add(time.Minute)
	if _, err := reopened.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); err != nil {
		t.Fatalf("reopened recovery: %v", err)
	}
}

func TestPasswordInvitationStaleSendingAfterRestart(t *testing.T) {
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
	pool, err := store.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute + time.Second)
	reopened, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	reopened.now = func() time.Time { return now }
	got, err := reopened.GetPasswordInvitation(ctx, "tenant", issued.Invitation.ID)
	if err != nil || got.DeliveryStatus != PasswordInvitationDeliveryUncertain {
		t.Fatalf("stale get: %+v %v", got, err)
	}
	listed, err := reopened.ListPasswordInvitations(ctx, "tenant", 10)
	if err != nil || len(listed) != 1 || listed[0].DeliveryStatus != PasswordInvitationDeliveryUncertain {
		t.Fatalf("stale list: %+v %v", listed, err)
	}
	replayed, err := reopened.IssuePasswordInvitation(ctx, "tenant", "owner", "request", issued.Invitation.Email, now.Add(time.Hour))
	if err != nil || replayed.Token != "" || replayed.Invitation.DeliveryStatus != PasswordInvitationDeliveryUncertain {
		t.Fatalf("stale replay: %+v %v", replayed, err)
	}
	if _, err := reopened.IssuePasswordInvitation(ctx, "tenant", "owner", "new-request", issued.Invitation.Email, now.Add(time.Hour)); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("unclear outcome redispatch: %v", err)
	}
}

func TestPasswordInvitationExplicitRetryAfterDefinitiveFailure(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		for index, test := range []struct {
			status       PasswordInvitationDeliveryStatus
			notification string
			allow        bool
		}{
			{PasswordInvitationDeliveryFailed, "", true},
			{PasswordInvitationDeliveryFailed, "notification", false},
			{PasswordInvitationDeliveryUncertain, "", false},
			{PasswordInvitationDeliveryQueued, "notification", false},
			{PasswordInvitationDeliverySent, "notification", false},
		} {
			key := fmt.Sprint(index)
			email := fmt.Sprintf("recipient%d@example.com", index)
			first, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", key, email, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", first.Invitation.ID, test.status, test.notification); err != nil {
				t.Fatal(err)
			}
			replacement, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "new-"+key, email, now.Add(time.Hour))
			if !test.allow {
				if !errors.Is(err, ErrPasswordInvitationConflict) {
					t.Fatalf("unsafe retry %+v: %v", test, err)
				}
				continue
			}
			if err != nil || replacement.Token == "" {
				t.Fatalf("definitive retry: %+v %v", replacement, err)
			}
			for replayIndex := 0; replayIndex < 25; replayIndex++ {
				replay, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", key, email, now.Add(time.Hour))
				if err != nil || replay.Token != "" || replay.Invitation.ID != first.Invitation.ID {
					t.Fatalf("old idempotency: %+v %v", replay, err)
				}
			}
			if _, err := store.CompletePasswordInvitation(ctx, "tenant", first.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
				t.Fatalf("old token remained valid: %v", err)
			}
			if _, err := store.CompletePasswordInvitation(ctx, "tenant", replacement.Token, invitationTestPassword, nil); err != nil {
				t.Fatalf("replacement token: %v", err)
			}
		}
	})
}

func TestPasswordInvitationPermanentErasurePurgesPersonalHistory(t *testing.T) {
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	store, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	old, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "old", "recipient@example.com", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	accepted, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "accepted", old.Invitation.Email, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	profile, err := store.CompletePasswordInvitation(ctx, "tenant", accepted.Token, invitationTestPassword, nil)
	if err != nil {
		t.Fatal(err)
	}
	var linked passwordInvitationRecord
	if err := store.db.Where(clause.Eq{Column: "id", Value: accepted.Invitation.ID}).Take(&linked).Error; err != nil {
		t.Fatal(err)
	}
	if linked.AccountID != profile.AccountID {
		t.Fatalf("accepted invitation account binding: %q", linked.AccountID)
	}
	otherTenant, err := store.IssuePasswordInvitation(ctx, "other", "owner", "other", old.Invitation.Email, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	otherPerson, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "unrelated", "other@example.com", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := NewDatabaseRefreshTokenStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewAccountErasureCoordinator(store, store, refresh, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.beginAccountErasure(ctx, "tenant", profile.UserID, hashOpaque("erasure-status"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Process(ctx, job.OperationID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{old.Invitation.ID, accepted.Invitation.ID} {
		if _, err := store.GetPasswordInvitation(ctx, "tenant", id); !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("personal invitation retained: %v", err)
		}
	}
	if _, err := store.GetPasswordInvitation(ctx, "other", otherTenant.Invitation.ID); err != nil {
		t.Fatalf("other tenant removed: %v", err)
	}
	if _, err := store.GetPasswordInvitation(ctx, "tenant", otherPerson.Invitation.ID); err != nil {
		t.Fatalf("other recipient removed: %v", err)
	}
}

func TestPasswordInvitationFailedReplacementLeavesPriorTokenOnIssueFailure(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		ctx := context.Background()
		first, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "first", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", first.Invitation.ID, PasswordInvitationDeliveryFailed, ""); err != nil {
			t.Fatal(err)
		}
		previous := refreshTokenRandomSource
		refreshTokenRandomSource = failingRandomSource{}
		_, err = store.IssuePasswordInvitation(ctx, "tenant", "owner", "replacement", first.Invitation.Email, now.Add(time.Hour))
		refreshTokenRandomSource = previous
		if err == nil {
			t.Fatal("replacement must fail when token generation fails")
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", first.Token, invitationTestPassword, nil); err != nil {
			t.Fatalf("failed replacement invalidated prior token: %v", err)
		}
	})
}

func TestPasswordInvitationAdditiveSchemaTwelveUpgrade(t *testing.T) {
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	store, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"AccountID", "InvalidatedAt"} {
		if err := store.db.Migrator().DropColumn(&passwordInvitationRecord{}, column); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.db.Model(&schemaMigrationRecord{}).Where(clause.Eq{Column: "store_name", Value: userStoreErrorPrefix}).Update("version", 12).Error; err != nil {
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
	profile, err := reopened.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil)
	if err != nil {
		t.Fatalf("preserved pending invitation: %v", err)
	}
	var record passwordInvitationRecord
	if err := reopened.db.Where(clause.Eq{Column: "id", Value: issued.Invitation.ID}).Take(&record).Error; err != nil {
		t.Fatal(err)
	}
	if record.AccountID != profile.AccountID || record.InvalidatedAt != nil {
		t.Fatalf("current invitation schema: %+v", record)
	}
}
