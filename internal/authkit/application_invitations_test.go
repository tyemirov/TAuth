package authkit

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type applicationInvitationFixture struct {
	store *DatabaseUserStore
	url   string
	now   time.Time
}

func newApplicationInvitationFixture(t *testing.T) *applicationInvitationFixture {
	t.Helper()
	fixture := &applicationInvitationFixture{url: sqliteDatabaseURL(t), now: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)}
	fixture.open(t)
	return fixture
}

func (fixture *applicationInvitationFixture) open(t *testing.T) {
	t.Helper()
	store, err := NewDatabaseUserStore(context.Background(), fixture.url)
	if err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return fixture.now }
	fixture.store = store
	t.Cleanup(func() { db, _ := store.db.DB(); db.Close() })
}

func (fixture *applicationInvitationFixture) register(request, email string, allowed map[string]struct{}) (PasswordInvitation, error) {
	var registration PasswordInvitation
	err := fixture.store.db.Transaction(func(tx *gorm.DB) error {
		var err error
		registration, err = RegisterApplicationInvitation(tx, "tenant", "issuer", request, email, allowed, fixture.now)
		return err
	})
	return registration, err
}

func (fixture *applicationInvitationFixture) release(id, attempt string, allowed map[string]struct{}) (IssuedPasswordInvitation, error) {
	var issued IssuedPasswordInvitation
	err := fixture.store.db.Transaction(func(tx *gorm.DB) error {
		var err error
		issued, err = ReleaseApplicationInvitation(tx, "tenant", "issuer", id, attempt, allowed, fixture.now)
		return err
	})
	return issued, err
}

func (fixture *applicationInvitationFixture) record(id, attempt string, status PasswordInvitationDeliveryStatus, notification string) error {
	return fixture.store.db.Transaction(func(tx *gorm.DB) error {
		_, err := RecordApplicationDelivery(tx, "tenant", "issuer", id, attempt, status, notification, fixture.now)
		return err
	})
}

func TestApplicationInvitationLifecycle(t *testing.T) {
	ctx := context.Background()
	fixture := newApplicationInvitationFixture(t)
	store := fixture.store
	const recipient = "reviewer+pilot@example.com"
	registration, err := fixture.register("request", " Reviewer+Pilot@Example.com ", AllowedUserLookup([]string{" Reviewer+PILOT@example.com "}))
	if err != nil {
		t.Fatal(err)
	}
	if !registration.Created || registration.ID == "" || registration.Email != recipient || registration.DeliveryStatus != PasswordInvitationDeliveryRegistered || registration.AttemptID != "" || registration.Expired || !registration.ExpiresAt.Equal(fixture.now.Add(24*time.Hour)) {
		t.Fatalf("unexpected registration: %+v", registration)
	}
	if _, err := store.PreviewPasswordInvitation(ctx, "tenant", registration.ID, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
		t.Fatalf("registration reference is redeemable: %v", err)
	}
	if _, err := store.AuthenticatePassword(ctx, "tenant", recipient, invitationTestPassword); !errors.Is(err, ErrPasswordCredentialInvalid) {
		t.Fatalf("registration supplied a credential: %v", err)
	}
	if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "manual", recipient, fixture.now.Add(time.Hour)); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("manual invitation replaced an active registration: %v", err)
	}
	fixture.now = fixture.now.Add(2 * time.Hour)
	issued, err := fixture.release(registration.ID, "attempt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Token == "" || issued.Invitation.ID != registration.ID || issued.Invitation.AttemptID != "attempt" || issued.Invitation.DeliveryStatus != PasswordInvitationDeliverySending || !issued.Invitation.ExpiresAt.Equal(fixture.now.Add(48*time.Hour)) {
		t.Fatal("release must retain the reference and issue a fresh redemption window")
	}
	if err := fixture.record(registration.ID, "attempt", PasswordInvitationDeliverySent, "notification"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, map[string]struct{}{}); !errors.Is(err, ErrPasswordInvitationNotAllowed) {
		t.Fatalf("empty allowlist allowed acceptance: %v", err)
	}
	profile, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
		t.Fatalf("second acceptance: %v", err)
	}
	status, err := GetApplicationInvitation(store.db, "tenant", "issuer", registration.ID, "", fixture.now)
	if err != nil || status.AcceptedAt == nil || status.NotificationID != "notification" || status.DeliveryStatus != PasswordInvitationDeliverySent {
		t.Fatalf("accepted status: %+v %v", status, err)
	}
	refresh, err := NewDatabaseRefreshTokenStore(ctx, fixture.url)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewAccountErasureCoordinator(store, store, refresh, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.beginAccountErasure(ctx, "tenant", profile.UserID, hashOpaque("application-erasure"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Process(ctx, job.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := GetApplicationInvitation(store.db, "tenant", "issuer", registration.ID, "", fixture.now); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("registration survived erasure: %v", err)
	}
	var retained int64
	if err := store.db.Model(&applicationInvitationAttempt{}).Where(clause.Eq{Column: "invitation_id", Value: registration.ID}).Count(&retained).Error; err != nil || retained != 0 {
		t.Fatalf("attempts after erasure: %d, %v", retained, err)
	}
}

func TestApplicationInvitationScopeAndEligibility(t *testing.T) {
	fixture := newApplicationInvitationFixture(t)
	const email = "recipient@example.com"
	none := AllowedUserLookup([]string{})
	if _, err := fixture.register("request", email, none); !errors.Is(err, ErrPasswordInvitationNotAllowed) {
		t.Fatalf("registration with empty allowlist: %v", err)
	}
	registered, err := fixture.register("request", email, AllowedUserLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := fixture.register("request", email, nil)
	if err != nil || replayed.ID != registered.ID || replayed.Created {
		t.Fatalf("registration replay: %+v %v", replayed, err)
	}
	if _, err := fixture.register("request", "changed@example.com", nil); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("request body changed: %v", err)
	}
	if _, err := fixture.release(registered.ID, "first", none); !errors.Is(err, ErrPasswordInvitationNotAllowed) {
		t.Fatalf("release with empty allowlist: %v", err)
	}
	for _, scope := range []struct{ tenant, issuer string }{{"other", "issuer"}, {"tenant", "other"}} {
		if _, err := GetApplicationInvitation(fixture.store.db, scope.tenant, scope.issuer, registered.ID, "", fixture.now); !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("cross-scope read: %v", err)
		}
		if err := fixture.store.db.Transaction(func(tx *gorm.DB) error {
			_, err := ReleaseApplicationInvitation(tx, scope.tenant, scope.issuer, registered.ID, "first", nil, fixture.now)
			return err
		}); !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("cross-scope release: %v", err)
		}
	}
	if err := fixture.store.db.Transaction(func(tx *gorm.DB) error {
		_, err := RegisterApplicationInvitation(tx, "tenant", "other", "request", email, nil, fixture.now)
		return err
	}); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("second issuer shared a pending address: %v", err)
	}
	identity := AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "google-user", UserEmail: email}
	profile, err := fixture.store.UpsertProviderAccount(t.Context(), "tenant", identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.register("request", email, nil); !errors.Is(err, ErrAccountExists) {
		t.Fatalf("registration replay after Google sign-in: %v", err)
	}
	if _, err := fixture.release(registered.ID, "first", nil); !errors.Is(err, ErrAccountExists) {
		t.Fatalf("release after Google sign-in: %v", err)
	}
	linked, found, err := fixture.store.AuthenticateProviderAccount(t.Context(), "tenant", identity)
	if err != nil || !found || linked.AccountID != profile.AccountID || linked.UserID != profile.UserID {
		t.Fatalf("Google identity changed: %v", err)
	}
	var passwords int64
	err = fixture.store.db.Model(&passwordCredentialRecord{}).Where(invitationTenant("tenant"), clause.Eq{Column: "user_email", Value: email}).Count(&passwords).Error
	if err != nil || passwords != 0 {
		t.Fatalf("Google account acquired a password: %d, %v", passwords, err)
	}
}

func TestApplicationInvitationAttemptHistory(t *testing.T) {
	for _, test := range []struct {
		initial      PasswordInvitationDeliveryStatus
		notification string
	}{
		{PasswordInvitationDeliveryQueued, "receipt"},
		{PasswordInvitationDeliveryUncertain, "receipt"},
		{PasswordInvitationDeliveryFailed, ""},
	} {
		t.Run(string(test.initial), func(t *testing.T) {
			fixture := newApplicationInvitationFixture(t)
			registered, err := fixture.register("request", "first@example.com", nil)
			if err != nil {
				t.Fatal(err)
			}
			id := registered.ID
			first, err := fixture.release(id, "first", nil)
			if err != nil || first.Token == "" {
				t.Fatalf("initial release: %v", err)
			}
			if err := fixture.record(id, "first", test.initial, test.notification); err != nil {
				t.Fatal(err)
			}
			if test.initial != PasswordInvitationDeliveryFailed {
				if _, err := fixture.release(id, "replacement", nil); !errors.Is(err, ErrPasswordInvitationConflict) {
					t.Fatalf("unconfirmed failure admitted a replacement: %v", err)
				}
				if err := fixture.record(id, "first", PasswordInvitationDeliveryFailed, "another-receipt"); !errors.Is(err, ErrPasswordInvitationConflict) {
					t.Fatalf("different receipt changed outcome: %v", err)
				}
				if err := fixture.record(id, "first", PasswordInvitationDeliveryFailed, test.notification); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := fixture.store.IssuePasswordInvitation(context.Background(), "tenant", "owner", "manual", registered.Email, fixture.now.Add(time.Hour)); !errors.Is(err, ErrPasswordInvitationConflict) {
				t.Fatalf("manual issue displaced a funded reservation: %v", err)
			}
			fixture.open(t)
			replacement, err := fixture.release(id, "replacement", nil)
			if err != nil || replacement.Token == "" || replacement.Token == first.Token || replacement.Invitation.AttemptID != "replacement" {
				t.Fatalf("replacement: %v", err)
			}
			replay, err := fixture.release(id, "first", nil)
			if err != nil || replay.Token != "" || replay.Invitation.AttemptID != "first" || replay.Invitation.DeliveryStatus != PasswordInvitationDeliveryFailed || replay.Invitation.NotificationID != test.notification {
				t.Fatalf("original attempt replay: %+v %v", replay.Invitation, err)
			}
			nobody := AllowedUserLookup([]string{})
			replay, err = fixture.release(id, "first", nobody)
			if err != nil || replay.Token != "" || replay.Invitation.AttemptID != "first" {
				t.Fatalf("recipient policy change hid a recorded attempt: %+v %v", replay.Invitation, err)
			}
			if _, err := fixture.release(id, "third", nobody); !errors.Is(err, ErrPasswordInvitationNotAllowed) {
				t.Fatalf("new attempt ignored the recipient policy: %v", err)
			}
			if err := fixture.record(id, "first", PasswordInvitationDeliverySent, test.notification); !errors.Is(err, ErrPasswordInvitationConflict) {
				t.Fatalf("late attempt changed the replacement: %v", err)
			}
			if _, err := fixture.store.PreviewPasswordInvitation(context.Background(), "tenant", first.Token, nil); !errors.Is(err, ErrAccountChallengeInvalid) {
				t.Fatalf("superseded link still valid: %v", err)
			}
			if _, err := fixture.store.PreviewPasswordInvitation(context.Background(), "tenant", replacement.Token, nil); err != nil {
				t.Fatal(err)
			}
			other, err := fixture.register("other", "other@example.com", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.release(other.ID, "first", nil); !errors.Is(err, ErrPasswordInvitationConflict) {
				t.Fatalf("one attempt spanned two invitations: %v", err)
			}
		})
	}
}

func TestApplicationInvitationExpiryAndUncertainty(t *testing.T) {
	fixture := newApplicationInvitationFixture(t)
	registered, err := fixture.register("request", "reviewer@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture.now = registered.ExpiresAt
	if _, err := fixture.release(registered.ID, "first", nil); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("released expired registration: %v", err)
	}
	renewed, err := fixture.register("request", registered.Email, nil)
	if err != nil || renewed.ID != registered.ID || renewed.Created || renewed.Expired || !renewed.ExpiresAt.Equal(fixture.now.Add(24*time.Hour)) {
		t.Fatalf("registration renewal: %+v %v", renewed, err)
	}
	issued, err := fixture.release(registered.ID, "first", nil)
	if err != nil || issued.Token == "" {
		t.Fatalf("first attempt: %v", err)
	}
	fixture.now = fixture.now.Add(time.Minute)
	replay, err := fixture.release(registered.ID, "first", nil)
	if err != nil || replay.Token != "" || replay.Invitation.DeliveryStatus != PasswordInvitationDeliveryUncertain {
		t.Fatalf("stale sending attempt: %+v %v", replay.Invitation, err)
	}
	if err := fixture.record(registered.ID, "first", PasswordInvitationDeliveryUncertain, ""); err != nil {
		t.Fatal(err)
	}
	if err := fixture.record(registered.ID, "first", PasswordInvitationDeliveryFailed, ""); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("unconfirmed failure made the delivery replaceable: %v", err)
	}
	if _, err := fixture.release(registered.ID, "next", nil); !errors.Is(err, ErrPasswordInvitationConflict) {
		t.Fatalf("uncertain delivery replaced prematurely: %v", err)
	}
	fixture.now = issued.Invitation.ExpiresAt
	status, err := GetApplicationInvitation(fixture.store.db, "tenant", "issuer", registered.ID, "", fixture.now)
	if err != nil || !status.Expired {
		t.Fatalf("expiry: %+v %v", status, err)
	}
	next, err := fixture.release(registered.ID, "next", nil)
	if err != nil || next.Token == "" || next.Invitation.Expired {
		t.Fatalf("explicit replacement after expiry: %v", err)
	}
}

func TestApplicationInvitationBudget(t *testing.T) {
	fixture := newApplicationInvitationFixture(t)
	for index := range 60 {
		if _, err := fixture.register(fmt.Sprint(index), fmt.Sprintf("reviewer%d@example.com", index), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixture.register("over", "over@example.com", nil); !errors.Is(err, ErrAuthenticationRateLimited) {
		t.Fatalf("issuer budget: %v", err)
	}
	replay, err := fixture.register("0", "reviewer0@example.com", nil)
	if err != nil || replay.Created {
		t.Fatalf("budget charged for replay: %v", err)
	}
	if _, err := fixture.release(replay.ID, "first", nil); !errors.Is(err, ErrAuthenticationRateLimited) {
		t.Fatalf("release bypassed issuer budget: %v", err)
	}
	fixture.now = fixture.now.Add(time.Minute)
	if _, err := fixture.release(replay.ID, "first", nil); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationInvitationCompetingWriters(t *testing.T) {
	fixture := newApplicationInvitationFixture(t)
	other := *fixture
	other.open(t)
	const recipient = "simultaneous@example.com"
	begin := make(chan struct{})
	conflicts := make(chan error, 2)
	go func() {
		<-begin
		_, err := fixture.register("competing", recipient, nil)
		conflicts <- err
	}()
	go func() {
		<-begin
		_, err := other.store.IssuePasswordInvitation(context.Background(), "tenant", "owner", "manual", recipient, other.now.Add(time.Hour))
		conflicts <- err
	}()
	close(begin)
	successes := 0
	for range 2 {
		if err := <-conflicts; err == nil {
			successes++
		} else if !errors.Is(err, ErrPasswordInvitationConflict) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("simultaneous manual and application reservations: %d", successes)
	}
	registration, err := fixture.register("another", "concurrent@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	type releaseResult struct {
		issued IssuedPasswordInvitation
		err    error
	}
	releases := make(chan releaseResult, 2)
	for _, caller := range []*applicationInvitationFixture{fixture, &other} {
		go func() {
			<-start
			issued, err := caller.release(registration.ID, "same-attempt", nil)
			releases <- releaseResult{issued, err}
		}()
	}
	close(start)
	tokens := 0
	for range 2 {
		result := <-releases
		if result.err != nil || result.issued.Invitation.AttemptID != "same-attempt" {
			t.Fatalf("concurrent attempt: %v", result.err)
		}
		if result.issued.Token != "" {
			tokens++
		}
	}
	if tokens != 1 {
		t.Fatalf("dispatch tokens from one attempt: %d", tokens)
	}
}

func TestApplicationInvitationReplacesUndeliveredManualInvitation(t *testing.T) {
	const recipient = "undelivered@example.com"
	manual := func(t *testing.T, fixture *applicationInvitationFixture, status PasswordInvitationDeliveryStatus, notification string) string {
		t.Helper()
		issued, err := fixture.store.IssuePasswordInvitation(t.Context(), "tenant", "owner", "manual", recipient, fixture.now.Add(48*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.store.RecordPasswordInvitationDelivery(t.Context(), "tenant", issued.Invitation.ID, status, notification); err != nil {
			t.Fatal(err)
		}
		return issued.Token
	}
	preview := func(fixture *applicationInvitationFixture, token string) error {
		_, err := fixture.store.PreviewPasswordInvitation(context.Background(), "tenant", token, nil)
		return err
	}
	for _, test := range []struct {
		status       PasswordInvitationDeliveryStatus
		notification string
		want         error
	}{
		{PasswordInvitationDeliveryFailed, "", nil},
		{PasswordInvitationDeliveryFailed, "receipt", ErrPasswordInvitationConflict},
		{PasswordInvitationDeliveryUncertain, "", ErrPasswordInvitationConflict},
		{PasswordInvitationDeliveryQueued, "receipt", ErrPasswordInvitationConflict},
		{PasswordInvitationDeliverySending, "", ErrPasswordInvitationConflict},
	} {
		t.Run(fmt.Sprintf("%s %q", test.status, test.notification), func(t *testing.T) {
			fixture := newApplicationInvitationFixture(t)
			token := manual(t, fixture, test.status, test.notification)
			registered, err := fixture.register("request", recipient, nil)
			if !errors.Is(err, test.want) || registered.Created != (test.want == nil) {
				t.Fatalf("registration: %+v %v", registered, err)
			}
			if err := preview(fixture, token); errors.Is(err, ErrAccountChallengeInvalid) != (test.want == nil) {
				t.Fatalf("manual setup link: %v", err)
			}
		})
	}
	t.Run("renewal and replacement", func(t *testing.T) {
		fixture := newApplicationInvitationFixture(t)
		registered, err := fixture.register("request", recipient, nil)
		if err != nil {
			t.Fatal(err)
		}
		fixture.now = registered.ExpiresAt
		manual(t, fixture, PasswordInvitationDeliveryFailed, "")
		if _, err := fixture.register("request", recipient, nil); err != nil {
			t.Fatalf("renewal: %v", err)
		}
		released, err := fixture.release(registered.ID, "first", nil)
		if err != nil {
			t.Fatal(err)
		}
		fixture.now = released.Invitation.ExpiresAt
		issued, err := fixture.store.IssuePasswordInvitation(t.Context(), "tenant", "owner", "second", recipient, fixture.now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.store.RecordPasswordInvitationDelivery(t.Context(), "tenant", issued.Invitation.ID, PasswordInvitationDeliveryFailed, ""); err != nil {
			t.Fatal(err)
		}
		if next, err := fixture.release(registered.ID, "second", nil); err != nil || next.Token == "" {
			t.Fatalf("release after an undelivered manual invitation: %v", err)
		}
		if err := preview(fixture, issued.Token); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("manual setup link survived replacement: %v", err)
		}
	})
	t.Run("rejected registration", func(t *testing.T) {
		fixture := newApplicationInvitationFixture(t)
		token := manual(t, fixture, PasswordInvitationDeliveryFailed, "")
		for index := range 60 {
			if _, err := fixture.register(fmt.Sprint(index), fmt.Sprintf("reviewer%d@example.com", index), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := fixture.register("request", recipient, nil); !errors.Is(err, ErrAuthenticationRateLimited) {
			t.Fatalf("issuer budget: %v", err)
		}
		if err := preview(fixture, token); err != nil {
			t.Fatalf("rejected registration retired the manual invitation: %v", err)
		}
	})
	t.Run("other tenant", func(t *testing.T) {
		fixture := newApplicationInvitationFixture(t)
		token := manual(t, fixture, PasswordInvitationDeliveryFailed, "")
		if err := fixture.store.db.Transaction(func(tx *gorm.DB) error {
			_, err := RegisterApplicationInvitation(tx, "other", "issuer", "request", recipient, nil, fixture.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := preview(fixture, token); err != nil {
			t.Fatalf("another tenant retired the manual invitation: %v", err)
		}
	})
}
