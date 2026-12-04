package authkit

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm/clause"
)

type testRetainedOwnerBinding struct {
	Issuer          string `gorm:"primaryKey"`
	ConsoleTenantID string `gorm:"primaryKey"`
	Subject         string `gorm:"primaryKey"`
}

func (testRetainedOwnerBinding) TableName() string {
	return (retainedConsoleOwnerSubject{}).TableName()
}

func TestConsoleGoogleAttestationMigrationUsesRetainedProviderEvidenceOnce(t *testing.T) {
	const issuer = "tauth"
	const tenantID = tenants.ConsoleTenantID
	ctx := context.Background()
	address := "sqlite://" + filepath.Join(t.TempDir(), "console-attestations.db")
	store, err := NewDatabaseUserStore(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.AutoMigrate(&testRetainedOwnerBinding{}); err != nil {
		t.Fatal(err)
	}
	scenarios := []struct {
		subject       string
		bindingIssuer string
		mixed         bool
	}{
		{subject: "trusted", bindingIssuer: issuer},
		{subject: "mixed", bindingIssuer: issuer, mixed: true},
		{subject: "other-issuer", bindingIssuer: "other"},
	}
	subjects := make([]string, 0, len(scenarios))
	profiles := make(map[string]AccountProfile, len(scenarios))
	for _, scenario := range scenarios {
		email := scenario.subject + "@example.com"
		profile, err := store.UpsertGoogleAccount(ctx, tenantID, GoogleAccountIdentity{Subject: scenario.subject, UserEmail: email})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.UpsertAccountUser(ctx, tenantID, profile.AccountID, email, email, ""); err != nil {
			t.Fatal(err)
		}
		if err := store.db.Model(&databaseAccountIdentityRecord{}).Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "provider_id", Value: scenario.subject}).Update("verified_email", "").Error; err != nil {
			t.Fatal(err)
		}
		if scenario.mixed {
			if _, err := store.LinkProviderIdentity(ctx, tenantID, profile.AccountID, AccountProviderIdentity{Provider: accountProviderApple, Subject: "apple-subject", UserEmail: email}); err != nil {
				t.Fatal(err)
			}
		}
		binding := testRetainedOwnerBinding{Issuer: scenario.bindingIssuer, ConsoleTenantID: tenantID, Subject: profile.UserID}
		if err := store.db.Create(&binding).Error; err != nil {
			t.Fatal(err)
		}
		subjects = append(subjects, profile.UserID)
		profiles[scenario.subject] = profile
	}
	expected := map[string][]string{profiles["trusted"].UserID: {"trusted@example.com"}}
	check := func(adapter *DatabaseUserStore) {
		t.Helper()
		if err := adapter.BackfillConsoleGoogleAttestations(ctx, issuer); err != nil {
			t.Fatal(err)
		}
		actual, err := adapter.ConsoleGoogleVerifiedEmails(ctx, subjects)
		if err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("console Google attestations: %v, %v", actual, err)
		}
	}
	check(store)
	if _, err := store.UnlinkIdentity(ctx, tenantID, profiles["mixed"].AccountID, accountProviderApple, "apple-subject"); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDatabaseUserStore(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	check(reopened)
}
