package authkit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tyemirov/tauth/internal/tenants"
)

func TestVerifiedUserManagedPasswordsSurviveStartupReconciliation(t *testing.T) {
	ctx := context.Background()
	address := "sqlite://" + filepath.Join(t.TempDir(), "password-reconciliation.db")
	store, err := NewDatabaseUserStore(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	const tenantID = tenants.ConsoleTenantID
	const password = "a durable verified passphrase"
	expiration := time.Now().Add(time.Minute).Unix()
	signupEmail := "signup@example.com"
	signup, err := store.CreatePasswordSignup(ctx, tenantID, AccountPasswordRequest{UserEmail: signupEmail, Password: password}, expiration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyEmailChallenge(ctx, tenantID, signup.Token); err != nil {
		t.Fatal(err)
	}
	existing, err := store.UpsertGoogleAccount(ctx, tenantID, GoogleAccountIdentity{Subject: "existing-owner", UserEmail: "owner@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	linkEmail := "linked@example.com"
	link, err := store.CreatePasswordLink(ctx, tenantID, existing.AccountID, AccountPasswordRequest{UserEmail: linkEmail, Password: password}, expiration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyPasswordLink(ctx, tenantID, existing.AccountID, link.Token); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDatabaseUserStore(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.ReconcilePasswordCredentials(ctx, tenantID, nil); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		email     string
		accountID string
	}{
		{email: signupEmail, accountID: signup.AccountID},
		{email: linkEmail, accountID: existing.AccountID},
	} {
		t.Run(scenario.email, func(t *testing.T) {
			profile, err := reopened.AuthenticatePassword(ctx, tenantID, scenario.email, password)
			if err != nil || profile.AccountID != scenario.accountID {
				t.Fatalf("verified password after startup reconciliation: %v", err)
			}
		})
	}
}
