package authkit

import (
	"context"
	"testing"

	"gorm.io/gorm/clause"
)

func TestResolveAccountForUserUsesExactApplicationSubject(t *testing.T) {
	ctx := context.Background()
	users, err := NewDatabaseUserStore(ctx, sqliteDatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	account, err := users.UpsertProviderAccount(ctx, "tenant", AccountProviderIdentity{Provider: "google", Subject: "provider-stable", UserEmail: "parent@example.com", DisplayName: "Parent"})
	if err != nil {
		t.Fatal(err)
	}
	publicID, err := newOpaqueAccountID()
	if err != nil {
		t.Fatal(err)
	}
	if publicID == account.AccountID {
		t.Fatal("fixture requires distinct identifiers")
	}
	if err = users.db.Model(&databaseAccountRecord{}).Where(clause.Eq{Column: "tenant_id", Value: "tenant"}, clause.Eq{Column: "account_id", Value: account.AccountID}).Update("user_id", publicID).Error; err != nil {
		t.Fatal(err)
	}
	current, err := users.ResolveAccountForUser(ctx, "tenant", publicID)
	if err != nil || current.AccountID != account.AccountID || current.UserID != publicID {
		t.Fatalf("application subject mapping=%+v err=%v", current, err)
	}
	if _, err = users.ResolveAccountForUser(ctx, "tenant", account.AccountID); err == nil {
		t.Fatal("internal account ID accepted as public fallback")
	}
	if _, err = users.ResolveAccountForUser(ctx, "other", publicID); err == nil {
		t.Fatal("public subject escaped tenant")
	}
	if _, err = users.ResolveAccountProfile(ctx, "tenant", "google:provider-stable"); err == nil {
		t.Fatal("provider subject accepted as internal account ID")
	}
}
