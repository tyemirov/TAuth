package main

import (
	"testing"
	"time"

	"github.com/tyemirov/tauth/internal/controlplane"
	"gorm.io/gorm/clause"
)

// TestManagementCredentialRetentionHTTP covers the cleanup that a credential creation runs:
// credentials revoked more than 30 days ago and their creation receipts are removed.
func TestManagementCredentialRetentionHTTP(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		input := owner.tenantInput("Credential retention app")
		app := input["app_id"].(string)
		created, _ := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "credential-retention-app")
		id := created["id"].(string)
		_, _, expiredPath := providerCredential(owner, app, id, []string{"read"}, "retention-expired")
		_, _, recentPath := providerCredential(owner, app, id, []string{"read"}, "retention-recent")
		owner.request("DELETE", expiredPath, nil, 204)
		owner.request("DELETE", recentPath, nil, 204)
		db := providerFixtureDB(owner)
		expiredID := expiredPath[len(controlplane.CredentialsPath)+1:]
		if err := db.Table("provisioning_credentials").Where(clause.Eq{Column: "id", Value: expiredID}).Update("revoked_at", time.Now().UTC().Add(-31*24*time.Hour)).Error; err != nil {
			t.Fatal(err)
		}
		receipts := func(location string) int64 {
			var count int64
			if err := db.Table("management_receipts").Where(clause.Eq{Column: "path", Value: controlplane.CredentialsPath}, clause.Eq{Column: "location", Value: location}).Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			return count
		}
		if receipts(expiredPath) != 1 || receipts(recentPath) != 1 {
			t.Fatal("credential creation receipts missing before cleanup")
		}

		providerCredential(owner, app, id, []string{"read"}, "retention-trigger")
		if receipts(expiredPath) != 0 {
			t.Fatal("the receipt of a credential revoked more than 30 days ago remains")
		}
		if receipts(recentPath) != 1 {
			t.Fatal("cleanup removed the receipt of a recently revoked credential")
		}
		var remaining int64
		if err := db.Table("provisioning_credentials").Where(clause.Eq{Column: "id", Value: expiredID}).Count(&remaining).Error; err != nil || remaining != 0 {
			t.Fatalf("expired credential rows = %d, %v", remaining, err)
		}
	})
}
