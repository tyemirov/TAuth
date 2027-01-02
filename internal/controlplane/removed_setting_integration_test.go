package controlplane_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testconfig"
)

// An earlier release stored allow_insecure_http in each tenant. The setting has no effect, and the
// local addresses of the tenant stay valid.
func TestStoredTenantWithTheRemovedHTTPSettingLoads(t *testing.T) {
	ctx := context.Background()
	config := testconfig.Prepare(t, appconfig.ApplicationConfig{Tenants: []tenants.FileTenant{{
		ID: "local", DisplayName: "Local", TenantOrigins: []string{"http://localhost:3000"}, GoogleWebClientID: "local-google", JWTSigningKey: "local-key",
		SessionCookieName: "local_session", RefreshCookieName: "local_refresh", SessionTTL: "15m", RefreshTTL: "720h",
	}}})
	store, err := controlplane.OpenExisting(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	reference, err := controlplane.NewSecretReference("local", "configuration-1", "configuration")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := store.LoadSecret(ctx, reference)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	document["allow_insecure_http"] = true
	document["account_management"] = map[string]any{"enabled": true, "email_delivery": map[string]any{
		"api_key": "mail-key", "email_verification_url": "http://localhost:3000/verify",
		"password_reset_url": "http://localhost:3000/reset", "password_link_url": "http://localhost:3000/link",
	}}
	encoded, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSecret(ctx, reference, encoded); err != nil {
		t.Fatal(err)
	}
	active, err := store.RuntimeTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tenant, _ := active.TenantByID("local")
	if got := strings.Join(tenant.Origins(), " "); got != "http://localhost:3000" {
		t.Errorf("origins = %s", got)
	}
	if got := tenant.AccountManagement().EmailDelivery().PasswordResetURL(); got != "http://localhost:3000/reset" {
		t.Errorf("password reset page = %s", got)
	}
}
