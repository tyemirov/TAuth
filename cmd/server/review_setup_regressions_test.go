package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/cookiejar"
	"path/filepath"
	"testing"
	"time"

	"github.com/tyemirov/tauth/deployment/migrations"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/testconfig"
)

func TestConsoleConfiguredPasswordsSeedWhileSignInPaused(t *testing.T) {
	const password = "fixture-customer-password"
	const email = "customer@example.com"
	const removedEmail = "removed@example.com"
	const origin = "http://localhost:9561"
	ctx := context.Background()
	config := testconfig.Prepare(t, appconfig.ApplicationConfig{Server: appconfig.ServerSettings{EnableCORS: true, EnableTenantHeaderOverride: true}})
	users, err := authkit.NewDatabaseUserStore(ctx, config.Server.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	consoleAccount, err := users.UpsertGoogleAccount(ctx, controlplane.ConsoleTenantID, authkit.GoogleAccountIdentity{Subject: "owner", UserEmail: "owner@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store, err := controlplane.Open(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	ownerAccount, _, err := store.Provision(ctx, appconfig.DefaultJWTIssuer, consoleAccount.UserID, consoleAccount.UserEmail, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	hash, err := authkit.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	paused := false
	tenant := tenants.FileTenant{
		ID: "managed-passwords", DisplayName: "Managed passwords", TenantOrigins: []string{origin},
		GoogleWebClientID: "customer-client", JWTSigningKey: "customer-signing-key",
		SessionCookieName: "customer_session", RefreshCookieName: "customer_refresh",
		SessionTTL: "15m", RefreshTTL: "720h", AllowInsecureHTTP: true,
		PasswordAuth: tenants.FilePasswordAuth{Enabled: true, Users: []tenants.FilePasswordUser{{Email: email, DisplayName: "Managed customer", PasswordHash: hash}}},
		SignInPolicy: tenants.SignInPolicy{Password: &paused},
	}
	if _, err := migrations.Apply(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey, "paused-passwords", ownerAccount.ID, "password-fixture", "Password fixture", tenants.FileDocument{Tenants: []tenants.FileTenant{tenant}}); err != nil {
		t.Fatal(err)
	}
	if err := users.UpsertPasswordCredential(ctx, tenant.ID, authkit.PasswordCredentialSeed{UserEmail: removedEmail, DisplayName: "Removed customer", PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	withPreparedManagementService(t, config, consoleGoogleValidator{}, func(owner consoleHTTP) {
		application := owner
		application.origin = origin
		application.tenant = tenant.ID
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		application.client = &client
		login := map[string]any{"email": email, "password": password}
		application.request("POST", "/auth/password/login", login, 404)

		path := controlplane.TenantsPath + "/" + tenant.ID + "/configuration"
		configuration, headers := owner.request("GET", path, nil, 200)
		update := passwordPolicyConfigurationInput(configuration)
		update["local_development"] = true
		update["sign_in_policy"] = map[string]any{"password": true}
		owner.request("PUT", path, update, 200, "If-Match", headers.Get("ETag"))
		signedIn, _ := application.request("POST", "/auth/password/login", login, 200)
		if signedIn["user_email"] != email || signedIn["display"] != "Managed customer" {
			t.Fatalf("unexpected managed password profile: %v", signedIn)
		}
		application.request("POST", "/auth/password/login", map[string]any{"email": removedEmail, "password": password}, 401)
	})
}

func TestSeedPasswordUsersReconcilesRemovedPasswordBlock(t *testing.T) {
	const password = "fixture-customer-password"
	const seededEmail = "seeded@example.com"
	const linkedEmail = "linked@example.com"
	ctx := t.Context()
	store, err := authkit.NewDatabaseUserStore(ctx, migrateTestDatabase(t, "sqlite://"+filepath.Join(t.TempDir(), "tauth.db")))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := authkit.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	tenant := tenants.FileTenant{
		ID: "password-block", DisplayName: "Password block", TenantOrigins: []string{"https://customer.example"},
		GoogleWebClientID: "customer-client", JWTSigningKey: "customer-signing-key",
		SessionCookieName: "customer_session", RefreshCookieName: "customer_refresh",
		SessionTTL: "15m", RefreshTTL: "720h",
		PasswordAuth: tenants.FilePasswordAuth{Enabled: true, Users: []tenants.FilePasswordUser{{Email: seededEmail, DisplayName: "Seeded customer", PasswordHash: hash}}},
		SignInPolicy: tenants.SignInPolicy{Password: &enabled},
	}
	load := func() tenants.Config {
		config, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{tenant}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	if err := seedPasswordUsers(ctx, load(), store, store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticatePassword(ctx, tenant.ID, seededEmail, password); err != nil {
		t.Fatalf("authenticate initial seed: %v", err)
	}
	account, err := store.UpsertGoogleAccount(ctx, tenant.ID, authkit.GoogleAccountIdentity{Subject: "customer", UserEmail: linkedEmail})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := store.CreatePasswordLink(ctx, tenant.ID, account.AccountID, authkit.AccountPasswordRequest{UserEmail: linkedEmail, Password: password}, time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyPasswordLink(ctx, tenant.ID, account.AccountID, challenge.Token); err != nil {
		t.Fatal(err)
	}

	tenant.PasswordAuth = tenants.FilePasswordAuth{}
	config := load()
	if !config.Tenants()[0].PasswordAuthEnabled() {
		t.Fatal("explicit password sign-in policy must stay enabled")
	}
	if err := seedPasswordUsers(ctx, config, store, store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticatePassword(ctx, tenant.ID, seededEmail, password); !errors.Is(err, authkit.ErrPasswordCredentialInvalid) {
		t.Fatalf("removed seed must fail authentication, got %v", err)
	}
	linked, err := store.AuthenticatePassword(ctx, tenant.ID, linkedEmail, password)
	if err != nil || linked.AccountID != account.AccountID {
		t.Fatalf("account-managed password must retain its account: %v", err)
	}
}

func TestConsoleGoogleKeyExportRefreshesMatchingAttestation(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		before, _ := owner.request("GET", controlplane.OwnerPath, nil, 200)
		owner.request("GET", controlplane.AccountsPath, nil, 200)
		_, created := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Latest provider email"), 201, "Idempotency-Key", "attestation-tenant")
		path := created.Get("Location")
		configuration, headers := owner.request("GET", path+"/configuration", nil, 200)
		etag := headers.Get("ETag")
		challenge, _ := owner.request("POST", path+"/reauthentications", map[string]any{"revision": configuration["revision"], "operation": "session-key-export"}, 201, "If-Match", etag, "Idempotency-Key", "attestation-challenge")
		other := owner
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		other.client = &client
		other.login("other-owner", "console-client")
		other.request("PUT", controlplane.OwnerPath, nil, 201)

		export := func(subject, email, key string, status int) {
			claims, err := json.Marshal(map[string]any{
				"aud": "console-client", "iss": "https://accounts.google.com", "sub": subject,
				"email": email, "email_verified": true, "nonce": challenge["nonce"], "iat": time.Now().Unix(),
			})
			if err != nil {
				t.Fatal(err)
			}
			owner.request("POST", path+"/key-exports", map[string]any{"reauthentication_id": challenge["id"], "google_id_token": string(claims)}, status, "If-Match", etag, "Idempotency-Key", key)
		}
		export("other-owner", "unrelated@example.com", "substituted-attestation", 403)
		owner.request("GET", controlplane.AccountsPath, nil, 200)
		export("other-owner", "owner@example.com", "unrelated-attestation", 403)
		other.request("GET", controlplane.AccountsPath, nil, 403)
		export("owner", "Current-Owner@example.com", "current-attestation", 201)
		owner.request("GET", controlplane.AccountsPath, nil, 403)
		after, _ := owner.request("GET", controlplane.OwnerPath, nil, 200)
		if after["id"] != before["id"] || after["contact_email"] != before["contact_email"] || after["administrator"] != false {
			t.Fatalf("confirmation changed owner profile or retained obsolete access: %v", after)
		}
	}, "owner@example.com")
}
