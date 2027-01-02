package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/testconfig"
	"gorm.io/gorm/clause"
)

func TestConsoleOwnerAuthorizationUsesVerifiedGoogleBinding(t *testing.T) {
	const allowedEmail = "operator@example.com"
	const retainedSubject = "google:retained-operator"
	const googleSubject = "provider-operator"
	const otherGoogleSubject = "other-google-owner"
	const otherGoogleEmail = "other-google@example.com"
	const tenantID = controlplane.ConsoleTenantID
	ctx := context.Background()
	config := testconfig.Prepare(t, appconfig.ApplicationConfig{
		Admin:  appconfig.AdminSettings{Emails: []string{"Operator@example.com"}},
		Server: appconfig.ServerSettings{EnableCORS: true, EnableTenantHeaderOverride: true},
	})
	store, err := controlplane.Open(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	console, err := store.Console(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config.Server.CORSAllowedOrigins = console.TenantOrigins
	users, err := authkit.NewDatabaseUserStore(ctx, config.Server.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := users.UpsertGoogleAccount(ctx, tenantID, authkit.GoogleAccountIdentity{Subject: googleSubject, UserEmail: allowedEmail, DisplayName: "Retained operator"})
	if err != nil {
		t.Fatal(err)
	}
	db, err := authkit.OpenControlDatabase(ctx, config.Server.DatabaseURL, false)
	if err != nil {
		t.Fatal(err)
	}
	if pool, err := db.DB(); err == nil {
		defer pool.Close()
	}
	if err := db.Table("accounts").Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "account_id", Value: retained.AccountID}).Update("user_id", retainedSubject).Error; err != nil {
		t.Fatal(err)
	}
	retained.UserID, _, err = users.UpsertAccountUser(ctx, tenantID, retained.AccountID, allowedEmail, retained.DisplayName, "")
	if err != nil || retained.UserID != retainedSubject {
		t.Fatalf("prepare distinct console public subject: %v", err)
	}
	if db.Migrator().HasColumn("account_identities", "verified_email") {
		if err := db.Table("account_identities").Where(clause.Eq{Column: "tenant_id", Value: tenantID}, clause.Eq{Column: "account_id", Value: retained.AccountID}).Update("verified_email", "").Error; err != nil {
			t.Fatal(err)
		}
	}
	retainedOwner, _, err := store.Provision(ctx, appconfig.DefaultJWTIssuer, retained.UserID, "old-contact@example.com", retained.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	other, err := users.UpsertProviderAccount(ctx, tenantID, authkit.AccountProviderIdentity{Provider: "apple", Subject: "unrelated-apple", UserEmail: allowedEmail, DisplayName: "Other owner"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := users.UpsertAccountUser(ctx, tenantID, other.AccountID, other.UserEmail, other.DisplayName, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := users.LinkProviderIdentity(ctx, tenantID, other.AccountID, authkit.AccountProviderIdentity{Provider: "google", Subject: otherGoogleSubject, UserEmail: otherGoogleEmail}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Provision(ctx, appconfig.DefaultJWTIssuer, other.UserID, other.UserEmail, other.DisplayName); err != nil {
		t.Fatal(err)
	}

	restoreValidator := withGoogleValidatorBuilderStub(func(context.Context) (authkit.GoogleTokenValidator, error) { return consoleGoogleValidator{}, nil })
	defer restoreValidator()
	restoreServer := withServeHTTPStub(func(server *http.Server) error {
		listener := httptest.NewTLSServer(server.Handler)
		defer listener.Close()
		clientFor := func(t *testing.T, profile authkit.AccountProfile) consoleHTTP {
			t.Helper()
			client := *listener.Client()
			client.Jar, _ = cookiejar.New(nil)
			address, err := url.Parse(listener.URL)
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := authkit.MintAppJWT(authkit.NewSystemClock(), tenantID, profile.UserID, profile.UserEmail, profile.DisplayName, "", profile.Roles, appconfig.DefaultJWTIssuer, []byte(console.JWTSigningKey), time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			client.Jar.SetCookies(address, []*http.Cookie{{Name: console.SessionCookieName, Value: token, Secure: true, Path: "/"}})
			return consoleHTTP{t: t, client: &client, base: listener.URL, origin: console.TenantOrigins[0]}
		}
		if len(config.Admin.Emails) == 0 {
			alternate := clientFor(t, other)
			if current, _ := alternate.request("GET", controlplane.OwnerPath, nil, 200); current["administrator"] != false {
				t.Fatalf("removing the configured Google email retained directory access: %v", current)
			}
			alternate.request("GET", controlplane.AccountsPath, nil, 403)
			return http.ErrServerClosed
		}
		t.Run("retained public subject can export", func(t *testing.T) {
			owner := clientFor(t, retained)
			_, headers := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Retained application"), 201, "Idempotency-Key", "retained-application")
			path := headers.Get("Location")
			_, headers = owner.request("GET", path+"/configuration", nil, 200)
			saved, headers := owner.request("PUT", path+"/configuration", map[string]any{"google_web_client_id": "customer-google", "frontend_origins": []string{"http://localhost:9591"}, "api_base_url": "https://localhost:9592", "local_development": true, "session_ttl": "1m", "refresh_ttl": "1h"}, 200, "If-Match", headers.Get("ETag"))
			etag := headers.Get("ETag")
			owner.request("POST", path+"/activations", map[string]any{"revision": saved["revision"]}, 201, "If-Match", etag, "Idempotency-Key", "retained-activation")
			challenge, _ := owner.request("POST", path+"/reauthentications", map[string]any{"revision": saved["revision"], "operation": "session-key-export"}, 201, "If-Match", etag, "Idempotency-Key", "retained-challenge")
			owner.request("POST", path+"/key-exports", map[string]any{"reauthentication_id": challenge["id"]}, 403, "If-Match", etag, "Idempotency-Key", "missing-confirmation")
			token, _ := json.Marshal(map[string]any{"aud": "console-client", "iss": "https://accounts.google.com", "sub": googleSubject, "email": allowedEmail, "email_verified": true, "nonce": challenge["nonce"], "iat": time.Now().Unix()})
			owner.request("POST", path+"/key-exports", map[string]any{"reauthentication_id": challenge["id"], "google_id_token": string(token)}, 201, "If-Match", etag, "Idempotency-Key", "retained-export")
		})
		t.Run("directory requires attestation", func(t *testing.T) {
			owner := clientFor(t, retained)
			alternate := clientFor(t, other)
			if current, _ := alternate.request("PUT", controlplane.OwnerPath, nil, 200); current["administrator"] != false || current["id"] == retainedOwner.ID {
				t.Fatalf("alternate email inherited directory rights or owner binding: %v", current)
			}
			alternate.request("GET", controlplane.AccountsPath, nil, 403)
			current, _ := owner.request("GET", controlplane.OwnerPath, nil, 200)
			if current["administrator"] != true || current["id"] != retainedOwner.ID {
				t.Fatalf("retained Google attestation missing: %v", current)
			}
			appleIdentity := authkit.AccountProviderIdentity{Provider: "apple", Subject: "retained-apple", UserEmail: "retained@privaterelay.appleid.com"}
			if _, err := users.LinkProviderIdentity(ctx, tenantID, retained.AccountID, appleIdentity); err != nil {
				t.Fatal(err)
			}
			linked, err := users.UpsertProviderAccount(ctx, tenantID, appleIdentity)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := users.UpsertAccountUser(ctx, tenantID, linked.AccountID, linked.UserEmail, linked.DisplayName, ""); err != nil {
				t.Fatal(err)
			}
			if current, _ := owner.request("PUT", controlplane.OwnerPath, nil, 200); current["administrator"] != true || current["contact_email"] != appleIdentity.UserEmail {
				t.Fatalf("Apple contact update changed directory rights: %v", current)
			}
			page, _ := owner.request("GET", controlplane.AccountsPath, nil, 200)
			for _, item := range page["items"].([]any) {
				account := item.(map[string]any)
				if account["administrator"] != (account["id"] == retainedOwner.ID) {
					t.Fatalf("directory row used contact email: %v", account)
				}
			}
			// A verified subsequent Google login replaces the directory attestation.
			nonce, _ := owner.request("POST", "/auth/nonce", nil, 200)
			changedIdentity, _ := json.Marshal(map[string]any{"aud": "console-client", "iss": "https://accounts.google.com", "sub": googleSubject, "email": "changed@example.com", "email_verified": true, "nonce": nonce["nonce"]})
			owner.request("POST", "/auth/google", map[string]any{"google_id_token": string(changedIdentity), "nonce_token": nonce["nonce"]}, 200)
			if current, _ := owner.request("PUT", controlplane.OwnerPath, nil, 200); current["administrator"] != false || current["id"] != retainedOwner.ID {
				t.Fatalf("Google email update retained directory rights or changed owner: %v", current)
			}
			owner.request("GET", controlplane.AccountsPath, nil, 403)

			// A real Google link supplies the required identity without changing the owner.
			original, _ := alternate.request("GET", controlplane.OwnerPath, nil, 200)
			nonce, _ = alternate.request("POST", "/auth/nonce", nil, 200)
			linkIdentity, _ := json.Marshal(map[string]any{"aud": "console-client", "iss": "https://accounts.google.com", "sub": "linked-google-owner", "email": allowedEmail, "email_verified": true, "nonce": nonce["nonce"]})
			linkInput := map[string]any{"google_id_token": string(linkIdentity), "nonce_token": nonce["nonce"]}
			alternate.request("POST", "/auth/account/google/link", linkInput, http.StatusForbidden)
			approvalNonce, _ := alternate.request("POST", "/auth/nonce", nil, 200)
			approvalIdentity, _ := json.Marshal(map[string]any{"aud": "console-client", "iss": "https://accounts.google.com", "sub": otherGoogleSubject, "email": otherGoogleEmail, "email_verified": true, "nonce": approvalNonce["nonce"], "iat": time.Now().Unix()})
			alternate.request("POST", authkit.ConsoleLinkAuthorizationsPath, map[string]any{"provider": "google", "method": "google", "google_id_token": string(approvalIdentity), "nonce_token": approvalNonce["nonce"]}, http.StatusNoContent)
			alternate.request("POST", "/auth/account/google/link", linkInput, 200)
			if current, _ := alternate.request("GET", controlplane.OwnerPath, nil, 200); current["administrator"] != true || current["id"] != original["id"] {
				t.Fatalf("verified Google link did not grant directory access to the existing owner: %v", current)
			}
			alternate.request("GET", controlplane.AccountsPath, nil, 200)
		})
		return http.ErrServerClosed
	})
	defer restoreServer()
	command := &cobra.Command{}
	command.SetContext(context.WithValue(ctx, appConfigContextKey, config))
	for attempt := 0; attempt < 2; attempt++ {
		if err := runServer(command, nil); err != nil {
			t.Fatal(err)
		}
		config.Admin.Emails = nil
	}
}

func TestConsoleLinkedPasswordKeyExport(t *testing.T) {
	const password = "a linked console passphrase"
	const passwordEmail = "linked-password@example.com"
	ctx := context.Background()
	config := testconfig.Prepare(t, appconfig.ApplicationConfig{Server: appconfig.ServerSettings{EnableCORS: true, EnableTenantHeaderOverride: true}})
	store, err := controlplane.Open(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	console, err := store.Console(ctx)
	if err != nil {
		t.Fatal(err)
	}
	origin := console.TenantOrigins[0]
	config.Server.CORSAllowedOrigins = console.TenantOrigins
	delivery := console.AccountManagement.EmailDelivery
	delivery.EmailVerificationURL = origin + "/app/verify/"
	delivery.PasswordResetURL = origin + "/app/reset/"
	delivery.PasswordLinkURL = origin + "/app/link/"
	if err := store.ConfigureConsoleProviders(ctx, controlplane.ConsoleProviderProfile{EmailPassword: &controlplane.ConsoleEmailPasswordProfile{EmailDelivery: delivery}}); err != nil {
		t.Fatal(err)
	}
	users, err := authkit.NewDatabaseUserStore(ctx, config.Server.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := users.UpsertGoogleAccount(ctx, controlplane.ConsoleTenantID, authkit.GoogleAccountIdentity{Subject: "owner", UserEmail: "owner@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	link, err := users.CreatePasswordLink(ctx, controlplane.ConsoleTenantID, profile.AccountID, authkit.AccountPasswordRequest{UserEmail: passwordEmail, Password: password}, time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.VerifyPasswordLink(ctx, controlplane.ConsoleTenantID, profile.AccountID, link.Token); err != nil {
		t.Fatal(err)
	}
	restoreValidator := withGoogleValidatorBuilderStub(func(context.Context) (authkit.GoogleTokenValidator, error) { return consoleGoogleValidator{}, nil })
	defer restoreValidator()
	restoreServer := withServeHTTPStub(func(server *http.Server) error {
		listener := httptest.NewTLSServer(server.Handler)
		defer listener.Close()
		client := listener.Client()
		client.Jar, _ = cookiejar.New(nil)
		owner := consoleHTTP{t: t, client: client, base: listener.URL, origin: origin}
		bootstrap, _ := owner.request(http.MethodGet, "/.well-known/tauth-console", nil, http.StatusOK)
		if bootstrap["password_enabled"] != true || bootstrap["password_signup_enabled"] != false || bootstrap["apple_enabled"] != false {
			t.Fatalf("incorrect reserved console capabilities: %v", bootstrap)
		}
		owner.login("owner", "console-client")
		owner.request(http.MethodPut, controlplane.OwnerPath, nil, http.StatusCreated)
		_, headers := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Password exports"), 201, "Idempotency-Key", "password-application")
		path := headers.Get("Location")
		_, headers = owner.request("GET", path+"/configuration", nil, 200)
		tenantConfiguration := map[string]any{"google_web_client_id": "customer-google", "frontend_origins": []string{"http://localhost:9591"}, "api_base_url": "https://localhost:9592", "local_development": true, "session_ttl": "1m", "refresh_ttl": "1h"}
		saved, headers := owner.request("PUT", path+"/configuration", tenantConfiguration, 200, "If-Match", headers.Get("ETag"))
		etag := headers.Get("ETag")
		owner.request("POST", path+"/activations", map[string]any{"revision": saved["revision"]}, 201, "If-Match", etag, "Idempotency-Key", "password-activation")
		createChallenge := func(receipt string) string {
			t.Helper()
			result, _ := owner.request("POST", path+"/reauthentications", map[string]any{"revision": saved["revision"], "operation": "session-key-export"}, 201, "If-Match", etag, "Idempotency-Key", receipt)
			return result["id"].(string)
		}
		confirm := func(id string) {
			t.Helper()
			owner.request("POST", authkit.ConsolePasswordConfirmationsPath, map[string]any{"reauthentication_id": id, "email": passwordEmail, "password": password}, http.StatusNoContent)
		}
		export := func(id, receipt string, status int) map[string]any {
			t.Helper()
			result, headers := owner.request("POST", path+"/key-exports", map[string]any{"reauthentication_id": id}, status, "If-Match", etag, "Idempotency-Key", receipt)
			if headers.Get("Cache-Control") != "no-store, no-transform" {
				t.Fatal("key export response is cacheable")
			}
			return result
		}
		first, second := createChallenge("password-first"), createChallenge("password-second")
		confirm(first)
		export(second, "password-different-challenge", http.StatusForbidden)
		if exported := export(first, "password-export", http.StatusCreated); exported["session_key_base64"] == nil {
			t.Fatal("valid password proof did not return the key")
		}
		if retry := export(first, "password-export", http.StatusCreated); retry["session_key_base64"] != nil {
			t.Fatal("idempotent retry returned key material")
		}
		export(first, "password-replay", http.StatusConflict)
		confirm(second)
		tenantConfiguration["session_ttl"] = "2m"
		saved, headers = owner.request("PUT", path+"/configuration", tenantConfiguration, 200, "If-Match", etag)
		etag = headers.Get("ETag")
		export(second, "password-obsolete-revision", http.StatusForbidden)

		third := createChallenge("password-third")
		confirm(third)
		if _, err := users.UnlinkIdentity(ctx, controlplane.ConsoleTenantID, profile.AccountID, "password", passwordEmail); err != nil {
			t.Fatal(err)
		}
		export(third, "password-unlinked", http.StatusForbidden)
		return http.ErrServerClosed
	})
	defer restoreServer()
	command := &cobra.Command{}
	command.SetContext(context.WithValue(ctx, appConfigContextKey, config))
	if err := runServer(command, nil); err != nil {
		t.Fatal(err)
	}
}
