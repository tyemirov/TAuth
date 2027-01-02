package testfixture_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/pkg/sessionvalidator"
	"gopkg.in/yaml.v3"
)

func TestPublicFixtureCLI(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".cache"), os.ModePerm); err != nil {
		t.Fatal(err)
	}
	scratch, err := os.MkdirTemp(filepath.Join(root, ".cache"), "fixture-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(scratch); err != nil {
			t.Error(err)
		}
	})
	binary := filepath.Join(scratch, "tauth-test-fixture")
	build := exec.Command("make", "build-test-fixture", "TEST_FIXTURE_OUTPUT="+binary)
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("public fixture build: %v\n%s", err, output)
	}
	request := map[string]any{"schema": "tauth.test-fixture.v2", "test_only": true, "app_id": "fixture-app", "server": map[string]any{"listen_addr": ":8081", "trusted_proxy_cidrs": []string{"172.16.0.0/12"}}, "tenant": map[string]any{"id": "fixture-application", "display_name": "Fixture application", "origin": "https://localhost:32123", "google_web_client_id": "fixture-web.apps.googleusercontent.com", "google_native_client_id": "fixture-native.apps.googleusercontent.com", "jwt_signing_key": "synthetic-fixture-signing-key", "session_cookie_name": "fixture_session", "refresh_cookie_name": "fixture_refresh", "session_ttl": "30m", "refresh_ttl": "720h", "nonce_ttl": "10m"}}
	request["accounts"] = map[string]any{"writer": map[string]any{"subject": "fixture-writer", "email": "writer@example.com", "display_name": "Writer Block Test", "avatar_url": "https://example.com/avatar.png", "state": "active"}, "disabled": map[string]any{"subject": "fixture-disabled", "email": "disabled@example.com", "display_name": "Disabled writer", "avatar_url": "https://example.com/avatar.png", "state": "disabled"}}

	request["password_users"] = map[string]any{"owner": map[string]any{"email": "owner@test-fixture.invalid", "display_name": "Fixture owner", "password": "fixture-owner-password-only"}}

	invoke := func(input []byte, outputDir string) ([]byte, error) {
		t.Helper()
		inputPath := filepath.Join(scratch, "input.json")
		file, err := os.Create(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(input); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(binary, "--input", inputPath, "--output-dir", outputDir)
		command.Env = append(os.Environ(), "CI=1")
		return command.CombinedOutput()
	}
	encoded, _ := json.Marshal(request)
	outputDir := filepath.Join(scratch, "prepared")
	if output, err := invoke(encoded, outputDir); err != nil {
		t.Fatalf("prepare fixture: %v\n%s", err, output)
	}
	service, err := os.ReadFile(filepath.Join(outputDir, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var serviceConfig map[string]any
	if err := yaml.Unmarshal(service, &serviceConfig); err != nil {
		t.Fatal(err)
	}
	if proxies := serviceConfig["server"].(map[string]any)["trusted_proxy_cidrs"]; !reflect.DeepEqual(proxies, []any{"172.16.0.0/12"}) {
		t.Fatalf("trusted proxies: %v", proxies)
	}
	if _, exists := serviceConfig["tenants"]; exists {
		t.Fatal("fixture emitted runtime tenant YAML")
	}
	server := serviceConfig["server"].(map[string]any)
	if server["database_url"] != "sqlite:///tauth-fixture/tauth.db" || server["listen_addr"] != ":8081" {
		t.Fatalf("runtime paths: %v", server)
	}
	validatorBytes, err := os.ReadFile(filepath.Join(outputDir, "validator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var exported struct {
		Tenants []struct {
			ID     string `yaml:"id"`
			Key    string `yaml:"jwt_signing_key"`
			Cookie string `yaml:"session_cookie_name"`
		} `yaml:"tenants"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(validatorBytes))
	decoder.KnownFields(true)
	if err := decoder.Decode(&exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Tenants) != 1 || exported.Tenants[0].ID != "fixture-application" {
		t.Fatalf("validator tenant: %v", exported)
	}
	row := exported.Tenants[0]
	validator, err := sessionvalidator.New(sessionvalidator.Config{SigningKey: []byte(row.Key), Issuer: "tauth", CookieName: row.Cookie})
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := validator.ValidateRequest(r)
		if err != nil || claims.TenantID != row.ID {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	}))
	defer backend.Close()
	for _, valid := range []bool{true, false} {
		key := row.Key
		if !valid {
			key = "wrong-key"
		}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "tauth", "sub": "fixture-user", "tenant_id": row.ID, "user_id": "fixture-user", "exp": time.Now().Add(time.Hour).Unix()})
		signed, err := token.SignedString([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		httpRequest, _ := http.NewRequest(http.MethodGet, backend.URL, nil)
		httpRequest.AddCookie(&http.Cookie{Name: row.Cookie, Value: signed})
		response, err := http.DefaultClient.Do(httpRequest)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		expected := 401
		if valid {
			expected = 204
		}
		if response.StatusCode != expected {
			t.Fatalf("validator authorization valid=%t: %d", valid, response.StatusCode)
		}
	}
	receipt, err := os.ReadFile(filepath.Join(outputDir, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{row.Key, server["tenant_encryption_key"].(string), "fixture-owner-password-only", "password_hash"} {
		if bytes.Contains(receipt, []byte(secret)) {
			t.Fatal("receipt contains a secret")
		}
	}
	var receiptFields map[string]any
	if err := json.Unmarshal(receipt, &receiptFields); err != nil {
		t.Fatal(err)
	}
	if receiptFields["schema"] != "tauth.test-fixture.v2" || receiptFields["app_id"] != "fixture-app" || receiptFields["tenant_id"] != row.ID || receiptFields["mount_path"] != "/tauth-fixture" || receiptFields["build_identity"] == "" || receiptFields["input_sha256"] == "" {
		t.Fatalf("receipt identity is incomplete: %v", receiptFields)
	}
	accounts := receiptFields["accounts"].(map[string]any)
	for _, alias := range []string{"writer", "disabled", "owner"} {
		account := accounts[alias].(map[string]any)
		if account["user_id"] == "" || account["user_id"] == nil {
			t.Fatalf("fixture account lacks a user ID: %v", account)
		}
	}

	t.Run("omitted-accounts", func(t *testing.T) {
		var withoutAccounts map[string]any
		if err := json.Unmarshal(encoded, &withoutAccounts); err != nil {
			t.Fatal(err)
		}
		delete(withoutAccounts, "accounts")
		delete(withoutAccounts, "password_users")
		input, err := json.Marshal(withoutAccounts)
		if err != nil {
			t.Fatal(err)
		}
		destination := filepath.Join(scratch, "without-accounts")
		if output, err := invoke(input, destination); err != nil {
			t.Fatalf("prepare fixture without optional accounts: %v\n%s", err, output)
		}
		output, err := os.ReadFile(filepath.Join(destination, "receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		var receipt map[string]any
		if err := json.Unmarshal(output, &receipt); err != nil {
			t.Fatal(err)
		}
		if len(receipt["accounts"].(map[string]any)) != 0 {
			t.Fatal("omitted accounts created application users")
		}
		if _, err := os.Stat(filepath.Join(destination, "invitation.json")); !os.IsNotExist(err) {
			t.Fatalf("omitted invitation created invitation output: %v", err)
		}
	})

	t.Run("password-invitation", func(t *testing.T) {
		var invited map[string]any
		if err := json.Unmarshal(encoded, &invited); err != nil {
			t.Fatal(err)
		}
		delete(invited, "accounts")
		delete(invited, "password_users")
		invited["password_invitation"] = map[string]any{"email": "Invitee@Example.com", "setup_path": "/app/?auth=invitation"}
		input, err := json.Marshal(invited)
		if err != nil {
			t.Fatal(err)
		}
		destination := filepath.Join(scratch, "invited")
		if output, err := invoke(input, destination); err != nil {
			t.Fatalf("prepare invitation fixture: %v\n%s", err, output)
		}
		output, err := os.ReadFile(filepath.Join(destination, "invitation.json"))
		if err != nil {
			t.Fatal(err)
		}
		var invitation struct {
			Email string `json:"email"`
			URL   string `json:"url"`
		}
		decoder := json.NewDecoder(bytes.NewReader(output))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&invitation); err != nil {
			t.Fatal(err)
		}
		setupURL, err := url.Parse(invitation.URL)
		if err != nil {
			t.Fatal(err)
		}
		fragment, err := url.ParseQuery(setupURL.Fragment)
		if err != nil {
			t.Fatal(err)
		}
		token := fragment.Get("token")
		if invitation.Email != "invitee@example.com" || token == "" || setupURL.Scheme != "https" || setupURL.Host != "localhost:32123" || setupURL.Path != "/app/" || setupURL.RawQuery != "auth=invitation" {
			t.Fatal("invitation output has an unexpected recipient or setup URL")
		}
		for _, name := range []string{"receipt.json", "service.yaml", "validator.yaml", "tauth.db"} {
			content, err := os.ReadFile(filepath.Join(destination, name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(content, []byte(token)) {
				t.Fatalf("invitation token exposed in %s", name)
			}
		}
		serviceBytes, err := os.ReadFile(filepath.Join(destination, "service.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var service struct {
			Server struct {
				Key string `yaml:"tenant_encryption_key"`
			} `yaml:"server"`
		}
		if err := yaml.Unmarshal(serviceBytes, &service); err != nil {
			t.Fatal(err)
		}
		databaseURL := "sqlite://" + filepath.Join(destination, "tauth.db")
		store, err := controlplane.Open(t.Context(), databaseURL, service.Server.Key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		tenants, err := store.ApplicationTenants(t.Context())
		if err != nil || len(tenants.Tenants) != 1 {
			t.Fatalf("read invitation tenant: %v", err)
		}
		application := tenants.Tenants[0]
		if !bool(application.PasswordAuth.Enabled) || bool(application.AccountManagement.Enabled) || bool(application.AccountManagement.PasswordSignup.Enabled) || application.AccountManagement.EmailDelivery.PasswordInvitationURL != "https://localhost:32123/app/?auth=invitation" {
			t.Fatal("invitation tenant has unexpected password or account settings")
		}
		users, err := authkit.NewDatabaseUserStore(t.Context(), databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		for index := 0; index < 2; index++ {
			email, err := users.PreviewPasswordInvitation(t.Context(), row.ID, token, nil)
			if err != nil || email != invitation.Email {
				t.Fatalf("persisted invitation preview: %v", err)
			}
		}
		if _, err := users.EnsurePasswordAccount(t.Context(), row.ID, invitation.Email); !errors.Is(err, authkit.ErrPasswordCredentialInvalid) {
			t.Fatalf("pending invitation created credentials: %v", err)
		}
		if _, err := users.CompletePasswordInvitation(t.Context(), row.ID, token, "chosen-fixture-password", nil); err != nil {
			t.Fatalf("accept persisted invitation: %v", err)
		}
		if _, err := users.AuthenticatePassword(t.Context(), row.ID, invitation.Email, "chosen-fixture-password"); err != nil {
			t.Fatalf("authenticate chosen password: %v", err)
		}
		if _, err := users.CompletePasswordInvitation(t.Context(), row.ID, token, "another-fixture-password", nil); !errors.Is(err, authkit.ErrAccountChallengeInvalid) {
			t.Fatalf("accepted invitation reused: %v", err)
		}
	})

	for _, scenario := range []string{"invitation-null", "invitation-unknown", "invitation-email", "invitation-email-whitespace", "invitation-provider-conflict", "invitation-password-conflict", "invitation-missing-path", "invitation-absolute-path", "invitation-relative-path", "invitation-network-path", "invitation-backslash", "invitation-fragment", "invitation-empty-fragment"} {
		t.Run(scenario, func(t *testing.T) {
			var invalid map[string]any
			if err := json.Unmarshal(encoded, &invalid); err != nil {
				t.Fatal(err)
			}
			invitation := map[string]any{"email": "invitee@example.com", "setup_path": "/app/?auth=invitation"}
			invalid["password_invitation"] = invitation
			switch scenario {
			case "invitation-null":
				invalid["password_invitation"] = nil
			case "invitation-unknown":
				invitation["token"] = "injected"
			case "invitation-email":
				invitation["email"] = "person@production.example"
			case "invitation-email-whitespace":
				invitation["email"] = " invitee@example.com"
			case "invitation-provider-conflict":
				invitation["email"] = "WRITER@example.com"
			case "invitation-password-conflict":
				invitation["email"] = "OWNER@test-fixture.invalid"
			case "invitation-missing-path":
				delete(invitation, "setup_path")
			case "invitation-absolute-path":
				invitation["setup_path"] = "https://remote.invalid/app/"
			case "invitation-relative-path":
				invitation["setup_path"] = "app/"
			case "invitation-network-path":
				invitation["setup_path"] = "//remote.invalid/app/"
			case "invitation-backslash":
				invitation["setup_path"] = "/\\remote.invalid/app/"
			case "invitation-fragment":
				invitation["setup_path"] = "/app/#token=chosen"
			case "invitation-empty-fragment":
				invitation["setup_path"] = "/app/#"
			}
			input, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(scratch, scenario)
			if output, err := invoke(input, destination); err == nil {
				t.Fatalf("invalid invitation fixture accepted: %s", output)
			}
			if _, err := os.Stat(destination); !os.IsNotExist(err) {
				t.Fatalf("invalid invitation fixture left output: %v", err)
			}
		})
	}

	for _, scenario := range []struct {
		name       string
		address    string
		invitation bool
	}{
		{name: "password-recovery", address: "127.0.0.1:50051"},
		{name: "password-recovery-localhost", address: "localhost:50051"},
		{name: "password-recovery-ipv6", address: "[::1]:50051"},
		{name: "password-recovery-invitation", address: "127.0.0.1:50051", invitation: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var recovery map[string]any
			if err := json.Unmarshal(encoded, &recovery); err != nil {
				t.Fatal(err)
			}
			recovery["password_recovery"] = map[string]any{"reset_path": "/app/?auth=reset", "notification_address": scenario.address}
			if scenario.invitation {
				recovery["password_invitation"] = map[string]any{"email": "invitee@example.com", "setup_path": "/app/?auth=invitation"}
			}
			input, err := json.Marshal(recovery)
			if err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(scratch, scenario.name)
			if output, err := invoke(input, destination); err != nil {
				t.Fatalf("prepare recovery fixture: %v\n%s", err, output)
			}
			serviceBytes, err := os.ReadFile(filepath.Join(destination, "service.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var service struct {
				Server struct {
					Key string `yaml:"tenant_encryption_key"`
				} `yaml:"server"`
				EmailDelivery struct {
					ServerAddress string `yaml:"server_address"`
				} `yaml:"email_delivery"`
			}
			if err := yaml.Unmarshal(serviceBytes, &service); err != nil {
				t.Fatal(err)
			}
			// The service, not the tenant, names the Pingwin address.
			if service.EmailDelivery.ServerAddress != scenario.address {
				t.Fatalf("recovery fixture Pingwin address = %q", service.EmailDelivery.ServerAddress)
			}
			store, err := controlplane.Open(t.Context(), "sqlite://"+filepath.Join(destination, "tauth.db"), service.Server.Key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			document, err := store.ApplicationTenants(t.Context())
			if err != nil || len(document.Tenants) != 1 {
				t.Fatalf("read recovery fixture tenant: %v", err)
			}
			application := document.Tenants[0]
			account := application.AccountManagement
			delivery := account.EmailDelivery
			if !bool(application.PasswordAuth.Enabled) || !bool(account.PasswordRecoveryEnabled) || bool(account.Enabled) || bool(account.PasswordSignup.Enabled) {
				t.Fatal("recovery fixture has unexpected account settings")
			}
			if len(application.PasswordAuth.Users) != 0 {
				t.Fatal("recovery fixture must not retain startup password seeds")
			}
			if delivery.PasswordResetURL != "https://localhost:32123/app/?auth=reset" || delivery.APIKey != "test-only" {
				t.Fatal("recovery fixture has unexpected reset or notification settings")
			}
			if delivery.EmailVerificationURL != "" || delivery.PasswordLinkURL != "" {
				t.Fatal("recovery fixture must leave verification and password linking unconfigured")
			}
			if scenario.invitation {
				if delivery.PasswordInvitationURL != "https://localhost:32123/app/?auth=invitation" {
					t.Fatal("recovery fixture lost invitation setup")
				}
				if _, err := os.Stat(filepath.Join(destination, "invitation.json")); err != nil {
					t.Fatal(err)
				}
			} else if delivery.PasswordInvitationURL != "" {
				t.Fatal("recovery fixture unexpectedly enabled invitations")
			}
			if scenario.name == "password-recovery" {
				users, err := authkit.NewDatabaseUserStore(t.Context(), "sqlite://"+filepath.Join(destination, "tauth.db"))
				if err != nil {
					t.Fatal(err)
				}
				const email = "owner@test-fixture.invalid"
				const oldPassword = "fixture-owner-password-only"
				const newPassword = "fixture-owner-reset-password"
				original, err := users.AuthenticatePassword(t.Context(), application.ID, email, oldPassword)
				if err != nil {
					t.Fatalf("authenticate prepared recovery user: %v", err)
				}
				challenge, err := users.StartPasswordReset(t.Context(), application.ID, email, time.Now().Add(15*time.Minute).Unix())
				if err != nil {
					t.Fatalf("start fixture password reset: %v", err)
				}
				reset, err := users.CompletePasswordReset(t.Context(), application.ID, challenge.Token, newPassword)
				if err != nil || reset.AccountID != original.AccountID {
					t.Fatalf("complete fixture password reset: %v", err)
				}
				if err := users.ReconcilePasswordCredentials(t.Context(), application.ID, nil); err != nil {
					t.Fatalf("reconcile password credentials on restart: %v", err)
				}
				if _, err := users.AuthenticatePassword(t.Context(), application.ID, email, newPassword); err != nil {
					t.Fatalf("reset password failed after reconciliation: %v", err)
				}
				if _, err := users.AuthenticatePassword(t.Context(), application.ID, email, oldPassword); !errors.Is(err, authkit.ErrPasswordCredentialInvalid) {
					t.Fatalf("original password survived reset: %v", err)
				}
			}
		})
	}

	for _, scenario := range []struct {
		name  string
		field string
		value any
	}{
		{name: "recovery-null"},
		{name: "recovery-unknown", field: "api_key", value: "unowned"},
		{name: "recovery-missing-path", field: "reset_path"},
		{name: "recovery-absolute-path", field: "reset_path", value: "https://remote.invalid/app/"},
		{name: "recovery-relative-path", field: "reset_path", value: "app/"},
		{name: "recovery-network-path", field: "reset_path", value: "//remote.invalid/app/"},
		{name: "recovery-backslash", field: "reset_path", value: "/\\remote.invalid/app/"},
		{name: "recovery-fragment", field: "reset_path", value: "/app/#token=injected"},
		{name: "recovery-empty-fragment", field: "reset_path", value: "/app/#"},
		{name: "recovery-path-whitespace", field: "reset_path", value: " /app/"},
		{name: "recovery-missing-address", field: "notification_address"},
		{name: "recovery-remote-address", field: "notification_address", value: "notifications.invalid:50051"},
		{name: "recovery-wildcard-address", field: "notification_address", value: "0.0.0.0:50051"},
		{name: "recovery-nonloopback-address", field: "notification_address", value: "192.0.2.1:50051"},
		{name: "recovery-no-port", field: "notification_address", value: "localhost"},
		{name: "recovery-zero-port", field: "notification_address", value: "localhost:0"},
		{name: "recovery-large-port", field: "notification_address", value: "localhost:65536"},
		{name: "recovery-named-port", field: "notification_address", value: "localhost:grpc"},
		{name: "recovery-url-address", field: "notification_address", value: "http://localhost:50051"},
		{name: "recovery-address-whitespace", field: "notification_address", value: "localhost:50051 "},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var invalid map[string]any
			if err := json.Unmarshal(encoded, &invalid); err != nil {
				t.Fatal(err)
			}
			recovery := map[string]any{"reset_path": "/app/?auth=reset", "notification_address": "127.0.0.1:50051"}
			invalid["password_recovery"] = recovery
			if scenario.name == "recovery-null" {
				invalid["password_recovery"] = nil
			} else if scenario.value == nil {
				delete(recovery, scenario.field)
			} else {
				recovery[scenario.field] = scenario.value
			}
			input, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(scratch, scenario.name)
			if output, err := invoke(input, destination); err == nil {
				t.Fatalf("invalid recovery fixture accepted: %s", output)
			}
			if _, err := os.Stat(destination); !os.IsNotExist(err) {
				t.Fatalf("invalid recovery fixture left output: %v", err)
			}
		})
	}

	for _, scenario := range []string{"password-null", "password-user-null", "password-field-null", "password-unknown", "password-empty", "password-email", "password-empty-name", "password-alias", "password-alias-collision", "password-duplicate-email", "provider-password-duplicate-email", "duplicate-alias-json", "duplicate-field-json"} {
		t.Run(scenario, func(t *testing.T) {
			var invalid map[string]any
			if err := json.Unmarshal(encoded, &invalid); err != nil {
				t.Fatal(err)
			}
			users := invalid["password_users"].(map[string]any)
			owner := users["owner"].(map[string]any)
			switch scenario {
			case "password-null":
				invalid["password_users"] = nil
			case "password-user-null":
				users["owner"] = nil
			case "password-field-null":
				owner["email"] = nil
			case "password-unknown":
				owner["hash"] = "not-accepted"
			case "password-empty":
				owner["password"] = ""
			case "password-email":
				owner["email"] = "person@production.example"
			case "password-empty-name":
				owner["display_name"] = " "
			case "password-alias":
				users["OWNER"] = owner
			case "password-alias-collision":
				users["writer"] = owner
				delete(users, "owner")
			case "password-duplicate-email":
				users["another"] = map[string]any{"email": "OWNER@test-fixture.invalid", "display_name": "Another", "password": "fixture-another-password"}
			case "provider-password-duplicate-email":
				owner["email"] = "WRITER@example.com"
			}
			payload, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "duplicate-alias-json" {
				payload = bytes.Replace(payload, []byte(`"password_users":{`), []byte(`"password_users":{"owner":{"email":"duplicate@test-fixture.invalid","display_name":"Duplicate","password":"fixture-duplicate-password"},`), 1)
			}
			if scenario == "duplicate-field-json" {
				payload = bytes.Replace(payload, []byte(`"password_users":{`), []byte(`"password_users":{},"password_users":{`), 1)
			}
			destination := filepath.Join(scratch, scenario)
			output, err := invoke(payload, destination)
			if err == nil {
				t.Fatal("invalid password fixture accepted")
			}
			if bytes.Contains(output, []byte("fixture-owner-password-only")) {
				t.Fatal("error exposed a password")
			}
			if _, err := os.Stat(destination); !os.IsNotExist(err) {
				t.Fatalf("invalid fixture left output: %v", err)
			}
		})
	}

	databaseBefore, err := os.ReadFile(filepath.Join(outputDir, "tauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(databaseBefore, []byte(row.Key)) {
		t.Fatal("database contains a plaintext tenant signing key")
	}
	if output, err := invoke(encoded, outputDir); err == nil {
		t.Fatalf("existing output accepted: %s", output)
	}
	databaseAfter, _ := os.ReadFile(filepath.Join(outputDir, "tauth.db"))
	if !bytes.Equal(databaseBefore, databaseAfter) {
		t.Fatal("rejected existing output changed the database")
	}
	for _, suffix := range []string{"#fragment", "?query", "%", "%23fragment", "%3Fquery", "%2Fchild"} {
		t.Run("output-path-"+suffix, func(t *testing.T) {
			guardPath := filepath.Join(scratch, "guard.db")
			guard, err := os.Create(guardPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := guard.Write(databaseBefore); err != nil {
				t.Fatal(err)
			}
			if err := guard.Close(); err != nil {
				t.Fatal(err)
			}
			for index, destination := range []string{guardPath + suffix, filepath.Join(guardPath+suffix, "prepared")} {
				if index == 1 {
					if err := os.Mkdir(filepath.Dir(destination), os.ModePerm); err != nil {
						t.Fatal(err)
					}
				}
				output, err := invoke(encoded, destination)
				if err == nil || !strings.Contains(string(output), "output directory path must not contain #, ?, or %") {
					t.Errorf("unsafe path %q: expected path rejection, got %v\n%s", destination, err, output)
				}
				if _, err := os.Stat(destination); !os.IsNotExist(err) {
					t.Errorf("rejected path left output at %q: %v", destination, err)
				}
				after, err := os.ReadFile(guardPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(databaseBefore, after) {
					t.Fatal("rejected output path changed the neighboring database")
				}
			}
		})
	}
	for _, scenario := range []string{"unknown", "schema", "test-only", "remote-origin", "plain-origin", "missing-proxy", "invalid-proxy", "reserved-tenant", "reserved-app", "reserved-app-spaces", "missing-provider", "invalid-lifetime", "account-unknown", "account-empty", "account-subject", "account-duplicate", "account-email", "account-avatar", "account-state", "account-alias", "trailing"} {
		t.Run(scenario, func(t *testing.T) {
			var invalid map[string]any
			json.Unmarshal(encoded, &invalid)
			tenant := invalid["tenant"].(map[string]any)
			switch scenario {
			case "account-unknown", "account-empty", "account-subject", "account-duplicate", "account-email", "account-avatar", "account-state", "account-alias":
				accounts := invalid["accounts"].(map[string]any)
				account := accounts["writer"].(map[string]any)
				switch scenario {
				case "account-unknown":
					account["token"] = "unowned"
				case "account-empty":
					account["display_name"] = " "
				case "account-subject":
					account["subject"] = "production-provider-id"
				case "account-duplicate":
					accounts["disabled"].(map[string]any)["subject"] = account["subject"]
				case "account-email":
					account["email"] = "person@production.example"
				case "account-avatar":
					account["avatar_url"] = "https://production.example/avatar.png"
				case "account-state":
					account["state"] = "pending"
				case "account-alias":
					accounts[" "] = account
				}

			case "unknown":
				invalid["database_url"] = "sqlite:///unowned.db"
			case "schema":
				invalid["schema"] = "other"
			case "test-only":
				invalid["test_only"] = false
			case "remote-origin":
				tenant["origin"] = "https://production.example.com"
			case "plain-origin":
				tenant["origin"] = "http://localhost:32123"
			case "missing-proxy":
				delete(invalid["server"].(map[string]any), "trusted_proxy_cidrs")
			case "invalid-proxy":
				invalid["server"].(map[string]any)["trusted_proxy_cidrs"] = []string{"proxy"}
			case "reserved-tenant":
				tenant["id"] = "tauth-console"
			case "reserved-app":
				invalid["app_id"] = "tauth-console"
			case "reserved-app-spaces":
				invalid["app_id"] = " tauth-console "
			case "missing-provider":
				delete(tenant, "google_native_client_id")
			case "invalid-lifetime":
				tenant["session_ttl"] = "0s"
			}
			payload, _ := json.Marshal(invalid)
			if scenario == "trailing" {
				payload = append(payload, []byte(" {}")...)
			}
			destination := filepath.Join(scratch, scenario)
			if output, err := invoke(payload, destination); err == nil {
				t.Fatalf("invalid fixture accepted: %s", output)
			}
			if _, err := os.Stat(destination); !os.IsNotExist(err) {
				t.Fatalf("invalid fixture left output: %v", err)
			}
		})
	}
	list := exec.Command("go", "list", "./cmd/...")
	list.Dir = root
	listed, err := list.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(listed), "cmd/testfixture") {
		t.Fatal("fixture tool exposed by ordinary build")
	}
}
