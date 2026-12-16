package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/tenants"
	"google.golang.org/grpc"
)

func TestConsoleProviderProfile(t *testing.T) {
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "console-providers.db")
	encryptionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{70}, 32))
	const sessionKeyReference = "${TAUTH_TEST_CONSOLE_PROVIDER_SESSION_KEY}"
	t.Setenv("TAUTH_TEST_CONSOLE_PROVIDER_SESSION_KEY", "fixture-console-session-key$literal")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mail := &mainRecordingNotificationService{requests: make(chan *grpcapi.NotificationRequest, 1)}
	mailServer := grpc.NewServer()
	grpcapi.RegisterNotificationServiceServer(mailServer, mail)
	go func() { _ = mailServer.Serve(listener) }()
	t.Cleanup(mailServer.Stop)
	// The service, not the console tenant, names the Pingwin address.
	configPath := writeTempConfig(t, fmt.Sprintf("server:\n  database_url: %s\n  tenant_encryption_key: %s\n  enable_cors: true\n  cors_allowed_origins: [%s]\nemail_delivery:\n  server_address: %s\n  connection_timeout_seconds: 2\n  operation_timeout_seconds: 2\n", databaseURL, encryptionKey, consoleTestOrigin, listener.Addr().String()))
	initial := writeTempConfig(t, fmt.Sprintf(`
id: tauth-console
display_name: TAuth console
tenant_origins: [%s]
google_web_client_id: console-client
jwt_signing_key: %s
session_cookie_name: tauth_console_session
refresh_cookie_name: tauth_console_refresh
session_ttl: 15m
refresh_ttl: 720h
account_management:
  enabled: true
  email_delivery:
    api_key: fixture-inactive-delivery
    email_verification_url: %s/app/verify
    password_reset_url: %s/app/reset
    password_link_url: %s/app/link
`, consoleTestOrigin, sessionKeyReference, consoleTestOrigin, consoleTestOrigin, consoleTestOrigin))

	app := func(args ...string) (string, error) {
		command := newRootCommand()
		var receipt bytes.Buffer
		command.SetOut(&receipt)
		command.SetErr(io.Discard)
		command.SetArgs(append([]string{"--config", configPath, "console-bootstrap"}, args...))
		err := command.Execute()
		return receipt.String(), err
	}
	if _, err := app("--tenant-file", initial); err != nil {
		t.Fatal(err)
	}
	config, err := appconfig.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	restoreValidator := withGoogleValidatorBuilderStub(func(context.Context) (authkit.GoogleTokenValidator, error) { return consoleGoogleValidator{}, nil })
	defer restoreValidator()
	var originalOwnerID any
	serveConsoleProviderFixture(t, config, jar, func(owner consoleHTTP) {
		owner.login("existing-owner", "console-client")
		original, _ := owner.request(http.MethodPut, controlplane.OwnerPath, nil, http.StatusCreated)
		originalOwnerID = original["id"]
	})

	store, err := controlplane.OpenExisting(context.Background(), databaseURL, encryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	read := func() tenants.FileTenant {
		t.Helper()
		file, err := store.Console(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	previous := read()

	appleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(appleKey)
	if err != nil {
		t.Fatal(err)
	}
	const keyPrefix = "-----BEGIN PRIVATE KEY-----\n"
	keyPEM := keyPrefix + base64.StdEncoding.EncodeToString(keyDER) + "\n-----END PRIVATE KEY-----\n"
	apple := fmt.Sprintf(`
apple_oauth:
  enabled: true
  client_id: com.example.console
  team_id: DEVELOPMENT
  key_id: DEVAUTH
  private_key_base64: %s
  redirect_uri: https://api.example.com/auth/apple/callback
`, base64.StdEncoding.EncodeToString([]byte(keyPEM)))
	const verifyURL = consoleTestOrigin + "/app/verify/"
	email := fmt.Sprintf(`
email_password:
  signup_enabled: true
  email_delivery:
    api_key: fixture-console-email$key
    email_verification_url: %s
    password_reset_url: https://console.example.com/app/reset/
    password_link_url: https://console.example.com/app/link/
`, verifyURL)
	invalid := writeTempConfig(t, apple+strings.ReplaceAll(email, consoleTestOrigin, "https://other.example.com"))
	if receipt, err := app("--provider-file", invalid); err == nil || strings.Contains(err.Error()+receipt, "fixture-console-email$key") {
		t.Fatal("foreign email challenge destinations were accepted or exposed")
	}
	if !reflect.DeepEqual(previous, read()) {
		t.Fatal("invalid provider profile changed the console record")
	}
	appleFile := writeTempConfig(t, apple)
	for attempt := 0; attempt < 2; attempt++ {
		receipt, err := app("--provider-file", appleFile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(receipt, keyPrefix) || !strings.Contains(receipt, `"state":"ready"`) {
			t.Fatal("invalid provider update receipt")
		}
	}
	configuredApple := read()
	if !bool(configuredApple.AppleOAuth.Enabled) || bool(configuredApple.PasswordAuth.Enabled) {
		t.Fatal("Apple-only provider update changed email/password availability")
	}
	emailFile := writeTempConfig(t, email)
	if _, err := app("--provider-file", emailFile); err != nil {
		t.Fatal(err)
	}
	upgraded := read()
	if !bool(upgraded.PasswordAuth.Enabled) || !bool(upgraded.AccountManagement.PasswordSignup.Enabled) ||
		upgraded.AccountManagement.EmailDelivery.APIKey != "fixture-console-email$key" ||
		!reflect.DeepEqual(upgraded.AppleOAuth, configuredApple.AppleOAuth) {
		t.Fatal("email/password update did not preserve Apple and activate email signup")
	}
	stableFields := upgraded
	stableFields.AppleOAuth = previous.AppleOAuth
	stableFields.PasswordAuth = previous.PasswordAuth
	stableFields.AccountManagement = previous.AccountManagement
	if !reflect.DeepEqual(stableFields, previous) {
		t.Fatal("provider update changed the reserved console authority")
	}
	if _, err := app("--tenant-file", initial); err == nil || !strings.Contains(err.Error(), "management.bootstrap_conflict") {
		t.Fatal("the previous bootstrap file overwrote a provider update")
	}
	upgraded.JWTSigningKey = sessionKeyReference
	// Keep a literal dollar sign in the secret after the initial reference expansion.
	t.Setenv("TAUTH_TEST_CONSOLE_PROVIDER_EMAIL_KEY", "fixture-console-email$key")
	upgraded.AccountManagement.EmailDelivery.APIKey = "${TAUTH_TEST_CONSOLE_PROVIDER_EMAIL_KEY}"
	encoded, err := json.Marshal(upgraded)
	if err != nil {
		t.Fatal(err)
	}
	updatedFile := writeTempConfig(t, string(encoded))
	if _, err := app("--tenant-file", updatedFile); err != nil {
		t.Fatalf("matching bootstrap was rejected after provider configuration: %v", err)
	}
	serveConsoleProviderFixture(t, config, jar, func(owner consoleHTTP) {
		original, _ := owner.request(http.MethodGet, controlplane.OwnerPath, nil, http.StatusOK)
		if original["id"] != originalOwnerID {
			t.Fatal("the provider update changed the existing owner session")
		}
		owner.request(http.MethodGet, "/auth/account", nil, http.StatusOK)
		start, err := http.NewRequest(http.MethodGet, owner.base+"/auth/apple/start?tenant_id=tauth-console&return_to="+url.QueryEscape(consoleTestOrigin+"/app/"), nil)
		if err != nil {
			t.Fatal(err)
		}
		start.Host = "api.example.com"
		start.Header.Set("Origin", consoleTestOrigin)
		auth, err := owner.client.Do(start)
		if err != nil {
			t.Fatal(err)
		}
		auth.Body.Close()
		if auth.StatusCode != http.StatusFound || !strings.HasPrefix(auth.Header.Get("Location"), "https://appleid.apple.com/auth/authorize?") {
			t.Fatal("configured Apple profile did not initiate authorization")
		}
		owner.request(http.MethodPost, "/auth/logout", nil, http.StatusNoContent)
		credentials := map[string]any{"email": "email-owner@example.com", "password": "a tested console passphrase"}
		owner.request(http.MethodPost, "/auth/password/signup", credentials, http.StatusAccepted)
		var token string
		select {
		case request := <-mail.requests:
			for _, word := range strings.Fields(request.Message) {
				if strings.HasPrefix(word, verifyURL+"#") {
					address, err := url.Parse(word)
					if err != nil {
						t.Fatal("invalid verification link")
					}
					fragment, _ := url.ParseQuery(address.Fragment)
					token = fragment.Get("token")
				}
			}
		default:
			t.Fatal("password signup did not send verification email")
		}
		if token == "" {
			t.Fatal("verification email did not contain the configured challenge link")
		}
		owner.request(http.MethodPost, "/auth/password/verify-email", map[string]any{"token": token}, http.StatusOK)
		passwordOwner, _ := owner.request(http.MethodPut, controlplane.OwnerPath, nil, http.StatusCreated)
		if passwordOwner["id"] == originalOwnerID {
			t.Fatal("password signup reused a different owner account")
		}
		owner.request(http.MethodPost, "/auth/logout", nil, http.StatusNoContent)
		owner.request(http.MethodPost, "/auth/password/login", credentials, http.StatusOK)
		resumed, _ := owner.request(http.MethodGet, controlplane.OwnerPath, nil, http.StatusOK)
		if resumed["id"] != passwordOwner["id"] {
			t.Fatal("password login did not restore the verified owner")
		}
	})
}

func serveConsoleProviderFixture(t *testing.T, config *appconfig.ApplicationConfig, jar http.CookieJar, scenario func(consoleHTTP)) {
	t.Helper()
	restore := withServeHTTPStub(func(server *http.Server) error {
		listener := httptest.NewTLSServer(server.Handler)
		defer listener.Close()
		client := listener.Client()
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		scenario(consoleHTTP{t: t, client: client, base: listener.URL, origin: consoleTestOrigin, configuration: config})
		return http.ErrServerClosed
	})
	defer restore()
	command := &cobra.Command{}
	command.SetContext(context.WithValue(context.Background(), appConfigContextKey, config))
	if err := runServer(command, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleReservedProviderRoutes(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		unconfigured, _ := owner.request(http.MethodPost, "/auth/password/login", nil, http.StatusNotFound)
		if unconfigured["error"] != "password_auth_not_configured" {
			t.Fatal("reserved password sign-in did not reach provider availability validation")
		}
		unconfigured, _ = owner.request(http.MethodGet, "/auth/apple/start?tenant_id=tauth-console", nil, http.StatusNotFound)
		if unconfigured["error"] != "apple_login_not_configured" {
			t.Fatal("reserved Apple sign-in did not reach provider availability validation")
		}
		for _, route := range []struct{ method, path string }{
			{http.MethodGet, "/auth/apple/native/config"},
			{http.MethodPost, "/auth/apple/native"},
			{http.MethodPost, "/auth/apple/native/sessions"},
			{http.MethodPost, "/auth/account/disable"},
			{http.MethodPost, "/auth/account/erasures"},
			{http.MethodPatch, "/auth/account"},
		} {
			owner.request(route.method, route.path, nil, http.StatusNotFound)
		}
	})
}
