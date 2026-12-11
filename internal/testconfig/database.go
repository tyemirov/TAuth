// Package testconfig provisions deterministic database-backed service fixtures.
package testconfig

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/deployment/migrations"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/tenants"
	"gopkg.in/yaml.v3"
)

const ConsoleOrigin = "https://console.fixture.invalid"

// EmailDelivery is the fixture Pingwin service. No fixture sends through it.
var EmailDelivery = appconfig.EmailDeliverySettings{ServerAddress: "localhost:50051", ConnectionTimeoutSeconds: 1, OperationTimeoutSeconds: 1}

// emailDeliveryYAML supplies the fixture Pingwin service to service YAML that omits it.
const emailDeliveryYAML = "email_delivery:\n  server_address: localhost:50051\n  connection_timeout_seconds: 1\n  operation_timeout_seconds: 1\n"

// Prepare imports fixture tenants and returns canonical service configuration.
func Prepare(t testing.TB, source appconfig.ApplicationConfig) *appconfig.ApplicationConfig {
	t.Helper()
	if source.Server.DatabaseURL == "" {
		source.Server.DatabaseURL = "sqlite://" + filepath.Join(t.TempDir(), "tauth.db")
	}
	if source.EmailDelivery.ServerAddress == "" {
		source.EmailDelivery = EmailDelivery
	}
	suffix := fmt.Sprintf("%x", sha256.Sum256([]byte(source.Server.DatabaseURL)))[:12]
	source.Server.TenantEncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := databasemigration.Initialize(context.Background(), source.Server.DatabaseURL); err != nil {
		t.Fatal(err)
	}
	store, err := controlplane.Open(context.Background(), source.Server.DatabaseURL, source.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	console := tenants.FileTenant{ID: controlplane.ConsoleTenantID, DisplayName: "Console fixture", TenantOrigins: []string{ConsoleOrigin}, GoogleWebClientID: "console-client", JWTSigningKey: "fixture-console-key", SessionCookieName: "tauth_console_session", RefreshCookieName: "tauth_console_refresh", SessionTTL: "15m", RefreshTTL: "720h", AccountManagement: tenants.FileAccountManagement{Enabled: true, EmailDelivery: tenants.FileEmailDelivery{APIKey: "fixture", EmailVerificationURL: ConsoleOrigin + "/verify", PasswordResetURL: ConsoleOrigin + "/reset", PasswordLinkURL: ConsoleOrigin + "/link"}}}
	console.TenantOrigins = []string{"https://console-" + suffix + ".fixture.invalid"}
	console.JWTSigningKey = "fixture-console-key-" + suffix
	if err := store.Bootstrap(context.Background(), console); err != nil {
		t.Fatal(err)
	}
	owner, _, err := store.Provision(context.Background(), appconfig.DefaultJWTIssuer, "fixture-owner", "fixture@example.com", "Fixture owner")
	if err != nil {
		t.Fatal(err)
	}
	if len(source.Tenants) > 0 {
		document, err := tenants.ResolveDocument(source.TenantDocument())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := migrations.Apply(context.Background(), source.Server.DatabaseURL, source.Server.TenantEncryptionKey, "fixture-import", owner.ID, "fixture-app", "Fixture app", document); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	source.Tenants = nil
	return &source
}

// ServiceYAML imports source fixtures and emits service-only YAML.
func ServiceYAML(t testing.TB, payload string) string {
	t.Helper()
	if !strings.HasPrefix(payload, "email_delivery:") && !strings.Contains(payload, "\nemail_delivery:") {
		payload = strings.TrimRight(payload, "\n") + "\n" + emailDeliveryYAML
	}
	source, err := appconfig.ParseImportSource([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(Prepare(t, *source))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
