package controlplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
)

func testConsole() tenants.FileTenant {
	return tenants.FileTenant{ID: ConsoleTenantID, DisplayName: "TAuth console", TenantOrigins: []string{"https://console.fixture.invalid"}, GoogleWebClientID: "console-google",
		JWTSigningKey: "console-session-key", SessionCookieName: "tauth_console_session", RefreshCookieName: "tauth_console_refresh", SessionTTL: "15m", RefreshTTL: "720h",
		AccountManagement: tenants.FileAccountManagement{Enabled: true, EmailDelivery: tenants.FileEmailDelivery{APIKey: "console-key",
			EmailVerificationURL: "https://console.fixture.invalid/app/verify", PasswordResetURL: "https://console.fixture.invalid/app/reset", PasswordLinkURL: "https://console.fixture.invalid/app/link"}}}
}

// TestBootstrapMatchesConsoleStoredByEarlierRelease covers B160: `make up` repeats the bootstrap
// with an unchanged console file after the console schema gained fields.
func TestBootstrapMatchesConsoleStoredByEarlierRelease(t *testing.T) {
	ctx := context.Background()
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "bootstrap.db")
	migrateTestDatabase(t, databaseURL)
	store, err := Open(ctx, databaseURL, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{82}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	console := testConsole()
	current, err := json.Marshal(console)
	if err != nil {
		t.Fatal(err)
	}
	// An earlier release encoded the same console without the fields it did not define, in
	// another field order.
	var document map[string]any
	if err := json.Unmarshal(current, &document); err != nil {
		t.Fatal(err)
	}
	for field, value := range document {
		if encoded, _ := json.Marshal(value); strings.Contains(`null false "" 0 {} []`, string(encoded)) {
			delete(document, field)
		}
	}
	earlier, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(earlier, current) {
		t.Fatal("the earlier encoding must differ from the current encoding")
	}
	digest := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	if err := store.db.Create(&consoleBootstrap{ID: ConsoleTenantID, Configuration: store.seal(earlier, ConsoleTenantID), Digest: digest(earlier)}).Error; err != nil {
		t.Fatal(err)
	}
	stored := func() (consoleBootstrap, []byte) {
		var record consoleBootstrap
		if err := store.db.Take(&record, "id = ?", ConsoleTenantID).Error; err != nil {
			t.Fatal(err)
		}
		data, err := store.unseal(record.Configuration, ConsoleTenantID)
		if err != nil {
			t.Fatal(err)
		}
		return record, data
	}

	changed := testConsole()
	changed.SessionTTL = "16m"
	if err := store.Bootstrap(ctx, changed); err == nil || err.Error() != "management.bootstrap_conflict" {
		t.Fatalf("changed console bootstrap = %v", err)
	}
	if record, data := stored(); record.Digest != digest(earlier) || !bytes.Equal(data, earlier) {
		t.Fatal("a conflicting bootstrap changed the stored console")
	}
	if err := store.Bootstrap(ctx, console); err != nil {
		t.Fatalf("identical console bootstrap after a schema change: %v", err)
	}
	if record, data := stored(); record.Digest != digest(current) || !bytes.Equal(data, current) {
		t.Fatalf("stored console = %s with digest %s, want the current encoding", data, record.Digest)
	}
	if err := store.Bootstrap(ctx, console); err != nil {
		t.Fatalf("repeated console bootstrap: %v", err)
	}
	if err := store.Bootstrap(ctx, changed); err == nil || err.Error() != "management.bootstrap_conflict" {
		t.Fatalf("changed console bootstrap after the rewrite = %v", err)
	}
}
