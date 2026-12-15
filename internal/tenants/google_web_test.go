package tenants

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGoogleWebRedirectConfiguration(t *testing.T) {
	const secret = "fixture-secret"
	const callback = "https://api.example.org/auth/google/callback"
	for _, test := range []struct {
		name, id, secret, callback string
		valid                      bool
	}{
		{"GIS only", "web", "", "", true},
		{"redirect", "web", secret, callback, true},
		{"missing secret", "web", "", callback, false},
		{"missing callback", "web", secret, "", false},
		{"native only", "", secret, callback, false},
		{"insecure", "web", secret, "http://localhost/auth/google/callback", false},
		{"credentials", "web", secret, "https://user@api.example.org/auth/google/callback", false},
		{"query", "web", secret, callback + "?a=1", false},
		{"fragment", "web", secret, callback + "#", false},
		{"uppercase host", "web", secret, "https://API.example.org/auth/google/callback", false},
		{"default port", "web", secret, "https://api.example.org:443/auth/google/callback", false},
		{"other port", "web", secret, "https://api.example.org:8443/auth/google/callback", true},
		{"wrong provider", "web", secret, "https://api.example.org/auth/apple/callback", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := FileTenant{ID: "shop", TenantOrigins: []string{"https://shop.example.org"}, GoogleWebClientID: test.id, GoogleNativeClientID: "native",
				JWTSigningKey: "fixture-key", SessionCookieName: "shop_session", RefreshCookieName: "shop_refresh", SessionTTL: "15m", RefreshTTL: "24h"}
			data, err := json.Marshal(map[string]any{"google_web_client_secret": test.secret, "google_web_redirect_uri": test.callback})
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &file); err != nil {
				t.Fatal(err)
			}
			_, err = LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
			if (err == nil) != test.valid || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatal("unexpected Google web validation result or exposed secret")
			}
		})
	}
}
