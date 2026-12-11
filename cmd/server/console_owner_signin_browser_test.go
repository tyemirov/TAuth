package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cobra"
	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/deployment/migrations"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/tenants"
	"google.golang.org/grpc"
)

func TestConsoleOwnerSignInBrowser(t *testing.T) {
	if os.Getenv("TAUTH_CONSOLE_BROWSER") != "1" {
		t.Skip("selected by make test-console-browser")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mailListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mail := &mainRecordingNotificationService{requests: make(chan *grpcapi.NotificationRequest, 5)}
	mailServer := grpc.NewServer()
	grpcapi.RegisterNotificationServiceServer(mailServer, mail)
	go func() { _ = mailServer.Serve(mailListener) }()
	t.Cleanup(mailServer.Stop)

	var service atomic.Pointer[browserHandler]
	var crossSiteAppleCallbacks atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == authkit.AppleCallbackPath && r.Method == http.MethodPost &&
			r.Header.Get("Origin") == "https://appleid.apple.com" {
			crossSiteAppleCallbacks.Add(1)
			// Exercise the callback without a session cookie from the console site.
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, cookie := range cookies {
				if cookie.Name != "tauth_console_session" && cookie.Name != "tauth_console_refresh" {
					r.AddCookie(cookie)
				}
			}
		}
		service.Load().handler.ServeHTTP(w, r)
	}))
	defer api.Close()
	apiOrigin := strings.Replace(api.URL, "127.0.0.1", "api.tauth.test", 1)
	files := http.FileServer(http.Dir(filepath.Join(root, "web")))
	frontend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/runtime.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"api_origin": apiOrigin})
		case "/__mail":
			select {
			case result := <-mail.requests:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"recipient": result.Recipient, "message": result.Message})
			case <-r.Context().Done():
			case <-time.After(4 * time.Second):
				http.Error(w, "expected console email was not sent", http.StatusGatewayTimeout)
			}
		default:
			files.ServeHTTP(w, r)
		}
	}))
	defer frontend.Close()
	origin := strings.Replace(frontend.URL, "127.0.0.1", "console.tauth.test", 1)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const appleAudience = "com.example.console"
	console := tenants.FileTenant{
		ID: controlplane.ConsoleTenantID, DisplayName: "TAuth console", TenantOrigins: []string{origin},
		GoogleWebClientID: "console-client", JWTSigningKey: "owner-browser-signing-key",
		SessionCookieName: "tauth_console_session", RefreshCookieName: "tauth_console_refresh",
		SessionTTL: "15m", RefreshTTL: "720h",
		AppleOAuth: tenants.FileAppleOAuth{
			Enabled: true, ClientID: appleAudience, TeamID: "BROWSERTEAM", KeyID: "BROWSERKEY",
			RedirectURI: apiOrigin + authkit.AppleCallbackPath,
			PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		},
		PasswordAuth: tenants.FilePasswordAuth{Enabled: true},
		AccountManagement: tenants.FileAccountManagement{
			Enabled: true, PasswordSignup: tenants.FilePasswordSignup{Enabled: true},
			EmailDelivery: tenants.FileEmailDelivery{
				APIKey:               "test-console-notification",
				EmailVerificationURL: origin + "/app/verify/",
				PasswordResetURL:     origin + "/app/reset/",
				PasswordLinkURL:      origin + "/app/link/",
			},
		},
	}
	config := &appconfig.ApplicationConfig{
		Admin: appconfig.AdminSettings{Emails: []string{"vtyemirov@gmail.com"}},
		Server: appconfig.ServerSettings{
			DatabaseURL:         "sqlite://" + filepath.Join(t.TempDir(), "owner-auth-browser.db"),
			TenantEncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{43}, 32)),
			EnableCORS:          true, CORSAllowedOrigins: []string{origin},
		},
		EmailDelivery: appconfig.EmailDeliverySettings{ServerAddress: mailListener.Addr().String(), ConnectionTimeoutSeconds: 2, OperationTimeoutSeconds: 2},
	}
	ctx := context.Background()
	store, err := controlplane.Open(ctx, migrateTestDatabase(t, config.Server.DatabaseURL), config.Server.TenantEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Bootstrap(ctx, console); err != nil {
		t.Fatal(err)
	}
	users, err := authkit.NewDatabaseUserStore(ctx, config.Server.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	google, err := users.UpsertGoogleAccount(ctx, console.ID, authkit.GoogleAccountIdentity{
		Subject: "owner", UserEmail: "vtyemirov@gmail.com", DisplayName: "Browser owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := store.Provision(ctx, appconfig.DefaultJWTIssuer, google.UserID, google.UserEmail, google.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	customer := tenants.FileTenant{
		ID: "owner-sign-in-fixture", DisplayName: "Web production",
		TenantOrigins: []string{"https://app.example.com"}, GoogleWebClientID: "customer-client",
		JWTSigningKey: "customer-session-key", SessionCookieName: "customer_session",
		RefreshCookieName: "customer_refresh", SessionTTL: "15m", RefreshTTL: "720h",
	}
	const appID = "owner-sign-in-app"
	if _, err := migrations.Apply(ctx, config.Server.DatabaseURL, config.Server.TenantEncryptionKey, "owner-auth-browser", owner.ID, appID, "Owner login fixture", tenants.FileDocument{Tenants: []tenants.FileTenant{customer}}); err != nil {
		t.Fatal(err)
	}

	appleKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	authkit.ProvideAppleOAuthHTTPClient(&http.Client{Transport: browserAppleTransport(appleKey, appleAudience), Timeout: 5 * time.Second})
	defer authkit.ProvideAppleOAuthHTTPClient(nil)
	restoreValidator := withGoogleValidatorBuilderStub(func(context.Context) (authkit.GoogleTokenValidator, error) {
		return browserGoogleValidator{}, nil
	})
	defer restoreValidator()

	restore := withServeHTTPStub(func(server *http.Server) error {
		service.Store(&browserHandler{handler: server.Handler})
		command := exec.Command("node", "--test", "tests/console-owner-signin.browser.cjs")
		command.Dir = root
		command.Env = append(os.Environ(),
			"TAUTH_CONSOLE_URL="+origin+"/app/",
			"TAUTH_CONSOLE_API="+apiOrigin,
			"TAUTH_OWNER_MAIL_URL="+frontend.URL+"/__mail",
			"TAUTH_BROWSER_OWNER_ID="+owner.ID,
			"TAUTH_BROWSER_TENANT="+customer.ID,
			"TAUTH_BROWSER_APP="+appID,
		)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Errorf("owner sign-in browser: %v\n%s", err, output)
		} else {
			t.Log(string(output))
		}
		return http.ErrServerClosed
	})
	defer restore()
	command := &cobra.Command{}
	command.SetContext(context.WithValue(ctx, appConfigContextKey, config))
	if err := runServer(command, nil); err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		return
	}
	if crossSiteAppleCallbacks.Load() != 4 {
		t.Fatal("Apple linking, sign-in, and both confirmations must work across a form POST without the original console session")
	}
}

type appleBrowserTransport func(*http.Request) (*http.Response, error)

func (transport appleBrowserTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func browserAppleTransport(key *rsa.PrivateKey, audience string) appleBrowserTransport {
	const keyID = "browser-apple-id-token"
	return func(request *http.Request) (*http.Response, error) {
		out := httptest.NewRecorder()
		out.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/auth/keys":
			_ = json.NewEncoder(out).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": keyID, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case "/auth/token":
			if err := request.ParseForm(); err != nil {
				return nil, err
			}
			now := time.Now().UTC()
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": "https://appleid.apple.com", "aud": audience, "sub": "linked-browser-apple",
				"email": "fixture-apple@example.com", "email_verified": "true",
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": request.Form.Get("code"),
			})
			token.Header["kid"] = keyID
			signed, err := token.SignedString(key)
			if err != nil {
				return nil, err
			}
			_ = json.NewEncoder(out).Encode(map[string]any{
				"id_token": signed, "access_token": "browser-apple-access", "refresh_token": "browser-apple-refresh",
				"token_type": "Bearer", "expires_in": 3600,
			})
		default:
			out.WriteHeader(http.StatusNotFound)
		}
		return out.Result(), nil
	}
}
