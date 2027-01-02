//go:build tauth_testfixture

// Command testfixture prepares isolated test data. It is not a service command.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	"github.com/tyemirov/tauth/deployment/migrations"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/transportsecurity"
	"gopkg.in/yaml.v3"
)

const schema = "tauth.test-fixture.v2"
const mountPath = "/tauth-fixture"
const databaseName = "tauth.db"

type fixtureAccount struct {
	Subject     string `json:"subject"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	AvatarURL   string `json:"avatar_url"`
	State       string `json:"state"`
}

type fixturePasswordUser struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
}

type fixtureAccountReceipt struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	AvatarURL   string   `json:"avatar_url"`
	Roles       []string `json:"roles"`
	State       string   `json:"state"`
}

// fixtureRequest is the closed input contract for an isolated application fixture.
type fixtureRequest struct {
	Schema             string                         `json:"schema"`
	TestOnly           bool                           `json:"test_only"`
	AppID              string                         `json:"app_id"`
	Accounts           map[string]fixtureAccount      `json:"accounts"`
	PasswordUsers      map[string]fixturePasswordUser `json:"password_users"`
	PasswordInvitation *fixturePasswordInvitation     `json:"password_invitation"`
	PasswordRecovery   *fixturePasswordRecovery       `json:"password_recovery"`
	Server             struct {
		ListenAddr string `json:"listen_addr"`
		// TrustedProxyCIDRs contain the HTTPS proxy that the consumer puts before the service.
		TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs"`
	} `json:"server"`
	Tenant struct {
		ID                   string `json:"id"`
		DisplayName          string `json:"display_name"`
		Origin               string `json:"origin"`
		GoogleWebClientID    string `json:"google_web_client_id"`
		GoogleNativeClientID string `json:"google_native_client_id"`
		JWTSigningKey        string `json:"jwt_signing_key"`
		SessionCookieName    string `json:"session_cookie_name"`
		RefreshCookieName    string `json:"refresh_cookie_name"`
		SessionTTL           string `json:"session_ttl"`
		RefreshTTL           string `json:"refresh_ttl"`
		NonceTTL             string `json:"nonce_ttl"`
	} `json:"tenant"`
}

type validatorTenant struct {
	ID                string `yaml:"id"`
	JWTSigningKey     string `yaml:"jwt_signing_key"`
	SessionCookieName string `yaml:"session_cookie_name"`
}

type fixtureReceipt struct {
	Schema        string                           `json:"schema"`
	InputSHA256   string                           `json:"input_sha256"`
	BuildIdentity string                           `json:"build_identity"`
	AppID         string                           `json:"app_id"`
	TenantID      string                           `json:"tenant_id"`
	MountPath     string                           `json:"mount_path"`
	Accounts      map[string]fixtureAccountReceipt `json:"accounts"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "test fixture:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("tauth-test-fixture", flag.ContinueOnError)
	input := flags.String("input", "", "strict test fixture JSON")
	output := flags.String("output-dir", "", "new isolated fixture directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *input == "" || *output == "" || flags.NArg() != 0 {
		return errors.New("--input and --output-dir are required without positional arguments")
	}
	directory, err := filepath.Abs(*output)
	if err != nil {
		return fmt.Errorf("resolve output directory: %w", err)
	}
	if strings.ContainsAny(directory, "#?%") {
		return errors.New("output directory path must not contain #, ?, or %")
	}
	if _, err := os.Lstat(directory); err == nil {
		return errors.New("output directory already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output directory: %w", err)
	}
	payload, err := os.ReadFile(*input)
	if err != nil {
		return fmt.Errorf("read fixture input: %w", err)
	}
	if err := validateJSONShape(payload); err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var request fixtureRequest
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("decode fixture input: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("fixture input must contain one JSON document")
	}
	application, err := validateRequest(request)
	if err != nil {
		return err
	}
	return prepare(request, application, payload, directory)
}

func validateRequest(request fixtureRequest) (tenants.FileTenant, error) {
	if request.Schema != schema || !request.TestOnly {
		return tenants.FileTenant{}, errors.New("schema tauth.test-fixture.v2 and test_only true are required")
	}
	required := []struct{ name, value string }{
		{"app_id", request.AppID}, {"server.listen_addr", request.Server.ListenAddr}, {"tenant.id", request.Tenant.ID}, {"tenant.display_name", request.Tenant.DisplayName}, {"tenant.origin", request.Tenant.Origin}, {"tenant.google_web_client_id", request.Tenant.GoogleWebClientID}, {"tenant.google_native_client_id", request.Tenant.GoogleNativeClientID}, {"tenant.jwt_signing_key", request.Tenant.JWTSigningKey}, {"tenant.session_cookie_name", request.Tenant.SessionCookieName}, {"tenant.refresh_cookie_name", request.Tenant.RefreshCookieName}, {"tenant.session_ttl", request.Tenant.SessionTTL}, {"tenant.refresh_ttl", request.Tenant.RefreshTTL}, {"tenant.nonce_ttl", request.Tenant.NonceTTL},
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return tenants.FileTenant{}, fmt.Errorf("%s is required", field.name)
		}
		if field.value != strings.TrimSpace(field.value) {
			return tenants.FileTenant{}, fmt.Errorf("%s must not have outer whitespace", field.name)
		}
	}
	if request.AppID == controlplane.ConsoleTenantID || request.Tenant.ID == controlplane.ConsoleTenantID {
		return tenants.FileTenant{}, errors.New("application and tenant IDs must not be tauth-console")
	}
	origin, err := url.Parse(request.Tenant.Origin)
	if err != nil {
		return tenants.FileTenant{}, errors.New("tenant.origin must be a loopback HTTPS origin")
	}
	host := origin.Hostname()
	ip := net.ParseIP(host)
	if origin.Scheme != "https" || (host != "localhost" && (ip == nil || !ip.IsLoopback())) || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return tenants.FileTenant{}, errors.New("tenant.origin must be a loopback HTTPS origin")
	}
	if port := origin.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return tenants.FileTenant{}, errors.New("tenant.origin port is invalid")
		}
	}
	_, port, err := net.SplitHostPort(request.Server.ListenAddr)
	if err != nil {
		return tenants.FileTenant{}, errors.New("server.listen_addr must be an explicit host:port or :port")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return tenants.FileTenant{}, errors.New("server.listen_addr port is invalid")
	}
	if len(request.Server.TrustedProxyCIDRs) == 0 {
		return tenants.FileTenant{}, errors.New("server.trusted_proxy_cidrs is required")
	}
	if _, err := transportsecurity.NewPolicy(transportsecurity.ProxyConfig{CIDRs: request.Server.TrustedProxyCIDRs}, nil); err != nil {
		return tenants.FileTenant{}, fmt.Errorf("server.trusted_proxy_cidrs: %w", err)
	}
	aliases := regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	subjects := map[string]bool{}
	emails := map[string]bool{}
	for alias, account := range request.Accounts {
		if !aliases.MatchString(alias) {
			return tenants.FileTenant{}, errors.New("accounts requires lowercase fixture aliases")
		}
		for name, value := range map[string]string{"subject": account.Subject, "email": account.Email, "display_name": account.DisplayName, "avatar_url": account.AvatarURL, "state": account.State} {
			if value == "" || strings.TrimSpace(value) != value {
				return tenants.FileTenant{}, fmt.Errorf("accounts.%s.%s requires a nonempty value without outer whitespace", alias, name)
			}
		}
		if !strings.HasPrefix(account.Subject, "fixture-") || subjects[account.Subject] {
			return tenants.FileTenant{}, errors.New("accounts requires unique synthetic fixture- subjects")
		}
		subjects[account.Subject] = true
		address, err := mail.ParseAddress(account.Email)
		if err != nil || address.Address != account.Email || !(strings.HasSuffix(account.Email, "@example.com") || strings.HasSuffix(account.Email, ".invalid")) {
			return tenants.FileTenant{}, errors.New("accounts requires synthetic example.com or .invalid email addresses")
		}
		email := strings.ToLower(account.Email)
		if emails[email] {
			return tenants.FileTenant{}, errors.New("fixture account emails must be unique after normalization")
		}
		emails[email] = true
		avatar, err := url.Parse(account.AvatarURL)
		if err != nil || avatar.Scheme != "https" || !(avatar.Hostname() == "example.com" || strings.HasSuffix(avatar.Hostname(), ".invalid")) || avatar.User != nil {
			return tenants.FileTenant{}, errors.New("accounts requires synthetic HTTPS avatar URLs")
		}
		if account.State != "active" && account.State != "disabled" {
			return tenants.FileTenant{}, errors.New("accounts.state must be active or disabled")
		}
	}

	application := tenants.FileTenant{ID: request.Tenant.ID, DisplayName: request.Tenant.DisplayName, TenantOrigins: []string{request.Tenant.Origin}, GoogleWebClientID: request.Tenant.GoogleWebClientID, GoogleNativeClientID: request.Tenant.GoogleNativeClientID, JWTSigningKey: request.Tenant.JWTSigningKey, SessionCookieName: request.Tenant.SessionCookieName, RefreshCookieName: request.Tenant.RefreshCookieName, SessionTTL: request.Tenant.SessionTTL, RefreshTTL: request.Tenant.RefreshTTL, NonceTTL: request.Tenant.NonceTTL}
	if err := addPasswordUsers(request, &application, emails); err != nil {
		return tenants.FileTenant{}, err
	}
	if err := addPasswordInvitation(request, &application, emails); err != nil {
		return tenants.FileTenant{}, err
	}
	if err := addPasswordRecovery(request, &application); err != nil {
		return tenants.FileTenant{}, err
	}
	if _, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{application}}); err != nil {
		return tenants.FileTenant{}, fmt.Errorf("validate fixture tenant: %w", err)
	}
	return application, nil
}

func randomKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("generate fixture encryption material: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func prepare(request fixtureRequest, application tenants.FileTenant, payload []byte, directory string) (err error) {
	identity, err := buildIdentity()
	if err != nil {
		return err
	}
	key, err := randomKey()
	if err != nil {
		return err
	}
	consoleKey, err := randomKey()
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, os.ModePerm); err != nil {
		return fmt.Errorf("create new output directory: %w", err)
	}
	defer func() {
		if err != nil {
			if cleanupErr := os.RemoveAll(directory); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("remove failed fixture: %w", cleanupErr))
			}
		}
	}()
	databaseURL := "sqlite://" + filepath.Join(directory, databaseName)
	ctx := context.Background()
	if err := databasemigration.Initialize(ctx, databaseURL); err != nil {
		return fmt.Errorf("make fixture database: %w", err)
	}
	store, err := controlplane.Open(ctx, databaseURL, key)
	if err != nil {
		return fmt.Errorf("open fixture store: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, store.Close())
		}
	}()
	const consoleOrigin = "https://console.test-fixture.invalid"
	console := tenants.FileTenant{ID: controlplane.ConsoleTenantID, DisplayName: "Isolated test console", TenantOrigins: []string{consoleOrigin}, GoogleWebClientID: "test-fixture-console.apps.googleusercontent.com", JWTSigningKey: consoleKey, SessionCookieName: "tauth_console_session", RefreshCookieName: "tauth_console_refresh", SessionTTL: "15m", RefreshTTL: "720h", AccountManagement: tenants.FileAccountManagement{Enabled: true, EmailDelivery: tenants.FileEmailDelivery{APIKey: "test-only", EmailVerificationURL: consoleOrigin + "/verify", PasswordResetURL: consoleOrigin + "/reset", PasswordLinkURL: consoleOrigin + "/link"}}}
	if err := store.Bootstrap(ctx, console); err != nil {
		return fmt.Errorf("bootstrap isolated console: %w", err)
	}
	owner, _, err := store.Provision(ctx, appconfig.DefaultJWTIssuer, "isolated-test-owner", "owner@test-fixture.invalid", "Isolated test owner")
	if err != nil {
		return fmt.Errorf("create fixture owner: %w", err)
	}
	if _, err := migrations.Apply(ctx, databaseURL, key, "isolated-test-fixture", owner.ID, request.AppID, application.DisplayName, tenants.FileDocument{Tenants: []tenants.FileTenant{application}}); err != nil {
		return fmt.Errorf("activate fixture application: %w", err)
	}
	accounts := map[string]fixtureAccountReceipt{}
	if len(request.Accounts) > 0 || len(request.PasswordUsers) > 0 || request.PasswordInvitation != nil {
		users, err := authkit.NewDatabaseUserStore(ctx, databaseURL)
		if err != nil {
			return fmt.Errorf("open fixture accounts: %w", err)
		}
		aliases := make([]string, 0, len(request.Accounts))
		for alias := range request.Accounts {
			aliases = append(aliases, alias)
		}
		sort.Strings(aliases)
		for _, alias := range aliases {
			account := request.Accounts[alias]
			profile, err := users.UpsertProviderAccount(ctx, application.ID, authkit.AccountProviderIdentity{Provider: "google", Subject: account.Subject, UserEmail: account.Email, DisplayName: account.DisplayName, AvatarURL: account.AvatarURL})
			if err != nil {
				return fmt.Errorf("create fixture account %s: %w", alias, err)
			}
			if account.State == "disabled" {
				if _, err = users.BeginAccountDisable(ctx, application.ID, profile.AccountID); err != nil {
					return fmt.Errorf("begin fixture account disable %s: %w", alias, err)
				}
				profile, err = users.CompleteAccountDisable(ctx, application.ID, profile.AccountID)
				if err != nil {
					return fmt.Errorf("disable fixture account %s: %w", alias, err)
				}
			}
			accounts[alias] = fixtureAccountReceipt{UserID: profile.UserID, Email: profile.UserEmail, DisplayName: profile.DisplayName, AvatarURL: profile.AvatarURL, Roles: profile.Roles, State: profile.State}
		}
		for _, configured := range application.PasswordAuth.Users {
			if err := users.UpsertPasswordCredential(ctx, application.ID, authkit.PasswordCredentialSeed{UserEmail: configured.Email, DisplayName: configured.DisplayName, PasswordHash: configured.PasswordHash}); err != nil {
				return fmt.Errorf("create fixture password credential: %w", err)
			}
			profile, err := users.EnsurePasswordAccount(ctx, application.ID, configured.Email)
			if err != nil {
				return fmt.Errorf("resolve fixture password account: %w", err)
			}
			userID, roles, err := users.UpsertAccountUser(ctx, application.ID, profile.AccountID, profile.UserEmail, profile.DisplayName, profile.AvatarURL)
			if err != nil {
				return fmt.Errorf("create fixture password profile: %w", err)
			}
			for alias, user := range request.PasswordUsers {
				if strings.ToLower(user.Email) == configured.Email {
					accounts[alias] = fixtureAccountReceipt{UserID: userID, Email: profile.UserEmail, DisplayName: profile.DisplayName, AvatarURL: profile.AvatarURL, Roles: roles, State: profile.State}
				}
			}
		}
		if request.PasswordRecovery != nil {
			if err := prepareRecoveryPasswordUsers(ctx, users, request.PasswordUsers, application.ID, accounts); err != nil {
				return err
			}
		}
		if request.PasswordInvitation != nil {
			if err := preparePasswordInvitation(ctx, users, request.PasswordInvitation, application, owner.ID, directory); err != nil {
				return err
			}
		}

	}

	closeErr := store.Close()
	closed = true
	if closeErr != nil {
		return fmt.Errorf("close fixture store: %w", closeErr)
	}
	service := appconfig.ApplicationConfig{Server: appconfig.ServerSettings{TrustedProxyCIDRs: request.Server.TrustedProxyCIDRs, ListenAddr: request.Server.ListenAddr, DatabaseURL: "sqlite://" + filepath.Join(mountPath, databaseName), TenantEncryptionKey: key, EnableCORS: true, CORSAllowedOrigins: []string{request.Tenant.Origin}, EnableTenantHeaderOverride: true}, EmailDelivery: fixtureEmailDelivery(request)}
	serviceYAML, err := yaml.Marshal(service)
	if err != nil {
		return err
	}
	validatorYAML, err := yaml.Marshal(struct {
		Tenants []validatorTenant `yaml:"tenants"`
	}{[]validatorTenant{{ID: application.ID, JWTSigningKey: application.JWTSigningKey, SessionCookieName: application.SessionCookieName}}})
	if err != nil {
		return err
	}
	receipt := fixtureReceipt{Schema: schema, InputSHA256: fmt.Sprintf("%x", sha256.Sum256(payload)), BuildIdentity: identity, AppID: request.AppID, TenantID: application.ID, MountPath: mountPath, Accounts: accounts}
	receiptJSON, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{"service.yaml", serviceYAML}, {"validator.yaml", validatorYAML}, {"receipt.json", append(receiptJSON, '\n')}} {
		if err := writeFile(filepath.Join(directory, file.name), file.data); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(path string, data []byte) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create fixture output %s: %w", filepath.Base(path), err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write fixture output %s: %w", filepath.Base(path), err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close fixture output %s: %w", filepath.Base(path), err)
	}
	return nil
}

func buildIdentity() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", errors.New("fixture build identity is unavailable")
	}
	identity := info.Main.Path + "@" + info.Main.Version
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" || setting.Key == "vcs.modified" {
			identity += " " + setting.Key + "=" + setting.Value
		}
	}
	return identity, nil
}
