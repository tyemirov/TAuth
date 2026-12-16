package controlplane

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const exportOperation = "session-key-export"

// BrowserHelperURL is the canonical published browser helper.
const BrowserHelperURL = "https://tauth.mprlab.com/tauth.js"

// customerAPIConfigurationRequired names the conflict for work that needs the tenant's customer API origin.
const customerAPIConfigurationRequired = "customer_api_configuration_required"
const recentAuthenticationWindow = 5 * time.Minute

// ConsoleAccountLookup resolves verified provider bindings for key export.
type ConsoleAccountLookup interface {
	ResolveAccountForUser(context.Context, string, string) (authkit.AccountProfile, error)
	AccountIdentities(context.Context, string, string) ([]authkit.AccountIdentity, error)
}

// Integration supplies the provider and network boundaries for owner setup.
type Integration struct {
	validator authkit.GoogleTokenValidator
	accounts  ConsoleAccountLookup
	checker   *SetupChecker
}

// NewIntegration configures provider verification and application setup checks.
func NewIntegration(validator authkit.GoogleTokenValidator, accounts ConsoleAccountLookup, checker *SetupChecker) *Integration {
	return &Integration{checker: checker, validator: validator, accounts: accounts}
}

type reauthentication struct {
	ID             string     `json:"id" gorm:"primaryKey"`
	TenantID       string     `json:"tenant_id" gorm:"not null"`
	OwnerAccountID string     `json:"-" gorm:"not null"`
	Revision       int64      `json:"revision" gorm:"not null"`
	Operation      string     `json:"operation" gorm:"not null"`
	Nonce          string     `json:"nonce" gorm:"not null;uniqueIndex"`
	CreatedAt      time.Time  `json:"created_at" gorm:"not null"`
	ExpiresAt      time.Time  `json:"expires_at" gorm:"not null"`
	ConsumedAt     *time.Time `json:"consumed_at"`
	Owner          *Owner     `json:"-" gorm:"foreignKey:OwnerAccountID;references:ID"`
}

func (reauthentication) TableName() string { return "tenant_reauthentications" }

type keyExport struct {
	ID                 string            `json:"id" gorm:"primaryKey"`
	TenantID           string            `json:"tenant_id" gorm:"not null"`
	OwnerAccountID     string            `json:"-" gorm:"not null"`
	ReauthenticationID string            `json:"reauthentication_id" gorm:"not null;uniqueIndex"`
	Revision           int64             `json:"revision" gorm:"not null"`
	CreatedAt          time.Time         `json:"created_at" gorm:"not null"`
	Owner              *Owner            `json:"-" gorm:"foreignKey:OwnerAccountID;references:ID"`
	Reauthentication   *reauthentication `json:"-" gorm:"foreignKey:ReauthenticationID;references:ID"`
}

func (keyExport) TableName() string { return "tenant_key_exports" }

type integrationView struct {
	TenantID             string            `json:"tenant_id"`
	Revision             int64             `json:"revision"`
	APIBaseURL           string            `json:"api_base_url"`
	FrontendOrigins      []string          `json:"frontend_origins"`
	GoogleWebClientID    string            `json:"google_web_client_id"`
	ScriptURL            string            `json:"script_url"`
	SessionCookieName    string            `json:"session_cookie_name"`
	SessionTTL           string            `json:"session_ttl"`
	BrowserHTML          string            `json:"browser_html"`
	BackendConfiguration map[string]string `json:"backend_configuration"`
	AuthRoutes           []string          `json:"auth_routes"`
	SetupCheckAvailable  bool              `json:"setup_check_available"`
}

func (store *Store) activeConfiguration(ctx context.Context, owner, id string) (tenantRecord, tenants.FileTenant, configurationRecord, error) {
	row, err := store.tenant(ctx, owner, id)
	if err != nil {
		return row, tenants.FileTenant{}, configurationRecord{}, err
	}
	if row.State != "active" || row.ActiveRevision == nil {
		return row, tenants.FileTenant{}, configurationRecord{}, failure(409, "active_configuration_required")
	}
	file, config, err := store.configuration(ctx, id, *row.ActiveRevision)
	return row, file, config, err
}
func (store *Store) integrationView(ctx context.Context, owner, id string) (resourceResult, error) {
	row, file, config, err := store.activeConfiguration(ctx, owner, id)
	if err != nil {
		return resourceResult{}, err
	}
	if config.APIBaseURL == "" {
		return resourceResult{}, failure(409, customerAPIConfigurationRequired)
	}
	view := integrationView{
		TenantID:            row.ID,
		Revision:            config.Revision,
		APIBaseURL:          config.APIBaseURL,
		FrontendOrigins:     file.TenantOrigins,
		ScriptURL:           BrowserHelperURL,
		SessionCookieName:   file.SessionCookieName,
		SessionTTL:          file.SessionTTL,
		SetupCheckAvailable: config.setupCheckAvailable(),
		BackendConfiguration: map[string]string{
			"TAUTH_TENANT_ID":          row.ID,
			"TAUTH_SESSION_COOKIE":     file.SessionCookieName,
			"TAUTH_SESSION_KEY_BASE64": "<install exported key in the backend secret store>",
			"TAUTH_API_ORIGIN":         config.APIBaseURL,
			"TAUTH_FRONTEND_ORIGIN":    file.TenantOrigins[0],
		},
		AuthRoutes: []string{"POST /auth/nonce"},
	}
	methods := file.SignInMethods()
	if webClientID := strings.TrimSpace(file.GoogleWebClientID); methods.Google && webClientID != "" {
		view.GoogleWebClientID = webClientID
		view.BrowserHTML = googleBrowserExample(config.APIBaseURL, row.ID, webClientID)
		view.AuthRoutes = append(view.AuthRoutes, "POST /auth/google")
		if file.GoogleWebClientSecret != "" {
			view.AuthRoutes = append(view.AuthRoutes, "GET "+tenants.GoogleWebStartPath, "GET "+tenants.GoogleWebCallbackPath)
		}
	}
	if methods.Password {
		view.AuthRoutes = append(view.AuthRoutes, "POST /auth/password/login")
	}
	if methods.Apple {
		view.AuthRoutes = append(view.AuthRoutes, "GET /auth/apple/start", "GET "+authkit.AppleCallbackPath, "POST "+authkit.AppleCallbackPath)
		if len(file.AppleOAuth.AndroidRedirectURIs) > 0 {
			view.AuthRoutes = append(view.AuthRoutes, "GET "+authkit.NativeAppleConfigPath, "POST "+authkit.AndroidAppleSessionsPath)
		}
	}
	if methods.GitHub {
		view.AuthRoutes = append(view.AuthRoutes, "GET "+tenants.GitHubStartPath, "GET "+tenants.GitHubCallbackPath)
	}
	view.AuthRoutes = append(view.AuthRoutes, "GET /auth/session", "POST /auth/refresh", "POST /auth/logout", "GET /me")
	return resourceResult{Status: 200, Body: view, ETag: configETag(config.Revision)}, nil
}

func googleBrowserExample(apiOrigin, tenantID, webClientID string) string {
	settings, _ := json.Marshal(map[string]string{"baseUrl": apiOrigin, "tenantId": tenantID})
	clientID, _ := json.Marshal(webClientID)
	return fmt.Sprintf(`<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Application sign-in</title>
<div id="google-signin"></div><p id="status" role="status"></p>
<button id="private">Call protected API</button><button id="logout">Sign out</button>
<script src="%s"></script>
<script src="https://accounts.google.com/gsi/client" async defer></script>
<script>
const settings = %s;
window.addEventListener('load', async () => {
  const status = document.getElementById('status');
  await initAuthClient({...settings,
    onAuthenticated: profile => { status.textContent = 'Signed in as ' + profile.display_name; },
    onUnauthenticated: () => { status.textContent = 'Sign in to continue.'; }
  });
  const nonce = await requestNonce();
  google.accounts.id.initialize({client_id: %s, nonce, auto_select: false,
    callback: async response => {
      try { await exchangeGoogleCredential({credential: response.credential, nonceToken: nonce}); }
      catch (error) { status.textContent = 'Sign-in failed. Reload to try again.'; }
    }
  });
  google.accounts.id.renderButton(document.getElementById('google-signin'), {type: 'standard'});
  document.getElementById('private').onclick = async () => {
    const response = await apiFetch(settings.baseUrl + '/private');
    status.textContent = response.ok ? 'Protected API accepted this session.' : 'Sign in to call this API.';
  };
  document.getElementById('logout').onclick = () => logout();
});
</script></html>`, BrowserHelperURL, settings, clientID)
}
func (management *Management) integrationWrite(ctx *gin.Context, store *Store, owner string, parts []string, data []byte) (resourceResult, error) {
	row, file, config, err := store.activeConfiguration(ctx.Request.Context(), owner, parts[0])
	if err != nil {
		return resourceResult{}, err
	}
	if err := requireMatch(ctx.GetHeader("If-Match"), configETag(config.Revision)); err != nil {
		return resourceResult{}, err
	}
	now := management.now().UTC()
	if parts[1] == "reauthentications" {
		var input struct {
			Revision  int64  `json:"revision"`
			Operation string `json:"operation"`
		}
		if err := decodeBody(data, &input); err != nil {
			return resourceResult{}, err
		}
		if input.Revision != config.Revision || input.Operation != exportOperation {
			return resourceResult{}, failure(422, "reauthentication_operation_invalid")
		}
		proof := reauthentication{ID: newID(), TenantID: row.ID, OwnerAccountID: owner, Revision: config.Revision, Operation: exportOperation, Nonce: newID() + newID(), CreatedAt: now, ExpiresAt: now.Add(recentAuthenticationWindow)}
		if err := store.db.Create(&proof).Error; err != nil {
			return resourceResult{}, err
		}
		if err := store.audit(ctx.Request.Context(), owner, row.ID, "reauthentication.created", "succeeded", config.Revision); err != nil {
			return resourceResult{}, err
		}
		return resourceResult{Status: 201, Body: proof, Location: TenantsPath + "/" + row.ID + "/reauthentications/" + proof.ID}, nil
	}
	var input struct {
		ReauthenticationID string `json:"reauthentication_id"`
		GoogleIDToken      string `json:"google_id_token"`
	}
	if err := decodeBody(data, &input); err != nil {
		return resourceResult{}, err
	}
	var proof reauthentication
	if err := store.db.Where(
		clause.Eq{Column: "id", Value: input.ReauthenticationID},
		clause.Eq{Column: "tenant_id", Value: row.ID},
		clause.Eq{Column: "owner_account_id", Value: owner},
	).Take(&proof).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return resourceResult{}, failure(403, "reauthentication_required")
		}
		return resourceResult{}, err
	}
	if proof.ConsumedAt != nil {
		return resourceResult{}, failure(409, "reauthentication_consumed")
	}
	if proof.Operation != exportOperation || proof.Revision != config.Revision || !now.Before(proof.ExpiresAt) {
		return resourceResult{}, failure(403, "reauthentication_expired")
	}
	value, _ := ctx.Get(consolePrincipalContextKey)
	principal, ok := value.(consolePrincipal)
	if !ok {
		return resourceResult{}, failure(403, "reauthentication_invalid")
	}
	if err := management.integration.confirmKeyExport(ctx.Request, store.db, principal, proof, input.GoogleIDToken, now); err != nil {
		return resourceResult{}, err
	}
	if err := store.db.Model(&proof).Update("consumed_at", now).Error; err != nil {
		return resourceResult{}, err
	}
	receipt := keyExport{ID: newID(), TenantID: row.ID, OwnerAccountID: owner, ReauthenticationID: proof.ID, Revision: config.Revision, CreatedAt: now}
	if err := store.db.Create(&receipt).Error; err != nil {
		return resourceResult{}, err
	}
	effective, err := tenants.LoadResolvedConfig(tenants.FileDocument{Tenants: []tenants.FileTenant{file}})
	if err != nil {
		return resourceResult{}, err
	}
	if err := store.audit(ctx.Request.Context(), owner, row.ID, "session-key.exported", "succeeded", config.Revision); err != nil {
		return resourceResult{}, err
	}
	return resourceResult{Status: 201, Body: struct {
		keyExport
		SessionKey string `json:"session_key_base64"`
	}{receipt, base64.StdEncoding.EncodeToString(effective.Tenants()[0].SigningKey())}, ReceiptBody: receipt, Location: TenantsPath + "/" + row.ID + "/key-exports/" + receipt.ID}, nil
}
func (integration *Integration) confirmKeyExport(request *http.Request, tx *gorm.DB, principal consolePrincipal, proof reauthentication, googleIDToken string, now time.Time) error {
	if googleIDToken != "" {
		return integration.confirmGoogleKeyExport(request.Context(), tx, principal, proof, googleIDToken, now)
	}
	confirmation, err := authkit.ReadConsoleConfirmation(request, principal.config, principal.subject, proof.ID, proof.CreatedAt, now)
	if err != nil {
		return failure(403, "reauthentication_invalid")
	}
	profile, err := integration.accounts.ResolveAccountForUser(request.Context(), ConsoleTenantID, principal.subject)
	if err != nil {
		return keyExportProviderLookupError(err)
	}
	identities, err := integration.accounts.AccountIdentities(request.Context(), ConsoleTenantID, profile.AccountID)
	if err != nil {
		return keyExportProviderLookupError(err)
	}
	for _, identity := range identities {
		if confirmation.MatchesIdentity(identity) {
			return nil
		}
	}
	return failure(403, "reauthentication_owner_mismatch")
}

func (integration *Integration) confirmGoogleKeyExport(ctx context.Context, tx *gorm.DB, principal consolePrincipal, proof reauthentication, token string, now time.Time) error {
	if principal.config.GoogleWebClientID == "" {
		return failure(403, "reauthentication_invalid")
	}
	validationCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	payload, err := integration.validator.Validate(validationCtx, token, principal.config.GoogleWebClientID)
	if err != nil {
		return failure(403, "reauthentication_invalid")
	}
	issuer, _ := payload.Claims["iss"].(string)
	subject, _ := payload.Claims["sub"].(string)
	nonce, _ := payload.Claims["nonce"].(string)
	verified, _ := payload.Claims["email_verified"].(bool)
	issued, ok := payload.Claims["iat"].(float64)
	if (issuer != "https://accounts.google.com" && issuer != "accounts.google.com") || subject == "" || nonce != proof.Nonce || !verified || !ok || issued < float64(now.Add(-recentAuthenticationWindow).Unix()) || issued > float64(now.Add(30*time.Second).Unix()) || issued < float64(proof.CreatedAt.Unix()) {
		return failure(403, "reauthentication_invalid")
	}
	matched, err := authkit.ConfirmConsoleGoogleIdentity(ctx, tx, principal.subject, authkit.GoogleAccountIdentity{Subject: subject, UserEmail: readClaimString(payload.Claims, "email")})
	if err != nil {
		return keyExportProviderLookupError(err)
	}
	if !matched {
		return failure(403, "reauthentication_owner_mismatch")
	}
	return nil
}

func keyExportProviderLookupError(err error) error {
	if errors.Is(err, authkit.ErrAccountNotFound) || errors.Is(err, authkit.ErrAccountNotActive) || errors.Is(err, authkit.ErrAccountDisabled) {
		return failure(403, "reauthentication_owner_mismatch")
	}
	return fmt.Errorf("management.reauthenticate_owner: %w", err)
}

func (store *Store) integrationResource(ctx context.Context, owner string, parts []string) (resourceResult, error) {
	if parts[1] == "integration" {
		return store.integrationView(ctx, owner, parts[0])
	}
	var target any
	switch parts[1] {
	case "reauthentications":
		target = &reauthentication{}
	case "key-exports":
		target = &keyExport{}
	}
	err := store.db.WithContext(ctx).Where(clause.Eq{Column: "id", Value: parts[2]}, clause.Eq{Column: "tenant_id", Value: parts[0]}, clause.Eq{Column: "owner_account_id", Value: owner}).First(target).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = failure(404, "integration_resource_not_found")
	}
	return resourceResult{Status: 200, Body: target}, err
}

func readClaimString(claims map[string]interface{}, key string) string {
	value, _ := claims[key].(string)
	return value
}
