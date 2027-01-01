package authkit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

// RedactLoginCallbackQuery removes callback credentials before outer recovery logging.
func RedactLoginCallbackQuery() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		switch ctx.Request.URL.Path {
		case tenants.GitHubCallbackPath, tenants.GoogleWebCallbackPath, AppleCallbackPath:
			defer func() {
				clean := *ctx.Request.URL
				clean.RawQuery = ""
				clean.ForceQuery = false
				ctx.Request.URL = &clean
				ctx.Request.RequestURI = clean.RequestURI()
				ctx.Request.Header = ctx.Request.Header.Clone()
				ctx.Request.Header.Del("Cookie")
				ctx.Request.Header.Del("Authorization")
				ctx.Request.Header.Del("Referer")
			}()
		}
		ctx.Next()
	}
}

const (
	// LoginErrorParameter names the query parameter that carries a browser sign-in error code.
	LoginErrorParameter = "auth_error"
	// LoginCancelled is the error code for a sign-in that the visitor canceled.
	LoginCancelled = "cancelled"

	loginFieldMaxBytes = 4096
)

func loginQueryValid(query url.Values, allowed ...string) bool {
	return loginFieldsValid(query, loginFieldMaxBytes, allowed...)
}

func loginFieldsValid(query url.Values, stateMaxBytes int, allowed ...string) bool {
	for name, values := range query {
		limit := loginFieldMaxBytes
		if name == "state" {
			limit = stateMaxBytes
		}
		if !slices.Contains(allowed, name) || len(values) != 1 || len(values[0]) > limit ||
			!utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func loginOpaqueValid(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func loginURLOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func loginReturnToAllowed(value string, origins []string) bool {
	return !strings.ContainsAny(value, "\\\r\n") && slices.Contains(origins, loginURLOrigin(value))
}

func loginPrivateHeaders(response http.ResponseWriter) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Referrer-Policy", "no-referrer")
	response.Header().Set("X-Content-Type-Options", "nosniff")
}

func loginError(response http.ResponseWriter, status int, code string) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(map[string]string{"error": code})
}

type redirectProvider string

const (
	googleRedirect redirectProvider = "google"
	appleRedirect  redirectProvider = "apple"

	redirectCancelled = LoginCancelled
	redirectInvalid   = "invalid_state"
	redirectFailed    = "sign_in_failed"
)

func (provider redirectProvider) settings(config ServerConfig) (client, callback string, enabled bool) {
	if provider == appleRedirect {
		return config.AppleOAuth.ClientID, config.AppleOAuth.RedirectURI, config.AppleOAuth.signInEnabled()
	}
	return config.GoogleWebClientID, config.GoogleWebRedirectURI, config.GoogleWebClientID != "" && config.GoogleWebClientSecret != "" && config.GoogleWebRedirectURI != ""
}

func (provider redirectProvider) prefix() string { return "__Host-tauth_" + string(provider) + "_" }

func (provider redirectProvider) cookieName(state string) string {
	return provider.prefix() + hashOpaque(state)[:16]
}

func (provider redirectProvider) setCookie(response http.ResponseWriter, name, value string, maxAge int) {
	sameSite := http.SameSiteLaxMode
	if provider == appleRedirect {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(response, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: sameSite, MaxAge: maxAge})
}

// The browser credential doubles as a short-lived, authenticated error destination.
// It has no authority to sign in. The original transaction and browser hash are
// still required before a provider code can be exchanged.
type loginReturn struct {
	Tenant   string
	Client   string
	Callback string
	Origin   string
	Expires  int64
	Random   string
}

func (provider redirectProvider) signedBinding(config ServerConfig, returnTo, random string, expires time.Time) (string, error) {
	client, callback, _ := provider.settings(config)
	data, err := json.Marshal(loginReturn{config.TenantID, client, callback, loginURLOrigin(returnTo), expires.Unix(), random})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(data)
	return payload + "." + provider.mac(config, payload), nil
}

func (provider redirectProvider) mac(config ServerConfig, payload string) string {
	mac := hmac.New(sha256.New, config.AppJWTSigningKey)
	mac.Write([]byte("tauth.browser-return." + string(provider) + "\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (provider redirectProvider) trustedOrigin(registry TenantRegistry, request *http.Request, value string, now time.Time) string {
	payload, signature, ok := strings.Cut(value, ".")
	if !ok || len(value) > 4096 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	var binding loginReturn
	if err != nil || json.Unmarshal(data, &binding) != nil || binding.Expires <= now.Unix() {
		return ""
	}
	config, exists := registry.ConfigByID(binding.Tenant)
	if !exists || !hmac.Equal([]byte(signature), []byte(provider.mac(config, payload))) {
		return ""
	}
	client, callback, _ := provider.settings(config)
	if !provider.callbackTrusted(config, request) || binding.Client != client || binding.Callback != callback ||
		!strings.HasPrefix(binding.Origin, "https://") || !slices.Contains(config.TenantOrigins, binding.Origin) {
		return ""
	}
	return binding.Origin
}

// callbackTrusted checks that a provider response reached the tenant's configured HTTPS callback.
func (provider redirectProvider) callbackTrusted(config ServerConfig, request *http.Request) bool {
	// Apple form_post sends the SameSite=None cookie even from a foreign site.
	// Apply the same Origin check to a signed state and to error recovery.
	if provider == appleRedirect && !loginOriginMatches(request, loginURLOrigin(config.AppleOAuth.AuthorizationEndpoint)) {
		return false
	}
	_, callback, enabled := provider.settings(config)
	return enabled && config.TransportPolicy.IsHTTPS(request) && loginURLOrigin(callback) == "https://"+request.Host &&
		loginTenantMatches(request, config.TenantID)
}

func loginTenantMatches(request *http.Request, tenant string) bool {
	values := request.Header.Values("X-TAuth-Tenant")
	return len(values) == 0 || (len(values) == 1 && values[0] == tenant)
}

func loginOriginMatches(request *http.Request, expected string) bool {
	values := request.Header.Values("Origin")
	return len(values) == 0 || len(values) == 1 && values[0] == expected
}

// recoverFailure spends the browser credential that the callback state names. Without
// a usable state, several concurrent starts cannot be distinguished. A foreign page can
// also send that callback, so a sole credential stays available for the original sign-in.
func (provider redirectProvider) recoverFailure(response http.ResponseWriter, request *http.Request, registry TenantRegistry, now time.Time, state, reason string) bool {
	candidates := request.CookiesNamed(provider.cookieName(state))
	named := len(candidates) > 0
	if !named {
		for _, cookie := range request.Cookies() {
			if strings.HasPrefix(cookie.Name, provider.prefix()) {
				candidates = append(candidates, cookie)
			}
		}
	}
	if len(candidates) != 1 {
		return false
	}
	origin := provider.trustedOrigin(registry, request, candidates[0].Value, now)
	if origin == "" {
		return false
	}
	if named {
		provider.setCookie(response, candidates[0].Name, "", -1)
	}
	redirectLoginError(response, request, origin, reason)
	return true
}

func redirectLoginError(response http.ResponseWriter, request *http.Request, origin, code string) {
	http.Redirect(response, request, origin+"/?"+LoginErrorParameter+"="+code, http.StatusSeeOther)
}

func providerFailureCode(providerError string) string {
	switch providerError {
	case "access_denied", "user_cancelled_authorize":
		return redirectCancelled
	default:
		return redirectFailed
	}
}

// A provider result must carry exactly one code or one error, never both.
func loginResultValid(values url.Values) bool {
	if values.Has("code") == values.Has("error") || values.Get("state") == "" {
		return false
	}
	for key, fields := range values {
		if fields[0] == "" || strings.TrimSpace(fields[0]) != fields[0] {
			return false
		}
		if values.Has("error") && key != "state" && key != "error" && key != "error_description" && key != "error_uri" && key != "iss" {
			return false
		}
	}
	return !values.Has("code") || (!values.Has("error_description") && !values.Has("error_uri"))
}
