package authkit

import (
	"context"
	"net/http"
	"strings"
)

// AppleLoginAt reports whether Apple can return the browser to the origin of an OAuth login page.
// Session cookies belong to the callback host, so a callback on another host cannot sign in the issuer.
func (methods ProviderCapabilities) AppleLoginAt(loginURL string) bool {
	return methods.Apple && strings.HasPrefix(loginURL, "https://") && loginURLOrigin(loginURL) == methods.AppleCallbackOrigin
}

// StartAppleLogin starts the tenant's Apple flow and returns Apple's authorization URL.
// The Apple callback returns the browser to loginURL, the login page of one pending OAuth request.
func (sessions *OAuthBrowserSessions) StartAppleLogin(ctx context.Context, response http.ResponseWriter, tenantID, loginURL string) (string, error) {
	methods, err := sessions.LoginMethods(tenantID)
	if err != nil {
		return "", err
	}
	if !methods.AppleLoginAt(loginURL) {
		return "", ErrOAuthBrowserLoginInvalid
	}
	config, _ := sessions.registry.ConfigByID(tenantID)
	loginPrivateHeaders(response)
	return startAppleAuthorization(ctx, response, sessions.nonces, sessions.clock, config, appleOAuthState{}, loginURL)
}

// appleOAuthLoginCredential adds the login page address to a base64url browser secret. The signed
// Apple state holds the hash of the complete credential, which authenticates the address.
func appleOAuthLoginCredential(secret, loginURL string) string { return secret + "." + loginURL }

func appleOAuthLoginURL(credential string) string {
	_, loginURL, _ := strings.Cut(credential, ".")
	return loginURL
}

// redirectOAuthLoginError returns to the login page. Its address already has the request parameter.
func redirectOAuthLoginError(response http.ResponseWriter, request *http.Request, loginURL, code string) {
	http.Redirect(response, request, loginURL+"&"+LoginErrorParameter+"="+code, http.StatusSeeOther)
}
