package authkit

import (
	"crypto/rand"
	"html/template"
	"net/http"
)

var oauthLoginCompletionPage = template.Must(template.New("oauth-login-completion").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>{{.Provider}} sign-in complete</title><p>{{.Provider}} sign-in is complete.</p><a id="oauth-continue" href="{{.Destination}}">Continue</a><script nonce="{{.Nonce}}">window.addEventListener("pageshow",function(){window.location.replace(document.getElementById("oauth-continue").href);});</script></html>`))

// oauthLoginCompletion returns a provider login to its pending OAuth request.
// A committed TAuth document starts a same-site navigation. A provider redirect
// chain cannot send Strict session cookies to the issuer pages.
func oauthLoginCompletion(response http.ResponseWriter, provider, destination string) {
	nonce, _, err := generateOpaqueToken(rand.Reader, 32, "oauth_login_completion.nonce")
	if err != nil {
		loginError(response, http.StatusInternalServerError, "store_failure")
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'")
	_ = oauthLoginCompletionPage.Execute(response, struct{ Nonce, Provider, Destination string }{nonce, provider, destination})
}
