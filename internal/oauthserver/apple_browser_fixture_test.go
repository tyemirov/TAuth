package oauthserver

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/tenants"
)

var appleFixturePage = template.Must(template.New("apple").Parse(`<!doctype html><html lang="en"><title>Apple fixture</title><form method="post" action="{{.Callback}}"><input type="hidden" name="state" value="{{.State}}"><input type="hidden" name="code" value="{{.Code}}"><button id="apple-approve">Approve Apple login</button></form></html>`))

// TestAppleOAuthBrowserFixture serves an issuer with Strict session cookies and a cross-site
// page that posts the Apple response. The browser test maps both public host names to loopback.
func TestAppleOAuthBrowserFixture(t *testing.T) {
	if os.Getenv("TAUTH_APPLE_OAUTH_BROWSER_FIXTURE") != "1" {
		t.Skip("fixture runs through test-apple-oauth-browser-server")
	}
	const resourceID = "https://resource.example/"
	fixture := newAppleOAuthHostFixture(t, "auth.example.com", func(document *tenants.FileDocument) {
		document.Tenants[0].AllowInsecureHTTP = false
		document.Tenants[0].OAuth.Resources[0].Identifier = resourceID
		document.Tenants[0].OAuth.Clients[0].Grants[0].Resource = resourceID
	})
	provider := fixture.apple.Server.Config.Handler
	fixture.apple.Server.Config.Handler = http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/auth/authorize" {
			provider.ServeHTTP(response, request)
			return
		}
		query := request.URL.Query()
		code, err := fixture.apple.AuthorizationCode(testAppleServicesID, testAppleSubject, testAppleEmail, query.Get("nonce"))
		if err != nil {
			t.Error(err)
		}
		response.Header().Set("Content-Type", "text/html")
		if err := appleFixturePage.Execute(response, struct{ Callback, State, Code string }{query.Get("redirect_uri"), query.Get("state"), code}); err != nil {
			t.Error(err)
		}
	})
	stop := make(chan struct{})
	var once sync.Once
	fixture.listener.Config.Handler.(*gin.Engine).POST("/test/shutdown", func(ctx *gin.Context) { ctx.Status(http.StatusNoContent); once.Do(func() { close(stop) }) })
	encoded, err := json.Marshal(map[string]string{
		"issuer": fixture.issuer, "listener": fixture.listener.URL, "apple": fixture.apple.Server.URL, "callbackPath": authkit.AppleCallbackPath,
		"clientID": testOAuthClient, "resource": resourceID, "redirectURI": testOAuthRedirect,
		"authorize": authorizationURL(fixture.issuer, pkceChallenge(strings.Repeat("b", 43)), "cross-site-state", testOAuthRedirect, resourceID, testOAuthScope, testOAuthClient),
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("APPLE_OAUTH_BROWSER_FIXTURE %s\n", encoded)
	<-stop
}
