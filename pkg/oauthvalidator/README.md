# OAuth Access-Token Validator

Use `oauthvalidator` in a Go protected resource that accepts TAuth OAuth access
tokens. The validator requires one issuer, one resource audience, a verification
key source, and an optional required scope set.

```go
package main

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/tyemirov/tauth/pkg/oauthvalidator"
)

func main() {
	validator, err := oauthvalidator.New(oauthvalidator.Config{
		Issuer:         "https://auth.example.com/product",
		Audience:       "https://api.example.com",
		RequiredScopes: []string{"documents:read"},
		JWKSURL:        "https://auth.example.com/oauth/jwks",
	})
	if err != nil {
		panic(err)
	}

	http.HandleFunc("/documents", func(response http.ResponseWriter, request *http.Request) {
		claims, validateErr := validator.ValidateRequest(request)
		if errors.Is(validateErr, oauthvalidator.ErrInsufficientScope) {
			response.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="documents:read", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`)
			http.Error(response, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(validateErr, oauthvalidator.ErrKeySourceUnavailable) {
			slog.ErrorContext(request.Context(), "TAuth keys unavailable", "error", validateErr)
			http.Error(response, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if validateErr != nil {
			response.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`)
			http.Error(response, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = claims.Subject
		_ = claims.ClientID
		_ = claims.TenantID
		response.WriteHeader(http.StatusNoContent)
	})
	_ = http.ListenAndServe(":8080", nil)
}
```

Set `Issuer` to the issuer of your TAuth tenant: the TAuth origin with the tenant
ID as the path. Advertise the same value in `authorization_servers` of the
protected-resource metadata. All tenants share the JWKS URL, so the exact issuer
match is the check that rejects the tokens of other tenants.

The validator accepts only ES256 tokens with `typ=at+jwt` and a known `kid`.
It validates the issuer, exact audience, expiry, issued-at claim, subject,
client ID, tenant ID, consent grant ID, and every required scope. A static
`JWKSet` is also accepted when the application already gets keys through a
trusted configuration channel.

The validator gives `ErrInsufficientScope` when a valid token does not contain
each required scope. Use HTTP 403 and the `insufficient_scope` challenge for
this error.

The validator gives `ErrKeySourceUnavailable` when it cannot get the keys that
it needs to check a token. The token can be valid. Causes include an
unreachable JWKS URL, a status other than 200, and a malformed or oversized
document. Use HTTP 503 without a `WWW-Authenticate` challenge, because a new
sign-in does not correct this error. Record the error in the server log. Its
text contains the cause and does not contain the token or the response body.
Use `errors.Is` to identify it.

The validator gives `ErrInvalidToken` for all other token errors. These include
a key ID that is absent from an available key source. Use HTTP 401 and the
protected-resource metadata challenge for those errors.

The validator caches remote JWKS responses. It sends one JWKS request for
concurrent key checks. It sends no more than one unknown-key refresh request in
five seconds. The same limit applies after a failed request, so the validator can
report an outage for up to five seconds after the key source recovers. During an
outage, tokens that use a cached key remain valid until the cached keys expire.

Concurrent requests share the JWKS request, so the cancellation of one request
does not stop it. The JWKS request does not use context values, such as a trace
span, from any of these requests. The cancelled request returns
`ErrKeySourceUnavailable` immediately. The other requests get the keys when the
response arrives. The `Timeout` of `Config.HTTPClient` limits the JWKS request.
If the client has no `Timeout`, the limit is five seconds. A custom `Transport`
must obey the context of its request for this limit to apply.

Revocation stops refresh and revokes the consent grant at TAuth. A previously
issued access token remains valid until its short expiry. Set a bounded tenant
`access_token_ttl` and do not use this package as an introspection substitute.

Keep protected-resource metadata and domain authorization in the resource
server. TAuth verifies the OAuth grant. The resource still decides which
operations the validated subject can do.
