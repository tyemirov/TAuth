# ARCHITECTURE

## 1. System Overview

TAuth is an authentication service that sits between identity providers and your product UI. It verifies Google ID tokens, completes Apple and GitHub redirects, or checks tenant-managed email/password credentials, issues first-party JWT access cookies, and rotates long-lived refresh tokens. The backend is written in Go with Gin. GitHub Pages publishes the companion `web/tauth.js` only at `https://tauth.mprlab.com/tauth.js`.

```
Browser ──(Google ID token)──────────────> TAuth ──(verify)──> Google Identity Services
Browser ──(Apple auth code)──────────────> TAuth ──(exchange/verify)──> Apple ID
Native iOS ──(Apple ID token + code)─────> TAuth ──(exchange/verify)──> Apple ID
Browser ──(email/password credential)────> TAuth ──(password hash)──> PasswordCredentialStore
Browser <─(HttpOnly cookies)───────────── TAuth ──(refresh token persistence)──> Database
```

## 2. Top-Level Layout

```
. 
├─ cmd/server/                 # Cobra CLI entrypoint (reads config.yaml, boots Gin server)
├─ internal/
│  ├─ authkit/                 # Domain logic: routes, JWT helpers, refresh stores
│  ├─ oauthserver/             # OAuth issuer routes, signing, policy, and stores
│  └─ web/                     # Health/profile handlers, demo user store, CORS middleware
├─ pkg/                        # Public session and OAuth token validators
└─ web/                        # GitHub Pages source for the canonical tauth.js helper
```

Go packages under `internal/` are private. The CLI and packages under `pkg/`
are public integration surfaces.

## 3. Request and Session Flow

### 3.1 Endpoints

| Method | Path            | Responsibility                                          | Response                                    |
| ------ | --------------- | ------------------------------------------------------- | ------------------------------------------- |
| POST   | `/auth/nonce`   | Issue short-lived single-use nonce for Google exchange | `200` JSON `{ nonce }`                       |
| GET    | `/auth/google/native/config` | Return native Google acquisition metadata for the resolved tenant and selected `platform` | `200` JSON `{ acquisition_flow, client_id, client_ids, nonce_required, ... }` |
| POST   | `/auth/google`  | Verify Google ID token from the web GIS popup flow, issue access + refresh cookies | `200` JSON `{ user_id, user_email, ... }`   |
| GET    | `/auth/google/start` | Start Google web sign-in with a browser-bound transaction | `302` to Google |
| GET    | `/auth/google/callback` | Claim the transaction and exchange the code for a verified Google identity | `303` to the validated frontend destination |
| POST   | `/auth/google/native` | Verify Google ID token from the selected native acquisition flow, issue access + refresh cookies | `200` JSON `{ user_id, user_email, ... }`   |
| GET    | `/auth/apple/native/config` | Return native Apple metadata for the resolved tenant and selected `platform` | `200` JSON `{ platform, client_ids, ... }` for iOS or `{ platform, redirect_uris, ... }` for Android |
| POST   | `/auth/apple/native` | Exchange the native authorization code, verify both ID tokens, and issue session cookies | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/apple/native/sessions` | Exchange an Android authorization code and PKCE verifier, and issue session cookies | `200` JSON `{ user_id, user_email, ... }` |
| GET    | `/auth/apple/start` | Start a Sign in with Apple redirect for the resolved tenant | `302` to Apple authorization endpoint |
| GET/POST | `/auth/apple/callback` | Complete Apple code exchange, validate Apple ID token, issue access + refresh cookies | `303` to the validated frontend destination, `303` to the registered Android app address with a one-time code, or `200` with the profile for a JSON client |
| POST   | `/auth/password/login` | Verify a tenant-managed email/password credential, issue access + refresh cookies | `200` JSON `{ user_id, user_email, ... }`   |
| POST   | `/auth/password/signup` | Start a first-party password signup when account management and signup are enabled | `202` JSON challenge metadata |
| POST   | `/auth/password/verify-email` | Verify a signup challenge, activate the account, issue access + refresh cookies | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/password/reset/start` | Request password recovery without waiting for account lookup or delivery | `202` with `{"status":"accepted"}` |
| POST   | `/auth/password/reset/complete` | Complete reset, rotate password, revoke account refresh sessions, issue cookies | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/account/password/change` | Authenticated password rotation through the stored account relation | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/account/password/link/start` | Start linking a password identity to the current account | `202` JSON challenge metadata |
| POST   | `/auth/account/password/link/verify` | Complete password identity linking | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/account/google/link` | Link a verified Google identity to the current account | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/account/unlink` | Remove a linked identity unless it is the last login method | `200` JSON `{ user_id, user_email, ... }` |
| POST   | `/auth/account/disable` | Disable the account, revoke application refresh sessions and OAuth grants and codes, clear cookies | `204 No Content` |
| GET    | `/auth/session` | Return current/restored session profile for browser bootstrap | `200` JSON or `204 No Content` when anonymous |
| POST   | `/auth/refresh` | Rotate refresh token, mint new access cookie           | `204 No Content`                            |
| POST   | `/auth/logout`  | Revoke refresh token, clear cookies                    | `204 No Content`                            |
| GET    | `/.well-known/oauth-authorization-server` | Publish issuer metadata | `200` RFC 8414 JSON |
| GET    | Configured OAuth JWKS path | Publish retained ES256 public keys | `200` JWKS JSON |
| GET    | Configured OAuth authorization path | Validate a public client request and start login or consent | `303` issuer page or exact client callback |
| POST   | Configured OAuth token path | Redeem a one-time code or rotate a refresh token | `200` OAuth token JSON |
| POST   | Configured OAuth revocation path | Revoke a refresh-token family and consent grant | `200` for known or unknown tokens |
| GET/POST | Configured OAuth login and consent paths | Authenticate the tenant user and record an explicit decision | no-store HTML or `303` |
| GET    | `/me`           | Return profile associated with current access cookie   | `200` JSON or `401` when unauthenticated    |
| GET    | `/healthz`      | Report backend process readiness                       | `200 OK` with the plain text body `OK`      |

These endpoints are implemented only by the TAuth backend at `tauth-api.mprlab.com`. The backend registers no static asset routes, so `GET /tauth.js` returns `404 Not Found`.
Consuming applications load the sole public helper from `https://tauth.mprlab.com/tauth.js`; demo pages live under `examples/` and are hosted separately for local development.

Requests under `/auth/account` can name the intended user in `X-TAuth-Expected-User`.
`RequireSession` authenticates the session first. The next handler compares the header with the user ID in those session claims and returns `412 expected_user_mismatch` before any account write.
Account erasure makes the same comparison before it creates an operation. The [usage guide](docs/usage.md#62j-authenticated-account-endpoints) defines the client contract.

Account disablement starts in `disabling` before credential revocation.
This state blocks OAuth authorization, token exchanges, and reactivation.
It revokes application refresh sessions, OAuth consent grants, and OAuth refresh-token families, and removes outstanding authorization codes.
The account becomes `disabled` only after revocation completes.

TAuth applies the active `allowed_users` list to existing access at each use. `requireAllowedAccount` makes this check for session refresh, `/me`, account routes, OAuth authorization, and OAuth token exchanges.
A change of the list revokes nothing, so a user who is listed again can use credentials that have not expired.

If revocation fails, the same authenticated disable request can continue it.
Server startup continues disablement in `disabling` before it accepts traffic.
Existing OAuth access tokens remain valid until expiry.

### 3.2 Cookies

- `app_session`: short-lived JWT access token (`HttpOnly`, `Secure`, `SameSite` strict by default).
- `app_refresh`: long-lived opaque refresh token (`HttpOnly`, `Secure`, `Path=/auth`).

The access cookie authenticates `/me` and downstream protected routes. When `/auth/session` or `/auth/refresh` renews the session, both routes use the same atomic rotation. For 10 seconds after a rotation, the immediately previous refresh token renews only the access cookie. Logout revokes the refresh-token family of the addressed credential. See [authentication limits](docs/authentication-limits.md).

### 3.3 Google Sign-In exchange (web popup)

1. The browser requests a nonce from `/auth/nonce` and passes it to Google Identity Services through `google.accounts.id.initialize({ nonce })`.
2. Google Identity Services returns an ID token. The browser posts it to `/auth/google` with the same nonce in `{ "google_id_token": "...", "nonce_token": "..." }`.
3. `MountAuthRoutes` enforces HTTPS unless `AllowInsecureHTTP` is explicitly enabled for local development.
4. `idtoken.NewValidator` validates issuer and audience against `ServerConfig.GoogleWebClientID`.
5. If the tenant config includes `allowed_users`, `/auth/google` rejects any email not on the list with `403` and `error: "user_not_allowed"`.
6. TAuth resolves the verified Google subject to its tenant account. `UserStore.UpsertAccountUser` updates the application profile and returns its public user ID and roles.
7. `MintAppJWT` signs a short-lived access JWT (`HS256`, issuer `ServerConfig.AppJWTIssuer`) embedding `tenant_id`, `user_avatar_url`, and the other profile claims so downstream services can verify both the user and the tenant context.
8. `RefreshTokenStore.Issue` creates a new opaque refresh token (hashed before storage) with `RefreshTTL`.
9. Helper functions set `app_session` (path `/`) and `app_refresh` (path `/auth`) cookies with `HttpOnly`, `Secure`, and configured SameSite attributes.
10. The JSON response mirrors key profile fields (including `avatar_url`) so the browser helper can hydrate UI state.

The owner-scoped `GET/PATCH /api/management/tenants/{tenant_id}/configuration/providers` resource loads the current decrypted tenant configuration and updates the selected Google, Apple, password, or email-delivery fields. It uses the shared authorization, mutation transaction, immutable revision, and activation services. Keys are write-only. Reads expose presence booleans. Provider patches create drafts for both console and scoped bearer callers. Contribution bindings and unrelated pending drafts prevent a competing writer. The [provider procedure](docs/tenant-console-operations.md#native-providers-and-email-delivery) defines preconditions, omission semantics, and activation.

#### Google web redirect

TAuth stores the Google authorization request in the bounded transaction store that GitHub also uses. Google has its own operation and hash prefixes for state and browser credentials. The transaction holds a PKCE verifier, client ID, callback, tenant, and return URL. The authorization request carries the S256 challenge and a nonce derived from the verifier with a separate hash prefix.

The callback claims the transaction once, rechecks the active tenant and destination, and exchanges the code on the server. The Google validator and account store resolve the verified identity. The browser session service issues the usual session and refresh cookies.

Google and Apple application redirects use an authenticated browser cookie for [error returns](docs/usage.md#browser-sign-in-errors). The cookie binds the provider, tenant, web client, callback, frontend origin, and expiration. A cookie alone can authorize only a fixed error return.

### 3.4 Native provider exchange

Installed apps such as PromptDew use the same session issuance path without embedding Google sign-in in a `WKWebView`:

1. The native client resolves tenant metadata from `GET /auth/google/native/config?platform=ios`, `?platform=desktop`, or `?platform=android`. The response and each client expose `acquisition_flow`.
2. The client obtains a tenant nonce from `POST /auth/nonce`.
3. For `authorization_code` (iOS/desktop), the client opens Google in the system browser with PKCE `S256`, the configured redirect URI, and the raw issued nonce. It exchanges the returned authorization code directly with Google for an ID token.
4. For `google_credential_manager` (Android), the client uses `GetSignInWithGoogleOption` with the discovered server/Web client ID and raw issued nonce. Google returns the ID token through Credential Manager; discovery omits code endpoints, redirects, and PKCE fields.
5. The client posts the Google ID token, raw `nonce_token`, and selected `platform` to `/auth/google/native`. Authorization-code clients also send their configured `redirect_uri`; Android omits it.
6. TAuth validates the selected audience, issuer, identity, redirect rule, and tenant allowlist. Mixed acquisition flows require an explicit platform and otherwise return `400 native_google_platform_required`.
7. TAuth requires the nonce claim to equal the raw issued nonce in `nonce_token`.
8. TAuth consumes the tenant nonce atomically before account or session writes and issues the same access and refresh cookies as the browser flow.

Unknown, expired, cross-tenant, and used nonces return `401` with `error: "invalid_nonce"`.
Each Google authorization requires a fresh server-issued nonce.

TAuth still does not receive Google authorization codes or store Google refresh tokens.
TAuth also does not return mobile bearer tokens in the response body. Mobile apps persist the issued `HttpOnly` cookies in the platform cookie jar; downstream API hosts under the same configured `cookie_domain` validate `app_session` with `pkg/sessionvalidator`.

Native iOS apps use the system Sign in with Apple sheet:

1. The client reads `GET /auth/apple/native/config` with `X-TAuth-Tenant` and confirms its App ID is the selected client.
2. The client obtains a one-time nonce from `POST /auth/nonce` with the same tenant header.
3. Pass the nonce to Apple. Get the ID token and authorization code.
4. Post `apple_id_token`, `authorization_code`, and `nonce_token` to `/auth/apple/native`. Include available `full_name` components.
5. TAuth stores the first credential name and keeps it when a later authorization omits the name.
6. Validate the native ID token. Exchange the authorization code with its exact audience.
7. Require matching subject, audience, and nonce values in the exchanged ID token.
8. Store the encrypted refresh token before session creation.

Android apps use the browser exchange in section 3.5 and finish in the app:

1. The app sends `GET /auth/apple/start` a registered `redirect_uri`, its own `state`, and a PKCE S256 challenge. TAuth puts these values in its signed Apple state. The state is not encrypted, so Apple and the browser can read them.
2. The callback verifies Apple's response, resolves the account, and stores the provider grant. It does not create a session in the browser.
3. TAuth returns a one-time code to the registered app address. `androidAppleCodes` seals the internal account ID, a single-use nonce, and a 60-second expiry with the server encryption key. The code does not identify that key. The seal binds the code to the tenant, redirect URI, and PKCE challenge.
4. The app posts the code and verifier to `/auth/apple/native/sessions`. TAuth opens the code, consumes its nonce, checks the current account state, and issues the normal cookies in the app's cookie jar.

Cancellation and provider failures return an error code and the app's `state` to the same address. TAuth returns an HTTP error directly when the state, browser cookie, callback origin, or registered address is invalid.

Apple Developer groups the native App ID with the browser Services ID. This provider association keeps the Apple subject stable across the Apple sign-in modes. TAuth then resolves each mode to the same provider identity and account.

### 3.5 Sign in with Apple exchange

Apple login is tenant-enabled with `apple_oauth.enabled: true`. It uses a provider redirect because Apple returns authorization codes to the service, not browser-visible ID tokens to the product UI.

1. The browser navigates to `GET /auth/apple/start`. TAuth resolves the tenant from `Origin`, a permitted tenant override, or the optional `tenant_id` query parameter used by `tauth.js` for shared-origin setups.
2. TAuth issues a one-time nonce and signs a short-lived state JWT that binds the transaction to a secure browser cookie. It redirects to Apple’s authorization endpoint with `response_type=code`, `response_mode=form_post`, `scope=openid email name`, `state`, and `nonce`.
3. Apple posts or redirects back to `/auth/apple/callback` with `code` and `state`. The callback identifies the tenant from the signed state and validates the matching browser cookie. Application redirects and error returns require any supplied `Origin` to match the configured Apple authorization origin. TAuth checks the callback host and origin before clearing the browser cookie or consuming the nonce.
4. TAuth signs an ES256 Apple client-secret JWT using the configured Team ID, Key ID, Services ID, and PKCS8 ECDSA private key, then exchanges the authorization code at Apple’s token endpoint.
5. The returned Apple ID token is validated against Apple JWKS, issuer `https://appleid.apple.com`, tenant `client_id` audience, expiration, verified email, and the nonce stored at `/auth/apple/start`.
6. `allowed_users` applies to the Apple email the same way it applies to Google and password login.
7. Resolve the verified Apple subject through its stored provider binding to the persistent account.
   Keep the same public user ID in either account-management state.
   Store the name from Apple's unsigned `user` form field. Apple sends it only at the first authorization.
8. Store the encrypted refresh token before session cookie creation.
9. Issue the session JWT and refresh cookie with the shared finalizer.

The OAuth login page uses the same flow. `OAuthBrowserSessions.StartAppleLogin` and `GET /auth/apple/start` share `startAppleAuthorization`. The secure browser cookie holds the login page address of the pending request, and the signed state holds the cookie hash and an `oauth_login` marker. Apple does not receive the pending request. The callback issues the normal session and returns a TAuth page that opens the login page address. This same-site navigation sends `SameSite=Strict` cookies, so the login page continues to consent.

TAuth keeps Apple provider tokens out of JavaScript. It stores refresh tokens with the canonical server encryption key before session creation.
Account erasure copies the encrypted grants into operation storage before it removes account data.
Local account removal and provider revocation have separate durable outcomes.
A completed provider outcome must have verified revocation or a qualified Apple notification.
Accounts without stored grants get local removal and a manual provider revocation outcome.

### 3.6 Email/password accounts

Password authentication is tenant-enabled with `password_auth.enabled: true`.
Password creation and login follow the [password policy and attempt limits](docs/authentication-limits.md).
The memory store and database store reserve each attempt before password verification.
Each reservation has one unique ticket. Successful authentication clears only the reservation with that ticket.
Each account has one immutable public user ID and one internal opaque account ID.
`account_management.enabled` controls account operations. It does not change the public session subject.
See the [stable application user ID contract](docs/application-subjects.md).

1. Authenticate seeded password users through `POST /auth/password/login` and return their immutable public user IDs.
2. Public signup is gated by `account_management.password_signup.enabled`.
3. `POST /auth/password/signup` creates a pending account and a single-use email verification challenge. TAuth stores the password hash and challenge hash.
4. TAuth sends the public verification link to Pingwin. Pingwin queues the email for the configured tenant.
5. Production responses do not contain the raw challenge token.
6. `POST /auth/password/verify-email` consumes the challenge, activates the account, links the password identity, and mints the standard cookies.
7. `POST /auth/password/reset/start` returns the same accepted response without waiting for account lookup or delivery. A bounded worker delivers challenges for eligible accounts.
8. `POST /auth/password/reset/complete` consumes the reset challenge, changes the password hash, revokes account sessions, and issues fresh cookies.
9. Resolve the authenticated public subject to its internal opaque account ID before a permitted account operation.
10. Resolve each verified provider identity through its stored account binding.

Runtime snapshots own password recovery workers and their notification clients.
Snapshot retirement stops admission, cancels and joins recovery work, then closes its notification client.
The publisher claims cleanup under its mutex and executes cleanup after it releases the mutex.
New snapshot traffic proceeds while retired cleanup runs. Drain waits until cleanup completes.
Recovery queue and execution bounds are in [authentication limits](docs/authentication-limits.md).

### 3.7 Browser helper handshake

The canonical `https://tauth.mprlab.com/tauth.js` asset is built from `web/tauth.js` and abstracts the nonce and credential exchange, but custom front-ends can implement the same flow with a small wrapper around Google Identity Services:

```js
let pendingNonce = "";

async function prepareGoogleSignIn(baseUrl, clientId) {
  const response = await fetch(`${baseUrl}/auth/nonce`, {
    method: "POST",
    credentials: "include",
    headers: { "X-Requested-With": "XMLHttpRequest" },
  });
  if (!response.ok) {
    throw new Error("nonce request failed");
  }
  pendingNonce = (await response.json()).nonce;
  google.accounts.id.initialize({
    client_id: clientId,
    callback: handleCredential,
    nonce: pendingNonce,
    ux_mode: "popup",
  });
  google.accounts.id.renderButton(document.getElementById("googleSignIn"), {
    theme: "outline",
    size: "large",
    text: "signin_with",
  });
  google.accounts.id.prompt();
}

async function exchangeGoogleCredential(baseUrl, googleIdToken) {
  await fetch(`${baseUrl}/auth/google`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      google_id_token: googleIdToken,
      nonce_token: pendingNonce,
    }),
  });
}
```

Nonce handling rules:

- TAuth issues one-time nonces via `POST /auth/nonce`; Google never provides one for you.
- Always supply the nonce to Google Identity Services when calling `google.accounts.id.initialize` (or via `data-nonce` on `g_id_onload`) before prompting the user.
- Echo the same nonce back to `/auth/google` as `nonce_token`. Requests without a matching nonce fail with `auth.login.nonce_mismatch`.
- Google Identity Services may hash the nonce inside the ID token (`base64url(sha256(nonce_token))`). TAuth accepts hashed or raw forms.
- Fetch a fresh nonce for every sign-in attempt. Nonces are invalidated once consumed and cannot be reused.
- Send the opaque token from `/auth/nonce` as `nonce_token`. A stored token digest cannot replace that token.
- Persistent stores admit one consumer through a conditional mutation. The mutation checks the tenant, token, and expiry before credential issuance.
- Account challenge consumption also checks the challenge kind and unused state. Credential changes and challenge consumption commit in one transaction.
- Tokens expire at their recorded expiry time. Concurrent losers receive no session cookies.
- The default helper (`tauth.js`) already implements these invariants; custom UIs should mirror the same flow when wiring auth state.

For Apple, custom UIs do not fetch or manage a nonce themselves. Use `getAppleLoginUrl()` to render a tenant-aware link or call `startAppleLogin()` from a click handler. TAuth creates and validates the nonce/state pair around the Apple redirect.

### 3.8 OAuth resource authorization

1. The client reads issuer metadata and creates a PKCE `S256` challenge.
2. The authorization route requires one exact resource indicator and resolves it to one tenant policy.
3. The registry resolves an explicit client or retrieves one strict HTTPS Client ID Metadata Document. It then validates the exact redirect URI and requested scopes.
4. TAuth stores a short-lived pending request under an opaque handle. The browser uses only issuer-owned login and consent routes.
5. The normal tenant session supplies the stable user subject. A new exact client, resource, and scope set requires approval. An active exact consent grant skips repeat consent.
6. TAuth stores only an authorization-code digest. Code redemption atomically verifies the client, redirect URI, resource, expiry, and PKCE verifier before consumption.
7. The token route returns an ES256 resource-bound access token and an opaque rotating refresh token. The access-token audience is the exact requested resource.
8. Refresh reuse revokes every member of the refresh-token family and the consent grant. Explicit revocation has the same family and consent result. Issued access tokens expire after the configured short lifetime.

Authorization completion removes the pending request and stores the authorization code and any new consent in one atomic operation. A storage failure leaves the unexpired request available for retry.

OAuth access and refresh tokens do not enter the TAuth session cookies, browser
storage, page content, or issuer redirects. The required authorization code is
returned only to the exact validated client callback. Provider tokens remain
outside this authorization-server contract.

## 4. Components

### 4.1 `cmd/server`

- Cobra CLI with service YAML and database-backed tenant configuration.
- Wires logging (zap), Gin middleware, CORS, routes, and graceful shutdown.
- Selects refresh token store:
  - A persistent database is required. Missing database configuration prevents startup.
  - Persistent (`authkit.NewDatabaseRefreshTokenStore`) when pointing at Postgres (`postgres://`) or SQLite (`sqlite://`), using GORM.
- Attaches `authkit.RequireSession` to protected route groups (see `/api` group in `cmd/server/main.go`).

### 4.2 `internal/authkit`

- `ServerConfig`: cookie + session settings.
- `MountAuthRoutesWithPassword` installs `/auth/*` handlers with password credentials and their account store.
- `MountAuthRoutes` requires an explicit `AccountManagementStore` for provider routes without password credentials.
  Use the same database store for account records and user profiles.
- JWT helpers: signing, validation, claims modeling.
- Refresh token stores:
  - Memory implementation for tests/dev.
  - GORM-backed implementation (`DatabaseRefreshTokenStore`) that performs migrations and issues hashed refresh tokens.
- `RequireSession`: Gin middleware backed by the shared session validator; confirms issuer and injects `JwtCustomClaims` into the request context (`auth_claims`).
- Shared helpers (`refresh_token_helpers.go`) generate token IDs and opaque values consistently across store implementations.

### 4.3 `internal/web`

- `NewInMemoryUsers`: local application profile store keyed by tenant and canonical account ID. One mutex protects map access. Returned role slices are caller-owned copies.
- `PermissiveCORS`: development-only CORS middleware.
- `HandleHealth`: returns backend readiness at `/healthz` without tenant resolution.
- `HandleWhoAmI`: returns profile data for `/api/me`.

### 4.4 `web/tauth.js`

- Is published by the FWD-managed GitHub Pages resource only at `https://tauth.mprlab.com/tauth.js`; the API binary neither embeds nor serves it.
- Tracks client auth state as `unknown`, `anonymous`, `restoring`, `authenticated`, or `error`.
- Defaults `initAuthClient` to `bootstrapMode: "restore-if-hinted"` so a fresh anonymous page load reports `onUnauthenticated()` without calling protected endpoints. Successful login, profile restore, and refresh set a non-secret local restore hint keyed by `baseUrl` and tenant id.
- Restores hinted sessions by calling `/auth/session`, which returns profile JSON for valid or refresh-restored cookies and `204 No Content` for anonymous or expired browsers without emitting expected 401s.
- Preserves `bootstrapMode: "eager"` for legacy probe-first integrations and `bootstrapMode: "passive"` for public surfaces that should never restore on load.
- Keeps `apiFetch` refresh-on-401 behavior for protected application requests, then retries the original request once on refresh success.
- Exposes `getAppleLoginUrl()` and `startAppleLogin()` for tenants that enable Sign in with Apple. These helpers navigate to `/auth/apple/start` and append the configured tenant id when shared-origin setups need explicit tenant selection.
- Exposes `exchangePasswordCredential({ email, password })` for tenants that enable the password provider; the helper posts to `/auth/password/login`, applies the authenticated profile, and leaves the raw password out of client state.
- Exposes account-management helpers for `signupPasswordCredential`, `verifyPasswordEmail`, `startPasswordReset`, `completePasswordReset`, `changePassword`, `startPasswordLink`, `verifyPasswordLink`, `linkGoogleCredential`, `unlinkAccountIdentity`, and `disableAccount`. These helpers use cookie credentials, tenant override headers, and local variables only; they do not persist raw passwords or challenge tokens in client state. `changePassword`, `unlinkAccountIdentity`, and `disableAccount` send the displayed user ID in `X-TAuth-Expected-User`.
- Provides hooks for UI callbacks (`onAuthenticated`, `onUnauthenticated`, `onAuthError`) plus `getCurrentUser()` and `getAuthState()`.
- Accepts an optional `tenantId` when calling `initAuthClient`; when present the helper attaches `X-TAuth-Tenant` to `/auth/session`, `/me`, `/auth/*`, and logout requests so multiple tenants can share an origin in development. When you omit `tenantId`, the helper relies on the browser `Origin` header for tenant resolution and does not send overrides.

### 4.5 Interfaces and extension points

- `UserStore` updates profiles by tenant and internal account ID and reads them by tenant and public user ID.
- `RefreshTokenStore` issues refresh tokens. Rotation consumes the parent and creates at most one successor. A repeated rotation inside the 10-second overlap returns `ErrRefreshTokenOverlap` and creates no token. Other reuse revokes the family. `Revoke` ends the whole family.
- `PasswordCredentialStore` stores password hashes separately from refresh tokens and returns profiles for the shared session finalizer.
- `AccountManagementStore` owns the public user ID, internal account ID, provider bindings, challenges, and account lifecycle. Account disablement uses separate begin and complete operations so it can resume after a revocation failure.

HTTP handlers and middleware pass the HTTP request context to account storage so it honors request cancellation. The exact interfaces are in [the authkit store contracts](internal/authkit/stores.go).

Downstream services can read `auth_claims` and rely on `JwtCustomClaims` to authorize application operations.

### 4.6 `pkg/sessionvalidator`

- Reusable library for downstream Go services to validate the `app_session` cookie.
- Smart constructor enforces signing key and issuer configuration, with optional cookie name overrides.
- Provides `ValidateToken`, `ValidateRequest`, and a Gin middleware adapter to populate typed `Claims`.
- Shares the same claim shape (`user_id`, `user_email`, `display`, `avatar_url`, `roles`, `expires`) used by the server.
- Reads the session key and cookie name from the consuming backend's secret configuration.

### 4.7 OAuth authorization components

- `internal/oauthserver` owns issuer discovery, JWKS, client and resource resolution, browser transactions, PKCE, signing, consent, authorization-code, and refresh-token behavior.
- `MemoryStore` and `DatabaseStore` implement one store contract. The database implementation uses atomic code consumption and refresh rotation for SQLite and Postgres.
- `ClientMetadataResolver` permits only HTTPS client IDs with a non-root path. It resolves public DNS addresses and dials a validated address. It disables proxy and redirect use and limits response time and size. It validates public-client metadata and bounds valid-document caching.
- `authkit.OAuthBrowserSessions` resolves and creates the same tenant session used by the existing TAuth routes. The OAuth login page shows controls for enabled Google, Apple, GitHub, and password providers. Apple also requires a callback on the login page origin, because the callback sets host session cookies.
- `pkg/oauthvalidator` is the public protected-resource library. It accepts only ES256 access tokens with `typ=at+jwt` and a known key ID. It also requires the configured issuer, audience, expiry, and scopes. It reports `ErrKeySourceUnavailable` when it cannot get the JWKS, and `ErrInvalidToken` when the token is invalid.

## 5. Configuration Surface

| Variable / Flag            | Purpose                                             | Example                                             |
| -------------------------- | --------------------------------------------------- | --------------------------------------------------- |
| `listen_addr`          | HTTP listen address                                 | `:8080`                                             |
| `database_url`         | Refresh store DSN (`postgres://` or `sqlite://`)    | `sqlite:///auth.db`                                 |
| `enable_cors`          | Enable permissive CORS (cross-origin dev only)      | `true` / `false`                                    |
| `cors_allowed_origins` | List of allowed origins when CORS is enabled (include GIS) | `["https://app.example.com","https://accounts.google.com"]` |
| `cors_allowed_origin_exceptions` | Non-tenant origins that may appear in `cors_allowed_origins` | `["https://accounts.google.com"]` |
| `enable_tenant_header_override` | Allow explicit tenant selection for shared origins and non-browser clients | `true` |
| `tenant_encryption_key` | Base64 encoding of a 32-byte encryption key | Service secret input |

Service settings load from YAML. Tenant revisions and encrypted secrets load from the owner database.
The runtime rejects tenant YAML and does not read tenant environment inputs.

Each operator supplies service settings and secret configuration.
The database owns tenant identities, origins, provider clients, cookie policy, and encrypted tenant secrets. The MPR Lab manifest names the image, retained data, public routes, and health contract.
It contains no secret values or host paths.

The complete production command is `make deploy`.
It calls the installed `fwd deploy --app-root` coordinator with the selected application Git root.
The coordinator completes missing preparation, publication, deployment, and verification for one selected version.
Internal manifest phase policies retain the identifiers `app-release`, `app-publish`, and `app-deploy`.
The manifest limits only individual requests. CI, preparation, publication, and deployment have no completion budget.

The service image contains the ordinary TAuth executable.
Completed cutover tools are removed. Their receipts remain historical evidence.
The service applies current schema migrations at startup.
Deployment retains the database and existing private server encryption key.
Existing tenant keys and client credentials remain unchanged.

`FWD_EXECUTABLE` selects an explicit installed command path.
`FWD_OPERATOR_ROOT` selects the operator inventory and private config root.
Its default is `$HOME/.config/fwd`.

FWD validates the selected `resources.yml`, captures its environment file, and manages lifecycle receipts and resource convergence.
FWD deploys TAuth as an ordinary service. It does not configure tenants or render TAuth configuration.
TAuth owns application data migrations.

The management API accepts [tenant contributions](docs/service-configuration.md#provisioning-contributions) from scoped provisioning credentials.
Persisted contribution bindings protect console edits and preserve retry revisions.

### 5.1 Tenant import source

The bounded importer accepts the following tenant source format.
Normal startup reads only committed active revisions from the database.
The importer resolves environment inputs before the transaction and preserves existing application records.

```yaml
tenants:
  - id: "demo"
    display_name: "Demo tenant"
    tenant_origins:
      - "https://demo.localhost"
      - "https://app.example.com"
    allowed_users:
      - "user@example.com"
    google_web_client_id: "demo-client.apps.googleusercontent.com"
    google_native_client_id: "demo-native.apps.googleusercontent.com"
    google_native_clients:
      - platform: "ios"
        client_id: "demo-ios.apps.googleusercontent.com"
        redirect_uris:
          - "com.demo.app://oauth2redirect/google"
          - "https://demo.example.com/oauth/google/callback"
      - platform: "android"
        client_id: "demo-android.apps.googleusercontent.com"
        redirect_uris:
          - "com.demo.app:/oauth2redirect/google"
    apple_oauth:
      enabled: true
      client_id: "com.demo.web"
      team_id: "APPLETEAMID"
      key_id: "APPLEKEYID"
      private_key: "${APPLE_PRIVATE_KEY_PEM}"
      redirect_uri: "https://auth.demo.example.com/auth/apple/callback"
    password_auth:
      enabled: true
      users:
        - email: "operator@example.com"
          display_name: "Operator"
          avatar_url: "https://demo.example.com/operator.png"
          password_hash: "$2a$10$..."
    account_management:
      enabled: true
      password_signup:
        enabled: true
      email_verification_ttl: "30m"
      email_delivery:
        api_key: "${PINGUIN_TENANT_API_KEY}"
        email_verification_url: "https://app.example.com/verify-email"
        password_reset_url: "https://app.example.com/reset-password"
        password_link_url: "https://app.example.com/link-password"
      password_reset_ttl: "15m"
    jwt_signing_key: "demo-signing-key"
    cookie_domain: "demo.example.com"
    session_cookie_name: "app_session_demo"
    refresh_cookie_name: "app_refresh_demo"
    session_ttl: "30m"
    refresh_ttl: "720h"
    nonce_ttl: "10m"
    allow_insecure_http: true
```

Validation rules baked into the loader:

- IDs use lowercase letters/digits/underscores/hyphens; duplicates are rejected.
- `display_name` is required so operators can identify tenants in logs.
- Origins are normalized to lowercase and deduplicated within each tenant definition. Entries must be full origins (scheme + host + optional port). When multiple tenants share the same origin, the runtime requires `X-TAuth-Tenant` to be enabled so requests can declare their tenant explicitly.
- `allowed_users` is optional; when provided, only the listed email addresses may authenticate for the tenant (an empty list denies all logins).
- Behavior: `allowed_users` absent → allow all; present empty → deny all; present with entries → allow only listed emails. The same rule applies to [existing access](docs/service-configuration.md#existing-access-and-allowed_users).
- `google_web_client_id` must be present for every tenant. `google_native_client_id` configures the desktop audience; `google_native_clients` configures platform-specific acquisition. Android requires the server/Web audience and rejects redirect URIs; iOS/desktop use authorization code with PKCE and their configured redirects. These fields enable native installed-app login via `GET /auth/google/native/config` and `POST /auth/google/native`; every configured native client ID must be unique across tenants.
- `apple_oauth.enabled` gates the browser Apple endpoints. Optional `native_client_ids` gate native Apple sign-in on iOS. Optional `android_redirect_uris` gate Apple sign-in for Android apps. Each address uses a private-use scheme that contains a period.
- Native Apple IDs must be nonempty and unique. A native Apple ID must also be unique across tenants.
- Enabled Apple providers require a Services ID, Team ID, Key ID, PKCS8 ECDSA private key, and HTTPS callback URI.
- Optional endpoint overrides support local provider tests. These overrides must be absolute HTTP(S) URLs. Production overrides must use HTTPS.
- `password_auth.enabled` gates `/auth/password/login`. Each configured user requires a normalized email and a supported password hash. The optional `password_auth.policy` governs new password choices.
- `account_management.enabled` gates account operations. Persistent identity does not depend on this setting.
  Public signup also requires `password_signup.enabled`.
- Production account management requires complete `email_delivery` settings. The service configuration owns the Pingwin address and deadlines. The tenant's Pingwin API key selects one notification tenant and its SMTP relay.
- Account management requires email delivery. Pingwin messages carry single-use challenge URLs whose tokens are in URL fragments. HTTP responses contain no challenge tokens. Tests use an injected email sender.
- Each tenant requires a `jwt_signing_key`. The server rejects a missing key.
- Cookie names are mandatory. Use a different name for each tenant that shares a cookie domain.
- `nonce_ttl` defaults to `5m` when omitted; `allow_insecure_http` defaults to `false`.
- String fields expand environment variables (`$VAR` / `${VAR}`) during bounded tenant import. Unset variables resolve to empty strings and use the same validation rules as blank values. Argon2id and bcrypt hashes can be supplied as literal text.

Tenant resolution & runtime:

- The reserved console tenant is required at startup. The application tenant collection can be empty.
- `internal/tenants.NewResolver` consumes the validated config and maps HTTP requests to tenants. Origins are matched case-insensitively, and unknown origins are rejected with a 404 response before hitting auth routes. When multiple tenants intentionally share the same origin, enable the header override and send `X-TAuth-Tenant` to disambiguate.
- Non-browser clients and shared-origin callers use the `X-TAuth-Tenant` override. The override accepts tenant IDs or frontend origins. Disable it only when every request uses one unique browser `Origin`.
- `internal/tenants.TenantMiddleware` injects the resolved tenant into `gin.Context` so auth routes and stores can look up per-tenant keys (`tenants.TenantFromContext`) without touching global state.
- Runtime tenant configuration comes from the database. Use `enable_tenant_header_override: true` for explicit tenant selection.
- Native clients without a browser `Origin` header must send `X-TAuth-Tenant`. Google mobile clients use `platform` to select iOS or Android audiences. Without `platform`, `/auth/google/native` accepts any configured native Google audience for the tenant. Native Apple login accepts only the resolved tenant's `native_client_ids` audiences.
- Apple start requests can include `tenant_id` when the initiating page configured a tenant explicitly. Apple callbacks do not rely on `Origin`; the signed state token identifies the tenant after the provider redirect.
- Front-ends pass `tenantId` to `initAuthClient` when they need to pin a tenant explicitly; the helper automatically sets the `X-TAuth-Tenant` header on its own `/auth/session`, `/me`, `/auth/*`, and logout requests to line up with the override flow above while leaving product APIs untouched. When no tenant ID is supplied, the helper relies on the request `Origin` header instead of sending overrides.
- All per-tenant server configs live inside `authkit.TenantRegistry`, which backs `MountAuthRoutes` and `RequireSession` so cookies, TTLs, and SameSite/AllowInsecure decisions reflect the resolved tenant.
- Refresh token stores, nonce pools, and in-memory user stores are keyed by tenant ID, and JWT sessions embed a `tenant_id` claim that `RequireSession` verifies against the resolved tenant to prevent cross-tenant cookie replay. Front-end clients normally rely on origins, but when multiple tenants share the same origin (local dev boxes, automation rigs) you can enable the header override and pass `tenantId` to `initAuthClient`. The helper adds `X-TAuth-Tenant` to `/auth/session`, `/me`, `/auth/*`, and logout requests without touching product APIs so you can switch tenants without DNS changes.

## 6. Persistence Model

GORM manages the persisted models and applies the current schema at startup.
`refresh_tokens` stores a SHA-256 digest of the opaque refresh token and the previous token ID. Each rotation links the successor to its consumed parent. `rotated_at_unix` records a rotation, and `revoked_at_unix` records a revocation. Only a rotated, unrevoked token can overlap its successor. Releases before this column recorded both events as a revocation, so tokens that they rotated stay revoked. See [the refresh store model](internal/authkit/database_refresh_store.go).

`password_credentials` keys password hashes and their account associations by tenant and normalized email. TAuth writes salted Argon2id hashes and verifies both Argon2id and stored bcrypt hashes. Recovery of a database with Argon2id credentials requires a runtime that supports their encoding. `accounts` owns the account state and explicit display-name override. `account_identities` binds each verified provider subject to its tenant account. See [the user store models](internal/authkit/database_user_store.go).

Account state and identity links use persistent tables in either account-management state.
`accounts.account_id` is an internal opaque 128-bit base64url value.
`accounts.user_id` is the immutable public subject, unique within its tenant.
New accounts receive opaque public subjects. See [stable application user IDs](docs/application-subjects.md).

`account_challenges` stores token digests. Consumption checks tenant, challenge kind, expiry, and unused state in the conditional update that sets `consumed_at_unix`.

OAuth persistence uses four additional tables:

- `oauth_authorization_requests` stores the short-lived validated browser transaction under a request digest.
- `oauth_authorization_codes` stores a code digest and its immutable client, user, redirect, resource, scope, consent, PKCE, and expiry bindings.
- `oauth_consents` stores one time-bounded exact user approval and its revocation time.
- `oauth_refresh_tokens` stores only a token digest, family ID, minimum grant metadata, absolute expiry, and active, rotated, or revoked state.

OAuth completion removes the pending request, stores new consent, and stores the authorization code in one atomic operation.
The database adapter uses one transaction. The memory adapter holds one lock until all changes are completed.
If storage fails, the pending request remains available until it expires, and partial consent or code writes do not remain.
The server checks required provider identities before this operation.

The same completion contract applies when the user has existing consent.
A successful completion consumes the request once. A repeated submission cannot issue another authorization code.

`DatabaseRefreshTokenStore` and `DatabaseUserStore` select the GORM dialector from the database URL.
They use `postgres` or the CGO-free `github.com/glebarez/sqlite` and include operation context in errors.
The user store creates the current schema for a fresh database.
SQLite accepts absolute paths such as `sqlite:///data/tauth.db` and memory URLs such as `sqlite://file::memory:?cache=shared`.
It rejects host-prefixed forms such as `sqlite://file:/data/tauth.db`.
Shared helpers keep token ID and hash derivation consistent across stores.

Transient state has atomic tenant and global admission limits. Creation and access remove expired records.
OAuth capacity responses use HTTP 429 with `temporarily_unavailable` and `Retry-After`. Rejected operations preserve valid requests and tokens.
Startup completes a persistent cleanup sweep before password seeding and traffic admission.
A service worker repeats the sweep every 30 seconds, reports failures, and cancels and joins during shutdown.
Account cleanup reads at most 250 accounts per batch and uses bulk deletion.

| State | Tenant limit | Global limit | Retention |
| --- | --- | --- | --- |
| Pending password signups | 1,000 | 10,000 | Remove abandoned pending accounts and unmanaged unverified credentials after verification expiry |
| Account challenges | 1,000 | 10,000 | Remove expired or consumed challenges after pending account cleanup |
| Nonces | 1,000 | 10,000 | Remove expired or consumed tokens |
| GitHub transactions | 1,000 | 4,096 | Remove expired or claimed transactions |
| OAuth requests and authorization codes, each | 1,000 | 10,000 | Remove expired or consumed records |
| Application refresh rows | 100,000 | 1,000,000 | Keep the complete family until every member expires |
| OAuth refresh rows | 100,000 | 1,000,000 | Keep unexpired replay evidence |

Expired or revoked OAuth consents remain while an unexpired code or refresh grant refers to them.
Active accounts, managed credentials, and current grants survive cleanup. Erasure receipts retain their existing retention period.
Quota rejection preserves pending requests, redeemable codes, and active refresh tokens. Code redemption and initial OAuth refresh issuance share one transaction.
Signup request budgets apply before password hashing. Account, source, and global limits are 1, 10, and 1,000 attempts per minute.

## 7. Security Considerations

Authentication and OAuth routes accept direct TLS. Forwarded HTTPS requires one exact `X-Forwarded-Proto: https` value from a trusted connection peer.
The transport policy matches the peer in `RemoteAddr` against a configured CIDR or the addresses resolved from a configured proxy hostname for that request.
The deployment manifest configures the managed service to trust the `caddy` Docker DNS name. See [HTTPS and proxy trust](docs/deployment.md#https-and-proxy-trust).
The transport guard runs before credential parsing, state mutation, recovery admission, and cookie emission.
Health and public discovery remain available. Explicit local HTTP uses the configured tenant or loopback OAuth exception.

- Always run behind HTTPS in production; set a tenant’s `allow_insecure_http` to `true` only for local development.
- Access cookies are short-lived; refresh cookies survive longer but are `HttpOnly` and scoped to `/auth`.
- Validate provider tokens strictly: issuer, audience, expiry, signature, and nonce where applicable.
- Rate limit all login, signup, password reset, refresh, and Apple callback endpoints. Monitor failures through zap logs.
- Require nonce tokens from `/auth/nonce` for every Google Sign-In exchange and signed state-backed nonces for every Apple redirect exchange; treat missing or mismatched nonces as unauthorized.
- Store password hashes and hashed one-time challenge tokens. Raw passwords and raw challenge tokens remain at HTTP/delivery edges.
- Rotate each tenant's `jwt_signing_key` using standard secrets management practices.
- Only hashed refresh tokens are stored—never persist the raw opaque value.
- Load browser code only from `https://tauth.mprlab.com/tauth.js` and avoid inline scripts to keep CSP-friendly deployments.
- Keep OAuth P-256 signing keys separate from tenant session keys. Publish only public coordinates in JWKS. Add the new key before activation and retain the prior key until its access tokens expire.
- Require PKCE `S256`, one resource indicator, one exact redirect URI, and configured scopes for every authorization-code flow.
- Require the exact issuer `Origin` header for login and consent POST requests. Do not emit CORS headers at the authorization endpoint.
- Keep access-token lifetimes short. Protected resources validate issuer, ES256 signature, audience, expiry, client, tenant, and required scopes with `pkg/oauthvalidator`.
- Treat Client ID Metadata retrieval as untrusted network input. Keep its HTTPS, public-address, no-redirect, response-size, timeout, media-type, document, and cache limits enabled.

## 8. Local Development Modes

### 8.1 Same Origin (recommended)

- Serve UI and API from the same host; keep `enable_cors` set to `false`.
- Cookies remain `SameSite=Strict`.

### 8.2 Split Origin (local labs)

- UI: `http://localhost:5173`, API: `http://localhost:8080`.
- Set `enable_cors: true` and mark the tenant’s `allow_insecure_http` as `true`.
- Browser will require HTTPS + `SameSite=None` in production for cross-origin cookies.

## 9. CLI and Server Lifecycle

- Cobra command `tauth` reads service YAML and active database revisions.
- `console-bootstrap` installs encrypted console configuration. On a new database, it first applies the schema migrations.
- Service startup applies the pending gormigrate schema migrations and the schema check in one transaction before it opens the six stores. The other commands compare the migration history and the schema and change no schema; see [the database schema](docs/deployment.md#database-schema).
- `tauth preflight --config=...` validates configuration and emits a versioned, redacted effective-config report (with dependency readiness) for external validators before launch, built on the shared `github.com/tyemirov/utils/preflight` builder.
- `tauth doctor <config-paths...>` validates one or more TAuth configurations and reports issues:
  - `--cross-validate`: Check for conflicts across multiple configs (shared origins, signing keys, cookie names).
  - `--check-database`: Verify database connectivity for configured database URLs.
  - `--json`: Output results as JSON for CI/CD pipelines.
- Graceful shutdown listens for `SIGINT`/`SIGTERM`, allowing 10s for in-flight requests.
- zap middleware logs method, path, status, IP, and latency for each request.
- Integration tests use the exported CLI wiring to spin up in-memory servers (`go test ./...`).

## 10. Dependency Highlights

- **Web framework**: `github.com/gin-gonic/gin` for routing/middleware.
- **Configuration**: `spf13/viper` + `spf13/cobra` for flags and environment merging.
- **Google verification**: `google.golang.org/api/idtoken`.
- **JWT**: `github.com/golang-jwt/jwt/v5` with HS256 signatures.
- **Persistence**: `gorm.io/gorm` with `gorm.io/driver/postgres` and the CGO-free `github.com/glebarez/sqlite`.
- **Logging**: `go.uber.org/zap` (production configuration).
- **Testing**: standard library `httptest` plus the memory refresh store for fast integration coverage.

## 11. Troubleshooting Playbook

- **204 on `/auth/session`** – No current or refresh-restorable browser session; prompt the user to sign in.
- **401 on `/me` but refresh succeeds** – Access cookie expired on a protected profile route; the client will refresh on the next protected API retry.
- **401 on `/auth/refresh`** – Refresh cookie missing/expired/revoked; prompt user to sign in again.
- **Cookies missing** – Verify the tenant’s `cookie_domain`, HTTPS usage, and CORS settings.
- **Google token rejection** – Confirm OAuth client type (Web) and that `aud` matches configured client ID.
- **Password login returns `password_auth_not_configured`** – Enable `password_auth.enabled` for the resolved tenant.
- **Password login returns `invalid_credentials`** – TAuth returns the same response for unknown users and incorrect passwords.
- **Signup returns `password_signup_not_configured`** – Enable both `account_management.enabled` and `account_management.password_signup.enabled`.
- **Password login returns `account_not_active`** – Complete email verification before password login on a newly created account.
- **Unlink returns `last_identity`** – Link another login method before removing the current account's only identity.

## 12. Versioning Contract

The following surface area is considered stable across releases:

- Native identity endpoints: `/auth/google/native/config`, `/auth/google/native`, `/auth/apple/native/config`, `/auth/apple/native`, and `/auth/apple/native/sessions`.
- Other identity endpoints: `/auth/nonce`, `/auth/google`, and the password login, signup, verification, and reset endpoints.
- Account and session endpoints: `/auth/account/password/change`, `/auth/account/password/link/start`, `/auth/account/password/link/verify`, `/auth/account/google/link`, `/auth/account/unlink`, `/auth/account/disable`, `/auth/session`, `/auth/refresh`, `/auth/logout`, and `/me`.
- OAuth endpoints: `/.well-known/oauth-authorization-server` and every exact configured OAuth endpoint.
- Cookie names: `app_session`, `app_refresh`.
- JSON payload fields returned to the client (`user_id`, `user_email`, `display`, `avatar_url`, `roles`, `expires`, and `state` for account-management profile responses).

Update the embedded client and bump the service version together when changing these contracts.

## GitHub login transactions

`authkit.GitHubLogin` owns session login, account linking, and OAuth login continuation.
`GitHubProvider` uses fixed GitHub.com endpoints. Tests inject a local HTTP protocol server.
The adapter limits response bodies to 64 KiB and provider operations to ten seconds.
It exchanges each code once. An ambiguous exchange requires a new login transaction.

Each transaction contains a tenant ID, provider client ID, configured callback, operation, destination, creation time, and expiry.
It also contains the server-side PKCE verifier and a digest of the browser cookie.
State is opaque. The cookie is host-only, Secure, HttpOnly, and SameSite=Lax.
Separate cookies permit simultaneous transactions without replacement of another browser binding.

The transaction lifetime is five minutes. The memory store permits at most 4096 outstanding transactions.
The database store uses `github_login_transactions` in the configured SQLite or PostgreSQL database.
The callback requires one `iss` value equal to `https://github.com/login/oauth`.
It rejects missing, empty, duplicate, or different issuer values before it claims the transaction.
The callback atomically removes the transaction before the token exchange.
A foreign browser cannot claim it. A claimed transaction cannot be replayed after failure or process restart.
An unclaimed database transaction remains available after restart until its expiry.

The callback resolves its tenant from the claimed transaction. It requires no callback Origin header.
It checks the current provider configuration, approved destination, account state, and pending OAuth request.
Session login and linking use the existing user and account stores.
The immutable provider tuple is tenant, `github`, and decimal GitHub user ID.
Profile fields can change without changing this tuple or an existing opaque account subject.

OAuth continuation keeps the original authorization request in the OAuth store.
GitHub PKCE and resource-client PKCE use separate verifiers and challenges.
The OAuth server owns metadata, client policy, consent, signing, and refresh.
Resource scopes select identity disclosure through `identity_providers`.
The identity claims come from current stored bindings at code exchange and refresh.

The access logger records paths without queries. Callback query values and credential headers are also removed before outer recovery logging.
Provider tokens, codes, verifiers, secrets, and response bodies are absent from application diagnostics.

The OAuth callback returns a completion document on the TAuth origin before navigation to consent.
The browser starts this navigation after the document loads. Session cookies keep their configured SameSite attributes.
The consent form policy lists the issuer origin and the validated client return origin.

Pending requests, consent keys, authorization codes, and refresh tokens record a disclosure policy digest.
The digest identifies the approved mapping from requested scopes to identity providers.
A changed mapping invalidates old pending requests and prevents token issuance under old grants.
A new authorization request requires consent for the new mapping.

The OAuth v2 schema adds an empty policy to existing rows. An empty policy does not authorize identity disclosure.
Existing grants without a recorded disclosure policy require new consent before GitHub identity disclosure.

## Owner management and runtime revisions

The control database stores owner bindings, Apps, application tenants, encrypted configuration revisions, origin proofs, and audit events.
Each owner account owns Apps. Each application tenant belongs to one App with the same owner.
The reserved console tenant supplies the authentication authority for management resources.
Google, Apple, and email/password can authenticate an owner. Explicit identity links preserve the console’s stable public subject. The account directory compares the verified email of a linked Google identity with the current administrator allowlist.
Each session-key export requires a fresh linked method and consumes a challenge bound to the owner, tenant, active revision, and operation.
Every tenant query includes the current owner account ID.
Management writes require Origin, CSRF, retry identity, and revision preconditions as defined in `docs/openapi.yaml`.

Activation builds a complete candidate runtime before the database transaction commits.
The service publishes the committed snapshot before it returns success.
Each request retains one immutable snapshot. Retired snapshots release email clients after their last request.
A failed candidate leaves the previous active revision in use. Restart restores the committed database revision.
Suspension removes the tenant from the runtime, drains retired requests, and revokes refresh credentials and OAuth grants.
Offline access tokens remain valid until expiry.
The current runtime supports one service instance. See `docs/tenant-console-operations.md` for recovery and retry steps.


## Tenant workspace

GitHub Pages serves the static owner workspace at `/app/` with the documentation and canonical browser helper.
The runtime public file selects the separate API origin.
The public console bootstrap endpoint supplies the reserved tenant and Google client ID.
The workspace rejects a console origin that differs from the page origin.
MPR-UI supplies account controls, the header, footer, and theme controls.

The management client validates response payloads and owns request headers, cursor traversal, and revision preconditions.
The workspace selects an App and then one of its tenants.
It cancels requests when the account, App, or tenant changes.
An operation epoch rejects late responses, including a response already received before request cancellation.
The URL fragment stores App, tenant, and section selection for Pages reloads.

Configuration edits that pass validation persist automatically and keep fields the owner did not change.
The workspace reads the stored configuration revision before each write.
It retries temporary failures and revision conflicts automatically and keeps newer edits.
The workspace updates data on a timer, when the network connection returns, and when the page becomes visible.

Browser acceptance uses the shipped UI, a real TLS service, and a persistent test database.
Google token validation and DNS publication are controlled external boundaries in that lane.

## Customer cookie integration

The Integration resource reads the selected active revision and emits public browser settings and backend input names.
The customer API proxies six exact authentication routes and validates its own protected routes through `pkg/sessionvalidator`.
The proxy binds the tenant, preserves the browser Origin, and creates host-only cookies at the customer API hostname.
The protected handler compares the validated tenant claim with its configured tenant ID.
The frontend and customer API share a cookie site. The TAuth service has a separate origin.

A key export requires a fresh Google transaction bound to the owner, tenant, revision, and operation.
Only the first export response contains the key. Receipts and audit events contain metadata only.
The browser export state has a separate cancellation controller and clears on tenant or account transitions.

Setup checks use fixed HTTPS paths on the verified active API destination.
DNS validation and address pinning prevent requests to private destinations and prevent DNS rebinding between resolution and connection.
The nonce probe runs outside the management database transaction because the authentication service must write its nonce record.
The service serializes management changes while it probes, then stores bounded evidence against the checked revision.
The [operations guide](docs/tenant-console-operations.md) defines failure handling, key replacement, and production qualification.
