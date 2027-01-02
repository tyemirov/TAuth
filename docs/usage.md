# TAuth Usage Guide

This guide defines browser, native, and OAuth client integration with TAuth.
Use the [configuration reference](service-configuration.md) for fields and diagnostics.
Use the [deployment guide](deployment.md) for startup, transport, and storage.
The [architecture](../ARCHITECTURE.md) describes internal components.
The [repository policy](../.mprlab/POLICY.md) defines development requirements.

---

## 1. What TAuth provides

TAuth sits between identity providers and your product UI:

- Verifies Google ID tokens issued by Google OAuth Web clients and optional Desktop/installed-app clients.
- Completes Google, Apple, and GitHub authorization-code redirects and validates provider identities.
- Verifies tenant-managed email/password credentials when `password_auth.enabled` is configured.
- Manages first-party accounts when `account_management.enabled` is configured, including signup, email verification, reset, password change, provider linking, unlinking, and disablement.
- Mints short‑lived access cookies and long‑lived refresh cookies.
- Rotates refresh tokens on every refresh call and revokes them on logout.
- Issues HttpOnly session cookies. GitHub Pages publishes the helper at `https://tauth.mprlab.com/tauth.js`.
- Optionally acts as an OAuth 2.1 authorization server for declared first-party protected resources.
- Permits display-name changes and durable account erasure through the [account lifecycle API](account-lifecycle.md).
- Stores encrypted Apple refresh grants for revocation. GitHub identity retrieval does not retain provider tokens.

Application data and resource permissions remain application responsibilities.
Google and Apple API authorization, MFA, passkeys, and organization membership are outside the current TAuth contract.
Cross-tenant shared identity and single sign-on remain under investigation in P001.

Cookie scope and browser site rules control which application requests can carry a session.
The [customer API example](../examples/tenant-app/README.md) uses host-only cookies on the customer API.
TAuth session credentials remain in HttpOnly cookies.
Google credentials pass through the login callback.
The helper stores only non-secret restore hints in `localStorage`.

---

## 2. Running the service

### 2.1 Binary layout

The service source is `cmd/server`.
The [local stack](deployment.md#local-development) builds the service through Docker.
The binary accepts `--config=/path/to/service.yaml` or `TAUTH_CONFIG_FILE` for service-file selection.
Active tenant revisions come from the bootstrapped database.

### 2.2 Core configuration

Use the [service and tenant reference](service-configuration.md) for YAML fields, provider settings, tenant resolution, and diagnostics.

### 2.3 Hosted deployment

Use the [deployment guide](deployment.md#production-lifecycle) for the production lifecycle and standalone startup.
The database URL and retained server encryption key are required.
The local console starts with Google. Operators can add Apple or email and password to the reserved console. [Console owner sign-in setup](tenant-console-operations.md#console-owner-sign-in)

### 2.4 Local Docker Compose

Run `make up` from the repository root.
Open `https://localhost:8081/app/` for the console.
The API uses `https://localhost:8082`.
Run `make down` to stop the stack and retain its data.
The [local guide](deployment.md#local-development) defines keys, client selection, and software checks.

### 2.5 Preflight validation (pre-start)

Use the preflight command to validate configuration and emit a redacted effective-config report before you launch the service:

```bash
tauth preflight --config=config.yaml
```

The report includes effective server settings, tenant cookie names and TTLs, derived SameSite modes, and JWT signing key fingerprints. It also includes OAuth endpoints, policy, public key fingerprints, resources, and clients. It never emits a private key. Redacted reports still emit `tenant_origin_hashes` and signing-key fingerprints so external validators can compare inputs without exposing them. To include the raw `tenant_origins` list, pass `--include-origins`.

The JSON payload is versioned and shaped as:
- `schema_version`, `service` metadata
- `effective_config` (server + tenant settings)
- `dependencies` (preflight checks with readiness status)

The preflight builder is generalized under `github.com/tyemirov/utils/preflight` with a Viper-based adapter (`github.com/tyemirov/utils/preflight/viperconfig`) for services that load YAML configs and bind env vars through Viper.

### 2.6 MPR Lab lifecycle

Use the [production lifecycle](deployment.md#production-lifecycle) for release, publication, and deployment.
Run `make deploy` for the complete pipeline.
The installed FWD runtime reads the selected manifest and owns those operations.
Tenant configuration goes through the authenticated management API.

---

## 3. Sessions and cookies

TAuth works with two cookies:

- `app_session` – short‑lived JWT access token.
  - `HttpOnly`, `Secure`, `SameSite` (strict by default).
  - Sent with all requests under the configured cookie domain.
- `app_refresh` – opaque refresh token.
  - `HttpOnly`, `Secure`, `Path=/auth`.
  - Rotated on `/auth/refresh` and revoked on `/auth/logout`. The previous token stays usable for 10 seconds to renew `app_session`.

Your product should:

- Use `app_session` to protect routes (for example via `pkg/sessionvalidator` in other Go services).
- Never store tokens in JavaScript; rely on these cookies.
- Call `/auth/refresh` when API calls return `401` to keep sessions alive.

---

## 4. Recommended integration: `tauth.js`

The simplest way to use TAuth from the browser is through the helper served only at `https://tauth.mprlab.com/tauth.js`. It exports these globals:

- `initAuthClient(options)` – initializes client auth state and restores prior sessions when appropriate.
- `apiFetch(url, init)` – wrapper around `fetch` that automatically refreshes sessions on `401`.
- `getCurrentUser()` – returns the current profile object or `null`.
- `getAuthState()` – returns `unknown`, `anonymous`, `restoring`, `authenticated`, or `error`.
- `getAuthEndpoints()` – returns the resolved URL map for `/me` and `/auth/*`.
- `requestNonce()` – fetches a one-time nonce for Google Identity Services.
- `exchangeGoogleCredential({ credential, nonceToken })` – exchanges the Google credential for cookies and updates the profile.
- `getAppleLoginUrl()` – returns the tenant-aware `/auth/apple/start` URL for a Sign in with Apple button or link, including the current page as `return_to` when `window.location` is available.
- `startAppleLogin()` – records a non-secret restore hint, navigates the browser to the Apple login start URL, and returns that URL for instrumentation.
The default tenant policy accepts any nonempty password exactly as entered.
Tenant owners can opt into a minimum length or a required character mix for new passwords.
Signup, invitation acceptance, reset, password change, and password link return HTTP 422 with `password_policy_violation` when the new password conflicts with the active tenant policy.
JSON and OAuth login share progressive delays and request budgets.
A delayed login returns HTTP 429 with the remaining `Retry-After` seconds, rounded up.
See the [password policy](authentication-limits.md) for the schedule and limits.

- `exchangePasswordCredential({ email, password })` – exchanges a tenant-managed password credential for cookies and updates the profile.
- `signupPasswordCredential({ email, password, displayName, avatarUrl })` – starts account signup and returns the accepted verification challenge metadata.
- `verifyPasswordEmail({ token })` – verifies a signup challenge, mints cookies, and updates the profile.
- `startPasswordReset({ email })` – starts a reset challenge using the same accepted response shape for known and unknown emails.
- `completePasswordReset({ token, password })` – completes reset, revokes existing refresh sessions, mints cookies, and updates the profile.
- `acceptPasswordInvitation({ token, password })` – consumes an unexpired tenant invitation, creates the password account, mints cookies, and updates the profile.
- `changePassword({ currentPassword, newPassword })` – rotates the authenticated account password and refresh sessions.
- `startPasswordLink({ email, password, displayName, avatarUrl })` / `verifyPasswordLink({ token })` – add a password identity to the current account after email proof.
- `linkGoogleCredential({ credential, nonceToken })` – links a verified Google identity to the current account.
- `unlinkAccountIdentity({ provider, providerId })` – removes a login identity unless it is the last remaining method.
- `disableAccount()` – disables the current account, clears local profile state, and broadcasts logout.
- `logout()` – revokes the refresh token and clears client state.
- `setAuthTenantId(tenantId)` – sets the tenant override for subsequent requests.

For backend services written in Go, use the `pkg/sessionvalidator` package described in section 6.8 to validate `app_session` cookies.

### 4.1 Loading the helper

The published helper uses the repository source `web/tauth.js`.

On your product site, include the canonical GitHub Pages asset:

```html
<script
  src="https://tauth.mprlab.com/tauth.js"
  data-tenant-id="tenant-admin"
></script>
```

### 4.2 Initialising on page load

Call `initAuthClient` once during startup, after the script loads. The `baseUrl` option is required and must point at your TAuth API origin:

```html
<script>
  // Optional: override tenant dynamically when the page knows which tenant to use.
  setAuthTenantId("tenant-admin");
  initAuthClient({
    baseUrl: "https://auth.example.com",
    tenantId: "demo", // optional override for shared-origin dev setups
    bootstrapMode: "restore-if-hinted",
    onAuthenticated(profile) {
      renderDashboard(profile);
    },
    onUnauthenticated() {
      showSignInButton();
    },
  });
</script>
```

Behaviour:

- With the default `bootstrapMode: "restore-if-hinted"`, a first anonymous visit calls `onUnauthenticated()` without making `/me` or `/auth/refresh` requests.
- After a successful login, profile restore, or refresh, the helper writes a non-secret restore hint keyed by `baseUrl` and tenant id.
- When that hint exists, startup calls `GET /auth/session`. The endpoint returns profile JSON for valid or refresh-restored cookies and `204 No Content` for anonymous/expired browsers without browser-visible 401s.
- `bootstrapMode: "eager"` checks the session on each initialization. `bootstrapMode: "passive"` always starts anonymous and never restores on load.
- `204` from `/auth/session` clears the restore hint. `403`, `404`, network failures, and `5xx` responses call `onAuthError(error)`.
- The `profile` object matches the `/me` response (see section 6.4).

### 4.3 Calling your own APIs with `apiFetch`

Wrap all authenticated HTTP requests through `apiFetch`:

```js
async function loadProtectedData() {
  const response = await apiFetch("/api/data", { method: "GET" });
  if (!response.ok) {
    throw new Error("request_failed");
  }
  return response.json();
}
```

When a call returns `401`, `apiFetch`:

1. Sends `POST /auth/refresh` with `credentials: "include"`.
2. Retries the original request on success.
3. Broadcasts `"refreshed"` events via `BroadcastChannel` (if available), allowing multiple tabs to stay in sync.

If refresh fails, pending requests reject and callers can treat this as “logged out”.

### 4.4 Logging out

Use `logout()` to terminate the session:

```js
async function handleLogoutClick() {
  await logout();
  redirectToLanding();
}
```

The helper:

- Waits for a session read or refresh that is in progress in a tab of the same origin.
- Calls `POST /auth/logout` to revoke the refresh token.
- Clears local profile state.
- Broadcasts `"logged_out"` to other tabs.
- Invokes `onUnauthenticated()` if provided.

### 4.5 Selecting a tenant explicitly

Most deployments rely on the request `Origin` header to resolve tenants. When multiple tenants intentionally share the same origin (for example, several apps pointing at `http://localhost:8080`) or when requests omit `Origin` (non-browser clients), enable the TAuth server’s header override (`--enable_tenant_header_override`). Once enabled, the helper tags `/auth/session`, `/me`, and `/auth/*` calls only when you explicitly supply a `tenantId`. You can pin a specific tenant explicitly by passing `tenantId` to `initAuthClient`:

```js
initAuthClient({
  baseUrl: "https://auth-dev.example.com",
  tenantId: "team-blue",
  onAuthenticated: hydrateDashboard,
  onUnauthenticated: showGoogleButton,
});
```

The helper automatically attaches `X-TAuth-Tenant: team-blue` to `/auth/session`, `/me`, and `/auth/*` requests while leaving your own API traffic alone. Switch tenants by reinitialising with a different `tenantId` (or prefer separate origins when possible). The override still resolves against the configured tenant list, so unknown tenant IDs or origins are rejected. Restore hints are tenant-scoped, so one shared-origin tenant does not trigger bootstrap probes for another.

---

## 5. Google Identity Services flow

TAuth assumes a GIS **Web** client using the popup flow. A nonce protects each sign‑in exchange.

### 5.1 Configure GIS

1. Create (or reuse) a Google OAuth Web client.
2. Add all product origins (for example `https://app.example.com`) to **Authorized JavaScript origins**.
3. Load the GIS script:

   ```html
   <script src="https://accounts.google.com/gsi/client" async defer></script>
   <div id="googleSignIn"></div>
   ```

### 5.2 Nonce and credential exchange

The required sequence for custom clients is:

1. **Nonce** – `POST /auth/nonce`
   - Returns `{ "nonce": "<random>" }`.
2. **Initialize GIS** with the nonce:
   - `google.accounts.id.initialize({ client_id, nonce, ux_mode: "popup", callback })`.
3. **Show the button / popup** via GIS APIs.
4. **Exchange credential** – when GIS invokes your callback with `response.credential`:
   - Call `POST /auth/google` with JSON `{ "google_id_token": "<response.credential>", "nonce_token": "<same nonce>" }` and `credentials: "include"`.
5. TAuth:
   - Validates the ID token against the resolved tenant’s `google_web_client_id`.
   - Verifies the nonce (raw or hashed) and the issuer.
   - Issues `app_session` and `app_refresh` cookies.
   - Returns a profile JSON payload.

> You must fetch a fresh nonce for every sign‑in attempt. TAuth invalidates a nonce as soon as it is used.

The helper supplies `requestNonce()` and `exchangeGoogleCredential()`.
Your page must initialize Google Identity Services and render its button.
In the tenant console, expand **Browser and backend integration** in Configuration for a complete page for this sequence.
See the [customer example](../examples/tenant-app/README.md#prepare-the-tenant) for its proxy and backend setup.

For direct integration, use this sequence after both scripts load:

```javascript
await initAuthClient({ baseUrl: "https://auth.example.com", tenantId: "demo" });
const nonce = await requestNonce();
google.accounts.id.initialize({
  client_id: "YOUR_GOOGLE_WEB_CLIENT_ID",
  nonce,
  ux_mode: "popup",
  callback: async response => {
    await exchangeGoogleCredential({
      credential: response.credential,
      nonceToken: nonce,
    });
  },
});
google.accounts.id.renderButton(document.getElementById("googleSignIn"), {
  type: "standard",
});
```

Each subsequent login attempt requires a fresh nonce and Google initialization.
The Google popup flow requires authorized JavaScript origins, not a redirect callback URL.

For manual browser verification:

1. Open the browser network tools before login.
2. Confirm that `POST /auth/nonce` completes before the Google popup opens.
3. Complete Google sign-in.
4. Confirm that `POST /auth/google` returns HTTP 200.
5. Inspect the configured session and refresh cookie names, domain, paths, and transport attributes.
6. Request `/me` with credentials and confirm the signed-in profile.

For the customer API example, do these checks against its API origin.

### 5.3 Native installed-app Google acquisition

Read `acquisition_flow` from discovery and use the configured acquisition method. Configuration defaults to `authorization_code` on every platform. Only Android supports explicit `google_credential_manager`. Each platform has one flow across all its audiences. Both methods return a Google ID token for the same `POST /auth/google/native` exchange.

For configured `authorization_code` clients on any platform (the default when `acquisition_flow` is omitted):

1. Call `GET /auth/google/native/config` with `X-TAuth-Tenant` when the request has no browser `Origin` header. Select the configured platform with `?platform=ios`, `?platform=android`, or `?platform=desktop`.
2. Obtain a nonce from `POST /auth/nonce` with the same `X-TAuth-Tenant` header.
3. Open Google in the system browser with PKCE `S256`, `response_type=code`, `scope=openid email profile`, one configured redirect URI, and the issued `nonce`.
4. Exchange the authorization code directly with Google and extract the returned `id_token`.
5. Call `POST /auth/google/native` with `{ "google_id_token": "...", "nonce_token": "...", "platform": "ios", "redirect_uri": "..." }`.
6. Reuse the resulting `app_session` / `app_refresh` cookies on subsequent requests.

Desktop clients can use a configured callback such as `http://127.0.0.1:<port>/oauth/google/callback`.
iOS clients can use configured custom schemes or HTTPS app links.
For this Google exchange, authorization codes and Google refresh tokens stay outside TAuth.

This path validates the `id_token` against the tenant’s optional `google_native_client_id` and/or `google_native_clients` entries. If native clients are absent, `GET /auth/google/native/config` and `POST /auth/google/native` return `404` with `error: "native_google_login_not_configured"`. If a requested platform is absent, they return `404` with `error: "native_google_platform_not_configured"`. Native client IDs must be unique across tenants.

iOS Expo AuthSession recipe:

```ts
const tenantId = "promptdew";
const platform = "ios";
const configResponse = await fetch(
  `${tauthBaseUrl}/auth/google/native/config?platform=${platform}`,
  { headers: { "X-TAuth-Tenant": tenantId }, credentials: "include" },
);
const nativeConfig = await configResponse.json();
const nonceResponse = await fetch(`${tauthBaseUrl}/auth/nonce`, {
  method: "POST",
  headers: { "X-TAuth-Tenant": tenantId },
  credentials: "include",
});
if (!nonceResponse.ok) {
  throw new Error(`TAuth nonce request failed: ${nonceResponse.status}`);
}
const { nonce } = await nonceResponse.json();
const request = new AuthSession.AuthRequest({
  clientId: nativeConfig.client_id,
  scopes: nativeConfig.scopes,
  redirectUri: nativeConfig.redirect_uris[0],
  responseType: AuthSession.ResponseType.Code,
  usePKCE: true,
  extraParams: { nonce },
});
const result = await request.promptAsync({
  authorizationEndpoint: nativeConfig.authorization_endpoint,
});
```

After Google returns a code, the app exchanges that code directly with Google’s token endpoint using the PKCE verifier managed by AuthSession, extracts `id_token`, then posts it to TAuth. TAuth does not return mobile bearer tokens; keep the `Set-Cookie` values in the native cookie jar and send cookies to TAuth and downstream API hosts. Downstream services should validate `app_session` with `pkg/sessionvalidator`; cross-host cookies require a shared `cookie_domain` such as `.example.com`.

For Android clients explicitly configured with `acquisition_flow: "google_credential_manager"`, discovery with `?platform=android` returns that flow.
Obtain a fresh nonce from `POST /auth/nonce`, then use it unchanged in the Google Credential Manager button flow:

```kotlin
val option = GetSignInWithGoogleOption.Builder(nativeConfig.clientId)
    .setNonce(issuedNonce)
    .build()
val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
val result = credentialManager.getCredential(activity, request)
val idToken = GoogleIdTokenCredential.createFrom(result.credential.data).idToken
```

The discovered `client_id` is the server/Web OAuth client ID accepted as the ID-token audience. Register the Android package and signing certificate separately in the same Google project. See [Google’s Credential Manager implementation guide](https://developer.android.com/identity/sign-in/credential-manager-siwg-implementation).
Post `{ "google_id_token": idToken, "nonce_token": issuedNonce, "platform": "android" }` to TAuth and retain its session cookies in the native cookie jar. Credential Manager discovery and exchange have no redirect URI or code/PKCE step. Android authorization-code clients use their configured native audience, redirect URI, and PKCE.

TAuth requires the raw issued nonce in the Google acquisition request and the `nonce_token` field.
TAuth consumes the nonce before account or session writes.
Unknown, expired, cross-tenant, and used nonces return `401` with `error: "invalid_nonce"`.
Obtain a fresh nonce for each authorization.

### 5.4 Sign in with Apple

The Apple callback accepts cross-origin form navigation without CORS response headers.
Ordinary API routes retain the tenant CORS allowlist.

Apple login is a browser redirect flow. TAuth owns the state, nonce, Apple ES256 client-secret JWT, token exchange, and session issuance:

```yaml
apple_oauth:
  enabled: true
  client_id: "com.example.web"
  native_client_ids:
    - "com.example.app"
  android_redirect_uris:
    - "com.example.app:/apple"
  team_id: "APPLETEAMID"
  key_id: "APPLEKEYID"
  private_key: "${APPLE_PRIVATE_KEY_PEM}"
  redirect_uri: "https://auth.example.com/auth/apple/callback"
```

Create a Sign in with Apple key in Apple Developer, register the callback URL on the Services ID, and keep the private key in an environment variable or secret manager. The callback URI must point at `/auth/apple/callback` on the public TAuth origin and must be HTTPS outside local insecure mode.

Group each native App ID with the browser Services ID in Apple Developer. This provider association lets Apple return the same subject for native and browser sign-in. Every `native_client_ids` value must be unique across tenants.

Browser integrations can use the helper directly:

```js
document.querySelector("#appleSignIn").addEventListener("click", () => {
  startAppleLogin();
});
```

For custom links, call `getAppleLoginUrl()` and assign the returned URL to your button or anchor. When `tenantId` is configured in `initAuthClient`, the helper appends `tenant_id` to `/auth/apple/start` because the provider redirect itself will not include the product origin. The helper also appends the current browser URL as `return_to`; TAuth signs that value into Apple state only when its origin matches the resolved tenant’s configured `tenant_origins`.

The server redirects the browser to Apple with `response_type=code`, `response_mode=form_post`, `scope=openid email name`, a signed state JWT, and a nonce stored in TAuth. Apple returns an authorization code to `/auth/apple/callback`; TAuth exchanges it at Apple’s token endpoint, validates the returned ID token against Apple JWKS, checks the nonce, enforces `allowed_users`, and mints the same `app_session` / `app_refresh` cookies as Google and password login. When state contains a validated `return_to`, the callback responds with `303 See Other` to that product URL after setting cookies; otherwise it returns the profile JSON directly. `startAppleLogin()` records the restore hint before leaving the product page so the returned page restores through `/auth/session`. Apple access tokens are not exposed to JavaScript or stored by TAuth.

TAuth stores encrypted Apple refresh grants for provider revocation before it issues a session.

Native iOS integrations use the operating-system Apple sign-in control:

Set `enable_tenant_header_override: true` because native requests do not send a browser `Origin`.

1. Call `GET /auth/apple/native/config` with `X-TAuth-Tenant`.
2. Call `POST /auth/nonce` with the same tenant header.
3. Pass the returned nonce to the Apple authorization request.
4. Post the Apple ID token, authorization code, nonce, and available name to `/auth/apple/native`.
5. Keep the returned TAuth cookies in the native cookie jar.

An Expo iOS client uses `expo-apple-authentication` for steps 3 and 4:

```ts
import * as AppleAuthentication from "expo-apple-authentication";

const credential = await AppleAuthentication.signInAsync({
  nonce,
  requestedScopes: [
    AppleAuthentication.AppleAuthenticationScope.FULL_NAME,
    AppleAuthentication.AppleAuthenticationScope.EMAIL,
  ],
});
if (credential.identityToken === null || credential.authorizationCode === null) {
  throw new Error("Apple did not return the required identity token and authorization code");
}

const response = await fetch(`${tauthBaseUrl}/auth/apple/native`, {
  method: "POST",
  credentials: "include",
  headers: {
    "Content-Type": "application/json",
    "X-TAuth-Tenant": tenantId,
  },
  body: JSON.stringify({
    apple_id_token: credential.identityToken,
    authorization_code: credential.authorizationCode,
    nonce_token: nonce,
    full_name: credential.fullName === null ? null : {
      name_prefix: credential.fullName.namePrefix,
      given_name: credential.fullName.givenName,
      middle_name: credential.fullName.middleName,
      family_name: credential.fullName.familyName,
      name_suffix: credential.fullName.nameSuffix,
      nickname: credential.fullName.nickname,
    },
  }),
});
if (!response.ok) {
  throw new Error(`TAuth rejected native Apple login: ${response.status}`);
}
```

TAuth validates the native App ID audience, Apple issuer, signature, expiration, verified email, and exact nonce.
It exchanges the authorization code with the exact native audience and without the browser callback URI.
Both ID tokens must have the same subject, audience, and nonce.
TAuth stores the encrypted refresh grant before it issues a session.
It consumes the nonce once and applies the tenant allowlist and account-management policy.

Apple returns `credential.fullName` only during the first authorization. Send all available components so TAuth can store the display name.

Android has no system control for Sign in with Apple. An Android app opens TAuth's browser flow and receives a one-time code. Apple sees the same web sign-in as for a website. The app and TAuth use PKCE to connect the browser result to the app that started it.

Register each app return address in `android_redirect_uris`. Base the URI scheme on the app's package name, for example `com.example.app:/apple`. The scheme must contain a period. It can use only lowercase letters, digits, periods, plus signs, and hyphens. If the package name contains an uppercase letter or an underscore, choose a different scheme. For example, use `com.example.my-app:/apple` for the package `com.example.my_app`. Set `enable_tenant_header_override: true` for the app's direct requests.

1. Call `GET /auth/apple/native/config?platform=android` with `X-TAuth-Tenant`.
2. Create a PKCE verifier and a `state` value. Encode 32 random bytes for each value as base64url without padding.
3. Open `authorization_endpoint` in a system browser tab. Send `tenant_id`, `redirect_uri`, `state`, `code_challenge`, and `code_challenge_method=S256`.
4. When the app receives its return address, compare `state` with the value from step 2. Ignore the result if the values differ.
5. If the address contains `error`, show the matching [sign-in error](#browser-sign-in-errors).
6. Post `code`, `code_verifier`, and `redirect_uri` to `/auth/apple/native/sessions` within 60 seconds.
7. Keep the returned TAuth cookies in the native cookie jar.

An Expo Android client uses `expo-web-browser` for steps 3 and 4:

```ts
import * as WebBrowser from "expo-web-browser";

const query = new URLSearchParams({
  tenant_id: tenantId,
  redirect_uri: redirectUri,
  state,
  code_challenge: codeChallenge,
  code_challenge_method: "S256",
});
const result = await WebBrowser.openAuthSessionAsync(
  `${config.authorization_endpoint}?${query}`,
  redirectUri,
);
if (result.type !== "success") {
  return;
}
const returned = new URL(result.url).searchParams;
if (returned.get("state") !== state) {
  throw new Error("The sign-in result belongs to another request");
}
if (returned.has("error")) {
  throw new Error(`TAuth did not complete Apple login: ${returned.get("error")}`);
}

const response = await fetch(`${tauthBaseUrl}/auth/apple/native/sessions`, {
  method: "POST",
  credentials: "include",
  headers: {
    "Content-Type": "application/json",
    "X-TAuth-Tenant": tenantId,
  },
  body: JSON.stringify({
    code: returned.get("code"),
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  }),
});
if (!response.ok) {
  throw new Error(`TAuth rejected the Android sign-in: ${response.status}`);
}
```

TAuth does not set session cookies in the browser during an Android sign-in. An Android user gets the same public user ID as on iOS and the website when the App ID and the Services ID are grouped at Apple.

### 5.5 Email/password accounts

Operators enable password authentication per tenant.
Seeded credentials use the same persistent identity contract as provider credentials.
`account_management.enabled` permits account operations. Public signup also requires its separate signup setting:

```yaml
password_auth:
  enabled: true
  users:
    - email: "operator@example.com"
      display_name: "Operator"
      avatar_url: "https://example.com/operator.png"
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
```

Existing seeded users can use the login helper:

```js
const profile = await exchangePasswordCredential({
  email: form.email.value,
  password: form.password.value,
});
```

Or call `POST /auth/password/login` directly with `credentials: "include"`. The response and cookies match Google login. When `allowed_users` is configured, the normalized email must also be in that allowlist.

Signup, invitation, reset, and password-link flows use tenant-specific, single-use challenge tokens. TAuth stores only challenge hashes.

Account management requires the complete `email_delivery` block. TAuth sends each challenge link through Pingwin and puts the token in the URL fragment.

```js
await signupPasswordCredential({
  email: form.email.value,
  password: form.password.value,
  displayName: form.displayName.value,
});

const token = new URLSearchParams(window.location.hash.slice(1)).get("token");
const profile = await verifyPasswordEmail({ token });

await startPasswordReset({ email: form.email.value });
const resetProfile = await completePasswordReset({
  token: resetTokenFromDelivery,
  password: form.newPassword.value,
});
```

For invitation-only access, enable password authentication and configure an invitation URL on the tenant's frontend origin. Public account management and signup can remain disabled. The tenant's Pingwin API key is still required. The service configuration supplies the Pingwin address and deadlines. The ordinary verification, reset, and link URLs are required when account management is enabled.

For a backend that must reserve the recipient before sending the setup link, use the [application invitation client](application-invitations.md). The tenant owner controls this permission and issues a dedicated credential. Registration reserves the email address for 24 hours. Release starts the 48-hour setup period and requests delivery. The recipient creates the password on acceptance.

The tenant frontend serves the recipient page at `password_invitation_url`. TAuth appends `#token=<opaque>` to that URL. A version of the shared `mpr-password-auth` component with `mode="invitation-complete"` and `token-fragment-parameter="token"` reads the token, removes it from browser history, and posts to `/auth/password/invitation-acceptances` through its own auth controller. Configure that controller's `auth.password.invitationCompletePath` to this endpoint. The page can first post `{ "token": "<invitation_token>" }` to `/auth/password/invitation-previews` with the same tenant selection to display the verified recipient email. Preview does not consume the invitation or issue cookies; submission accepts the invitation.

A custom browser page can instead call `acceptPasswordInvitation({ token, password })` from `tauth.js`. The page must consume the token from the URL fragment and remove it from browser history. The helper sends the tenant header and session credentials and updates its authenticated profile after success. These are separate client paths: the shared component does not call `tauth.js`.

### 5.6 OAuth resource authorization

See [GitHub resource credentials](github-resource-credentials.md) when a resource service needs the signed-in user's GitHub repository access.

Each tenant has its own issuer, `https://<auth-host>/<tenant-id>`. An OAuth client
starts at the `authorization_endpoint` in the metadata of that issuer. It must send
`response_type=code`, one `client_id`, one exact `redirect_uri`, one RFC 8707
`resource`, a space-separated `scope`, `state`, a PKCE challenge, and
`code_challenge_method=S256`. TAuth finds the resource only in the tenant of the issuer. It
then authenticates the user, shows the client, resource, requested
permissions, and return host, and requires approval for a new consent grant.
The login and consent forms accept POST requests only from the exact TAuth
origin. The client callback includes the one-time code, `state`, and tenant issuer
`iss`.

For MCP, use the exact endpoint URL in the protected resource metadata, tenant
resource identifier, explicit client grants, and token audience. For example,
an MCP client that connects to `https://api.example.com/mcp` sends that full
URL as `resource` during authorization, code exchange, and refresh.
TAuth returns `invalid_target` for a resource that the tenant does not register before login.
Set `authorization_servers` in the protected resource metadata to the tenant issuer.
See [RFC 9728, section 3.3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.3).

The OAuth login page shows controls for enabled Google, Apple, GitHub, and password providers.
[Apple sign-in on the OAuth login page](#apple-sign-in-on-the-oauth-login-page) has one more condition. Google Identity Services returns an ID token only to
the issuer page. The page sends it directly to TAuth with a one-time nonce.
TAuth returns the normal HttpOnly cookies. The page stores no ID token or OAuth
resource token in browser storage or the DOM.

A Google login POST with `Accept: application/json` returns HTTP `200` with a
JSON `next` URL and `Cache-Control: no-store`. This response also applies when
the request has a valid TAuth session, such as when another tab completed login.
The page uses `next` to open consent for the same pending request.
After Google account selection, the page shows progress until TAuth completes login.
The page replaces its login history entry when login succeeds.
If login fails, the page shows an error and restores the login controls.

TAuth checks the exact consent grant again after login.
If the selected account has a valid grant, TAuth returns an authorization code without another consent prompt.
A different account, expired grant, revoked grant, or different disclosure policy requires new approval.
For a new grant, the consent buttons show progress and prevent another submission while the request is active.
Google account selection confirms identity. TAuth consent gives the client access to the specified resource and permissions.

#### Apple sign-in on the OAuth login page

The page shows **Continue with Apple** when the tenant enables Apple sign-in and its
`apple_oauth.redirect_uri` uses the HTTPS origin of the OAuth login page. The Apple
callback sets the TAuth session cookies for its own host, so a callback on another
host cannot sign in the OAuth login page. That tenant gets no Apple control.

The control opens the login page with `provider=apple`. TAuth checks the pending
request and starts the tenant's normal Apple flow with the same Services ID and
return URL. After Apple sign-in, TAuth continues the same pending request with
consent. The access token subject is the user ID that the tenant website gets for
the same Apple account.

If Apple sign-in fails, TAuth returns to the login page with an `auth_error` code
from the [sign-in error list](#browser-sign-in-errors). The page shows a message,
and the user can select any sign-in method for the same pending request. TAuth does
not send the pending request to Apple.

An enabled tenant `oauth` block still requires Google web, GitHub, or password
sign-in. Apple sign-in alone does not meet this requirement, because tenant
validation does not compare the Apple return URL with the OAuth login page.

The client exchanges the one-time code with the same client ID, resource, and
PKCE verifier. The redirect URI remains bound inside the code and is absent
from the current OAuth 2.1 token request:

```bash
curl -X POST https://auth.example.com/product/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=ONE_TIME_CODE' \
  --data-urlencode 'client_id=example-web-client' \
  --data-urlencode 'resource=https://api.example.com' \
  --data-urlencode 'code_verifier=PKCE_VERIFIER'
```

The token response contains one short-lived ES256 access token and one opaque
rotating refresh token. A refresh request must repeat the exact client ID and
resource. It can omit `scope` or repeat the exact approved scope set. Reuse of
a rotated refresh token revokes the full refresh-token family and the consent
grant. The revocation endpoint also revokes the family and grant. An issued
access token remains usable only until its short configured expiry.
A code or refresh token is valid only at the issuer of its tenant. Another
tenant issuer returns `invalid_grant` and changes nothing.

An explicitly registered client uses the tenant `oauth.clients` list. An MCP
or other public client can instead set its `client_id` to an HTTPS Client ID
Metadata Document URL when the tenant enables
`allow_client_metadata_documents`. The document must identify itself exactly,
and declare `token_endpoint_auth_method: none`. It must use authorization code
and response type code. The refresh-token grant is optional. The document must
declare exact HTTPS or native-loopback redirect URIs. TAuth
rejects redirects, oversized documents, unsafe network addresses, redirects
during fetch, and invalid cache directives. Dynamic Client Registration is not
available.

For a metadata client with `application_type: native`, an HTTP callback on
`localhost` or a loopback IP address can use a port from 1 through 65535.
For example, `http://127.0.0.1/callback` accepts `http://127.0.0.1:51196/callback`.
A declared port can also change.
The host, path, query, and all other URI text must stay the same.
Declare `localhost`, IPv4, and IPv6 callbacks separately for each host the client uses.

HTTPS callbacks and web clients require an exact match.
Explicitly registered clients keep their configured port limits.
TAuth rejects malformed ports, user information, and fragments.
The pending request and authorization code keep the selected callback port.
See [RFC 9700, section 4.1.3](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.1.3)
and [RFC 8252, section 7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)
for the native loopback port requirement.

Use `GET /.well-known/oauth-authorization-server/<tenant-id>` for issuer discovery and the
published `jwks_uri` for verification keys. See [openapi.yaml](openapi.yaml) for
the complete HTTP schema and [the OAuth validator package](../pkg/oauthvalidator/README.md)
for protected-resource integration.

---

## 6. HTTP endpoints

This section documents the public HTTP surface from a client’s perspective. See `ARCHITECTURE.md` for a stable contract summary and versioning notes. These endpoints are served exclusively by the TAuth server; consuming applications should call them, not reimplement them.

### 6.1 `POST /auth/nonce`

Issues a one‑time nonce for the next GIS exchange.

- **Request**: empty JSON body. Include `credentials: "include"` if you want to reuse cookies on same origin.
- **Response**: `200 OK` with JSON:

  ```json
  { "nonce": "..." }
  ```

If temporary storage contention prevents nonce insertion, TAuth returns `503` with `{"error":"nonce_temporarily_unavailable"}`. The browser clients retry nonce issuance only on `503`. They make up to three retries with base delays of 250 ms, 500 ms, and 1,000 ms, plus up to 50% jitter.

The standalone helper accepts an optional `AbortSignal` in `requestNonce(signal)`. Aborting it cancels the request or pending delay.

### 6.2 `POST /auth/google`

Verifies a Google ID token and mints cookies.

- **Request body**:

  ```json
  {
    "google_id_token": "<id_token_from_gis>",
    "nonce_token": "<nonce_from_/auth/nonce>"
  }
  ```

- **Response**: `200 OK` with user profile JSON (see `/me` below). Sets `app_session` and `app_refresh` cookies.

Common failure cases:

- Invalid or expired ID token (`401`).
- Mismatched nonce (`401`).
- Audience (`aud`) does not match the resolved tenant’s `google_web_client_id` (`401`).

#### Google web redirect

For a full-page Google sign-in, [configure a web credential](tenant-console-operations.md#google-web-redirects) and navigate to the customer API over HTTPS.

```js
const start = new URL("/auth/google/start", apiOrigin)
start.searchParams.set("tenant_id", tenantId)
start.searchParams.set("return_to", new URL("/app/?plan=pro", location.origin))
location.assign(start)
```

`GET /auth/google/start` requires exactly those two parameters. The absolute HTTPS return URL must use one of the tenant's frontend origins. When the request includes an `Origin` header, it must match the return URL's origin. TAuth returns `302` to Google with the `openid email profile` scopes, a state value, a nonce, and a PKCE S256 challenge. The initiating browser receives a five-minute `Secure`, `HttpOnly`, `SameSite=Lax` cookie.

Google sends the browser to `GET /auth/google/callback` with `state` and exactly one of `code` or `error`. TAuth verifies the browser, claims the transaction once, and checks the current client, callback, sign-in policy, and frontend origin. It exchanges the code directly with Google and verifies the ID token's signature, issuer, web audience, expiration, nonce, subject, and verified email. The tenant's `allowed_users` policy applies.

Success sets the session and refresh cookies and returns `303 See Other` to the exact return URL. Restore the signed-in profile through `GET /auth/session`. Google Identity Services and the native Google endpoints remain available under the same sign-in policy.

#### Browser sign-in errors

For a Google or Apple application redirect, TAuth sends an error to the root of the verified frontend origin with `303 See Other`. The destination contains one query parameter, such as `https://app.example.com/?auth_error=cancelled`. The frontend can display a message for each code.

| Code | Meaning |
| --- | --- |
| `cancelled` | The visitor declined or canceled the request. |
| `invalid_state` | The callback or the browser transaction was invalid. Start sign-in again. |
| `user_not_allowed` | The verified email is outside the tenant's allowlist. |
| `sign_in_failed` | Provider exchange, identity verification, or session creation failed. |

The error URL excludes the original path, query, fragment, provider text, and credentials. If the callback state is unusable, TAuth requires one unexpired, authenticated browser cookie for that provider and rechecks its tenant, client, callback host, and permitted frontend origin. Without a trusted destination, TAuth returns an HTTP error directly.

### 6.2a `GET /auth/google/native/config`

Returns the tenant-specific Google acquisition contract. Select a configured `platform`; unfiltered discovery with mixed acquisition flows returns `400` and `error: "native_google_platform_required"`.

- **Headers**: send `X-TAuth-Tenant` when the request does not include a browser `Origin`.
- **Response**: `200 OK`

  ```json
  {
    "client_id": "native-client.apps.googleusercontent.com",
    "client_ids": ["native-client.apps.googleusercontent.com"],
    "platform": "ios",
    "acquisition_flow": "authorization_code",
    "redirect_uris": ["com.promptdew.mobile://oauth2redirect/google"],
    "clients": [
      {
        "platform": "ios",
        "acquisition_flow": "authorization_code",
        "client_id": "native-client.apps.googleusercontent.com",
        "redirect_uris": ["com.promptdew.mobile://oauth2redirect/google"]
      }
    ],
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_endpoint": "https://oauth2.googleapis.com/token",
    "scopes": ["openid", "email", "profile"],
    "response_type": "code",
    "pkce_required": true,
    "nonce_required": true,
    "code_challenge_methods_supported": ["S256"]
  }
  ```

- **Errors**:
  - `404` with `error: "native_google_login_not_configured"` when the tenant has no native Google clients
  - `404` with `error: "native_google_platform_not_configured"` when `platform` is requested but not configured
  - tenant-resolution failures when no `Origin` or `X-TAuth-Tenant` can resolve a tenant

Explicit Android Credential Manager response (`?platform=android`):

```json
{
  "acquisition_flow": "google_credential_manager",
  "client_id": "server-web-client.apps.googleusercontent.com",
  "client_ids": ["server-web-client.apps.googleusercontent.com"],
  "platform": "android",
  "clients": [{
    "acquisition_flow": "google_credential_manager",
    "platform": "android",
    "client_id": "server-web-client.apps.googleusercontent.com"
  }],
  "scopes": ["openid", "email", "profile"],
  "nonce_required": true
}
```

`authorization_code` responses include authorization/token endpoints, `response_type: "code"`, PKCE S256 metadata, and configured redirects. `google_credential_manager` responses omit those fields at both levels.

### 6.2b `POST /auth/google/native`

Verifies a Google ID token obtained through the discovered native acquisition flow and mints the standard session cookies.

- **Request body**:

  ```json
  {
    "google_id_token": "<id_token_from_google_token_endpoint>",
    "nonce_token": "<raw_nonce_from_auth_nonce>",
    "platform": "ios",
    "redirect_uri": "com.promptdew.mobile://oauth2redirect/google"
  }
  ```

- **Validation**:
  - the ID token audience must match the requested platform’s configured native client ID, or any configured native client ID when `platform` is omitted
  - mixed acquisition flows require an explicit `platform`; omission returns `400` with `error: "native_google_platform_required"`
  - authorization-code clients with configured redirects require an exact `redirect_uri`; Credential Manager requires the field to be absent or empty
  - issuer must be Google
  - the ID token must contain a verified email
  - the ID token `nonce` claim must exactly equal `nonce_token`
  - `nonce_token` must be an unused, unexpired nonce issued by `POST /auth/nonce` for the same tenant
  - TAuth consumes the nonce atomically before account or session writes

- **Response**: `200 OK` with the same profile payload and cookies as `POST /auth/google`
- **Nonce errors**: `401` with `error: "invalid_nonce"` for unknown, expired, cross-tenant, or used nonces.
- **Storage errors**: `500` if the nonce store fails. TAuth issues no cookies.

### 6.2b.1 `GET /auth/apple/native/config`

Returns the native Apple metadata for the resolved tenant. Select `?platform=ios` or `?platform=android`. The default is `ios`.

- **Server config**: set `enable_tenant_header_override: true` for native clients.
- **Headers**: send `X-TAuth-Tenant` when the request does not include a browser `Origin`.
- **Response**: `200 OK`
- **Cache control**: `Cache-Control: no-store`

  ```json
  {
    "client_id": "com.example.app",
    "client_ids": ["com.example.app"],
    "platform": "ios",
    "requested_scopes": ["email", "full_name"],
    "nonce_required": true
  }
  ```

  With `platform=android`:

  ```json
  {
    "platform": "android",
    "redirect_uris": ["com.example.app:/apple"],
    "authorization_endpoint": "https://auth.example.com/auth/apple/start",
    "pkce_required": true,
    "code_challenge_methods_supported": ["S256"]
  }
  ```

- **Errors**:
  - `404` with `error: "native_apple_login_not_configured"` when the tenant has no settings for the platform
  - tenant-resolution failures when no `Origin` or `X-TAuth-Tenant` can resolve a tenant

### 6.2b.2 `POST /auth/apple/native`

Verifies an Apple ID token from the native iOS sign-in sheet and mints the standard session cookies.

- **Request body**:

  ```json
  {
    "apple_id_token": "<identity_token_from_apple>",
    "authorization_code": "<authorization_code_from_apple>",
    "nonce_token": "<nonce_from_/auth/nonce>",
    "full_name": {
      "name_prefix": "Dr.",
      "given_name": "Example",
      "middle_name": "Apple",
      "family_name": "User",
      "name_suffix": "Jr.",
      "nickname": "Example"
    }
  }
  ```

- **Validation**:
  - the token audience must match one of the resolved tenant's `native_client_ids`
  - issuer must be `https://appleid.apple.com`
  - Apple must sign the token and its expiration must be valid
  - the token must contain a verified email and subject
  - the ID token `nonce` claim must exactly equal `nonce_token`
  - the nonce must be valid, tenant-scoped, and unused
  - the optional `full_name` object can contain the six Apple credential name components

- **Response**: `200 OK` with the same profile payload and cookies as other login endpoints
- **Name persistence**: TAuth stores the first supplied full name and keeps it when a later authorization omits `full_name`.
- **Errors**:
  - `404` with `error: "native_apple_login_not_configured"` when the tenant has no native Apple clients
  - `400` with `error: "invalid_json"` or `error: "missing_nonce"` for malformed input
  - `401` with `error: "invalid_apple_token"` or `error: "invalid_nonce"` for failed verification
  - `403` with `error: "user_not_allowed"` when `allowed_users` rejects the Apple email

### 6.2b.3 `POST /auth/apple/native/sessions`

Exchanges the one-time code from an Android sign-in for the standard session cookies.

- **Headers**: send `X-TAuth-Tenant` when the request does not include a browser `Origin`.
- **Request body**:

  ```json
  {
    "code": "<code_from_the_return_address>",
    "code_verifier": "<pkce_verifier>",
    "redirect_uri": "com.example.app:/apple"
  }
  ```

- **Validation**:
  - the code must be unused and less than 60 seconds old, or younger than the tenant's `nonce_ttl` if that is shorter
  - the tenant, `redirect_uri`, and PKCE challenge must match the start request
  - the account must be active

- **Response**: `200 OK` with the same profile payload and cookies as other login endpoints
- **Errors**:
  - `400` with `error: "invalid_json"` for a malformed body or an unknown field
  - `400` with `error: "invalid_request"` for a missing code or a malformed verifier
  - `400` with `error: "invalid_redirect_uri"` when the tenant does not register the address
  - `401` with `error: "invalid_authorization_code"` for a malformed, expired, used, or mismatched code
  - `403` with `error: "account_not_active"` or `error: "account_disabled"` for an inactive account
  - `403` with `error: "user_not_allowed"` when `allowed_users` no longer lists the user
  - `404` with `error: "native_apple_login_not_configured"` when the tenant has no Android redirect URIs
  - `404` with `error: "account_not_found"` when the account no longer exists
  - `429` with `error: "transient_capacity"` when no space remains for another session
  - `500` when TAuth cannot create the session
  - `503` when TAuth cannot verify the code

A `400` or `401` response does not use a valid code. After any other error, start a new sign-in.

### 6.2c `GET /auth/apple/start`

Starts a Sign in with Apple redirect for a tenant that enables `apple_oauth`.

- Supply `tenant_id` when the browser `Origin` cannot identify one tenant. An optional `return_to` must be an absolute HTTPS URL on a configured frontend origin. An `Origin` header, when present, must match that origin.
- For a return to the application, start on the HTTPS host registered for the Apple callback. Keep the decoded `return_to` within 4,096 bytes. TAuth also checks that the signed state fits the 8,192-byte callback limit before redirecting to Apple.
- An Android app sends `redirect_uri`, `state`, `code_challenge`, and `code_challenge_method=S256` together and omits `return_to`. The `redirect_uri` must exactly match an entry in `android_redirect_uris`. The app must start on the HTTPS callback host. TAuth sends these values to Apple only inside its signed state. The state is not encrypted, so Apple and the browser can read them.
- **Response**: `302 Found` to Apple’s authorization endpoint.
- **Errors**:
  - `404` with `error: "apple_login_not_configured"` when the tenant has not enabled Apple login
  - `400` with `error: "missing_tenant"` when neither `Origin`, tenant override, nor `tenant_id` can resolve a tenant
  - `400` with `error: "invalid_request"` when the query is malformed, repeats a parameter, contains a blank `tenant_id`, contains an unknown parameter, or has incomplete or malformed Android values
  - `400` with `error: "invalid_redirect_uri"` when the tenant does not register the Android address
  - `400` with `error: "invalid_return_to"` when the destination fails validation or the signed state exceeds the limit
  - `400` with `error: "invalid_callback_origin"` when the start request with `return_to` or `redirect_uri` uses a different host or an insecure connection

### 6.2d `GET` or `POST /auth/apple/callback`

Completes the Sign in with Apple authorization-code flow and mints the standard session cookies.

- Apple returns `state` and either `code` or `error` as form fields (`response_mode=form_post`) or query parameters. The browser must send the secure `HttpOnly`, `SameSite=None` cookie from the start request.
- For application redirects, a callback `Origin` header must match the configured Apple authorization origin. This check also applies to error returns. A callback can omit `Origin`. A foreign request, or a callback whose state does not identify the pending sign-in, leaves the cookie and nonce available for the original sign-in.
- **Validation**:
  - the signed state must resolve to a known tenant and unexpired nonce
  - the Apple token response must contain an ID token signed by Apple
  - issuer must be Apple and audience must match `apple_oauth.client_id`
  - the ID token `nonce` claim must match the nonce issued at `/auth/apple/start`
  - the ID token must include a verified email and pass any `allowed_users` allowlist
- **Name persistence**: Apple sends the person's name only at the first authorization, in the `user` form field. TAuth stores the first and last name for a website or Android sign-in and keeps them when a later sign-in omits the name. Apple does not sign this field, so TAuth uses no email or identity from it. TAuth ignores malformed JSON, a name longer than 200 characters, and a name with control characters. The sign-in continues without a new name.
- With a validated `return_to`, TAuth sets cookies and returns `303 See Other` to that URL on success. [Browser sign-in errors](#browser-sign-in-errors) return to the frontend root.
- For an Android start, TAuth sets no session cookies. It returns `303 See Other` to the registered `redirect_uri` with `state` and either a one-time `code` or an `error` from the [sign-in error list](#browser-sign-in-errors). The callback must reach the registered HTTPS host, and any `Origin` must match the Apple authorization origin. If the state, browser cookie, or address is invalid, TAuth returns an HTTP error directly.
- For a start from the [OAuth login page](#apple-sign-in-on-the-oauth-login-page), success sets cookies and returns `200 OK` with a page that continues the pending request. A failed sign-in returns `303 See Other` to the login page with `auth_error`. The host, `Origin`, and direct error rules of an Android start apply.
- Without `return_to` or an Android address, success returns `200 OK` with the same profile and cookies as `POST /auth/google`. Direct error responses include the following cases.
  - `400` with `error: "invalid_apple_callback"` for missing callback fields
  - `401` with `error: "invalid_state"` for invalid state
  - `401` with `error: "invalid_apple_token"` for token exchange or ID-token validation failures
  - `403` with `error: "user_not_allowed"` when `allowed_users` rejects the Apple email

### 6.2e `POST /auth/password/login`

Verifies a tenant-managed email/password credential and mints the standard session cookies.

- **Request body**:

  ```json
  {
    "email": "operator@example.com",
    "password": "correct horse battery staple"
  }
  ```

- **Response**: `200 OK` with the same profile payload and cookies as `POST /auth/google`

- **Errors**:
  - `404` with `error: "password_auth_not_configured"` when the tenant has not enabled password auth
  - `400` with `error: "invalid_email"` or `error: "missing_password"` for malformed input
  - `403` with `error: "user_not_allowed"` when `allowed_users` rejects the normalized email
  - `401` with `error: "invalid_credentials"` for unknown users or wrong passwords
  - `403` with `error: "account_not_active"` when account management is enabled and the signup has not been verified

### 6.2f `POST /auth/password/signup`

Starts a password signup when `account_management.enabled` and `account_management.password_signup.enabled` are both true.

- **Request body**:

  ```json
  {
    "email": "new@example.com",
    "password": "correct horse battery staple",
    "display_name": "New User",
    "avatar_url": "https://example.com/avatar.png"
  }
  ```

- **Response**: `202 Accepted`

  ```json
  {
    "status": "accepted",
    "account_id": "U6fYpCTyBv0qcDKw9d0o2g",
    "expires_unix": 1760000000
  }
  ```

  TAuth sends one Pingwin email that contains the public verification URL and a fragment token. Tests obtain tokens from an injected email sender.

- **Errors**:
  - `404` with `error: "account_management_not_configured"` when account management is disabled
  - `404` with `error: "password_signup_not_configured"` when public signup is disabled
  - `409` with `error: "account_exists"` when the password identity is already linked
  - `502` with `error: "email_challenge_delivery_failed"` when Pingwin rejects the request
  - `503` with `error: "email_verification_delivery_not_configured"` when server composition omitted the required sender

### 6.2g `POST /auth/password/verify-email`

Consumes a signup verification challenge, activates the account, mints cookies, and returns the account profile.

- **Request body**:

  ```json
  { "token": "<verification_token>" }
  ```

- **Response**: `200 OK` with the same profile payload as `POST /auth/google`.
  `user_id` is the immutable public user ID from the stored account relation.
- **Errors**:
  - `401` with `error: "invalid_challenge"` for missing, expired, reused, or wrong-tenant tokens
  - `403` with `error: "user_not_allowed"` when `allowed_users` no longer lists the email

### 6.2h `POST /auth/password/reset/start`

Requests password recovery. Both reset endpoints require email and password sign-in and either full account management or [independent password recovery](tenant-console-operations.md#password-recovery-for-invited-users). The public response does not wait for account lookup or email delivery.

- **Request body**:

  ```json
  { "email": "user@example.com" }
  ```

- **Response**: `202 Accepted` with exactly `{"status":"accepted"}`. Eligible accounts receive reset links through Pingwin. Unknown accounts, throttled requests, full queues, and internal failures receive the same response. One reset per account is permitted each minute. An admitted recovery job replaces the previous challenge. See the [authentication request limits](authentication-limits.md) for queue, source, and global limits.

### 6.2i `POST /auth/password/reset/complete`

Consumes a reset challenge, rotates the password hash, revokes existing account refresh sessions, mints cookies, and returns the account profile.

- **Request body**:

  ```json
  {
    "token": "<reset_token>",
    "password": "new correct horse battery staple"
  }
  ```

- **Response**: `200 OK` with the account profile.
- **Errors**: `401` with `error: "invalid_challenge"` for invalid reset tokens. `403` with `error: "user_not_allowed"` when `allowed_users` does not list the user.

#### `POST /auth/password/invitation-previews`

Verifies one pending, unexpired invitation against its tenant and current recipient policy. The tenant must have active password authentication and an invitation URL. Send only `{ "token": "<invitation_token>" }` as JSON. Success returns exactly `{ "email": "recipient@example.com" }` with `Cache-Control: no-store` and no cookies. The invitation and account state remain unchanged. Invalid, expired, consumed, invalidated, and currently ineligible invitations return `401` with `{ "error": "invalid_challenge" }`. A separate preview [request budget](authentication-limits.md) returns `429` with `Retry-After: 60` when exhausted. The [OpenAPI contract](openapi.yaml) lists the other responses.

#### `POST /auth/password/invitation-acceptances`

Consumes one unexpired invitation, creates a verified password account, and returns the account profile with normal session cookies. The tenant must have active password authentication and an invitation URL. The request contains `{ "token": "<invitation_token>", "password": "<new_password>" }`. Invalid, expired, and previously accepted tokens return `401`; an existing recipient account returns `409`. The [OpenAPI contract](openapi.yaml) lists the other responses.

### 6.2j Authenticated account endpoints

See [display-name changes and account erasure](account-lifecycle.md) for `PATCH` and `DELETE /auth/account`.

All `/auth/account/*` endpoints require the current `app_session` cookie and the configured account-management capability.
The server resolves the public session subject through its tenant-scoped stored relation to the internal opaque account ID.

| Method | Path | Body | Success |
| --- | --- | --- | --- |
| `POST` | `/auth/account/password/change` | `{ "current_password": "...", "new_password": "..." }` | `200` profile, refresh sessions revoked and reissued |
| `POST` | `/auth/account/password/link/start` | `{ "email": "...", "password": "...", "display_name": "...", "avatar_url": "..." }` | `202` metadata. Production sends the link through Pingwin. |
| `POST` | `/auth/account/password/link/verify` | `{ "token": "..." }` | `200` profile |
| `POST` | `/auth/account/google/link` | `{ "google_id_token": "...", "nonce_token": "..." }` | `200` profile |
| `POST` | `/auth/account/unlink` | `{ "provider": "password|google|apple", "provider_id": "..." }` | `200` profile, refresh sessions revoked and reissued |
| `POST` | `/auth/account/disable` | empty body | `204 No Content`, cookies cleared and refresh sessions revoked |

Browser tabs share the session cookie, so another tab can replace the signed-in user before an account request arrives.
To bind a request to one user, send `X-TAuth-Expected-User` with the `user_id` that your page displays.
The server compares the header with the authenticated session of the same request.
If the session belongs to another user, the server returns `412` with `{"error":"expected_user_mismatch"}`. The account, sessions, and cookies stay unchanged.

- The header is currently optional. Without it, the request acts on the account of the current session.
- A later release will require it on password change, unlink, and disable. Send it on those requests now.
- Send the header once. An empty or repeated header returns `412`.
- The header applies to `/auth/account` and every `/auth/account/*` endpoint. CORS preflight permits it for allowed origins.
- A request without a valid session returns `401` before this comparison.
- A repeated `DELETE /auth/account` with a known status key returns its existing operation without this comparison.

After `412`, read `GET /auth/session` and ask the user to confirm the action again.
The `tauth.js` helper sends the `user_id` from `getCurrentUser()` with `changePassword`, `unlinkAccountIdentity`, and `disableAccount`.
After `412`, these helpers reject with the error message `expected_user_mismatch` and keep the displayed profile.
Without a loaded profile, the helper sends no header. Restore the session before you offer these actions.

Common account errors include `403 account_not_active`, `403 account_disabled`, `403 user_not_allowed`, `409 last_identity`, `409 account_exists`, and `401 invalid_challenge`.

A user who is no longer in `allowed_users` receives `403 user_not_allowed` from these endpoints, except from the disable endpoint and `DELETE /auth/account`.

The disable endpoint first records `disabling` state, which blocks account access
and reactivation. It then revokes OAuth grants and application refresh tokens.
After both revocations succeed, it records `disabled` state and returns `204`.

If a store operation fails, it returns `500`. The authenticated request can
resume the operation while its session cookie remains valid. Server startup
also resumes persisted disablements before the server accepts traffic, including
when the OAuth issuer is disabled. Startup fails if this revocation cannot finish.

### 6.3 `GET /auth/session`

Returns the current browser session profile for startup/bootstrap without using 401 as an expected signed-out signal.

- **Auth**: optional `app_session` and `app_refresh` cookies.
- **Response**: `200 OK` with the same profile payload as `/me` when the session is valid or refresh-restorable. Sets rotated cookies if the refresh cookie restores the session. Sets only `app_session` during the [refresh overlap](#65-post-authrefresh).
- **Anonymous response**: `204 No Content` when no valid session can be restored, or when `allowed_users` no longer lists the user.
- **Errors**: `5xx` only for unexpected server/store failures.

### 6.4 `GET /me`

Returns the profile associated with the current session.
The helper and customer API proxy use this route.
The standalone service also exposes `/api/me` as a protected profile route.

- **Auth**: requires a valid `app_session` cookie.
- **Response**:

  ```json
  {
    "user_id": "U6fYpCTyBv0qcDKw9d0o2g",
    "user_email": "user@example.com",
    "display": "Example User",
    "avatar_url": "https://lh3.googleusercontent.com/a/...",
    "roles": ["user"],
    "expires": "2026-11-10T12:34:56.000Z"
  }
  ```

New accounts use opaque public user IDs.
Existing persisted IDs can retain their earlier form.
Applications can render the profile's `avatar_url` without parsing the user ID.

- **Errors**: `401` when the access cookie is missing, expired, or invalid. `403` with `error: "user_not_allowed"` when `allowed_users` no longer lists the user. `/api/me` does not make this check.

### 6.5 `POST /auth/refresh`

Rotates the refresh token and mints a new access cookie.

- **Auth**: requires a valid `app_refresh` cookie.
- **Request body**: empty.
- **Response**: `204 No Content` on success. Sets new `app_session` and `app_refresh` cookies.
- **Overlap**: for 10 seconds after a rotation, the immediately previous refresh token returns the same `204 No Content` and sets only `app_session`. Keep the `app_refresh` cookie from the rotation.
- **Errors**: `401` when the refresh cookie is missing, expired, revoked, or reused outside the overlap, or when `allowed_users` no longer lists the user. Reuse outside the overlap revokes the session's refresh-token family. See [authentication limits](authentication-limits.md).

After a successful refresh, call `/me` again or rely on `tauth.js` to hydrate the profile.

### 6.6 `POST /auth/logout`

Revokes the refresh token and clears cookies.

- **Auth**: best‑effort; succeeds even if no valid refresh token is present.
- **Request body**: empty.
- **Response**: `204 No Content`. Clears `app_session` and `app_refresh`.

Clients should treat this as “signed out” regardless of prior state.

### 6.7 `GET /healthz`

Reports whether the TAuth API process is ready to accept requests.

- **Auth**: none.
- **Response**: `200 OK` with the plain text body `OK`. The response sends `Cache-Control: no-store`.
- `GET /tauth.js` is intentionally unregistered and returns `404 Not Found`; load the sole helper copy from `https://tauth.mprlab.com/tauth.js` as described in section 4.

## 6.8 Validating sessions from other Go services

Downstream Go services that share the TAuth cookie domain can validate `app_session` cookies directly using the `pkg/sessionvalidator` package. This is the recommended way to enforce authentication and read identity information without duplicating JWT logic.
Read the tenant session key and cookie name from your backend secret configuration before you construct the validator.
Compare the validated tenant claim with your application's expected tenant ID.

### 6.8.1 Basic validator setup

Add the module to your Go service and construct a validator at startup:

```go
import (
    "os"

    "github.com/tyemirov/tauth/pkg/sessionvalidator"
)

func newSessionValidator() (*sessionvalidator.Validator, error) {
    signingKey := []byte(os.Getenv("TAUTH_NOTES_JWT_SIGNING_KEY"))
    return sessionvalidator.New(sessionvalidator.Config{
        SigningKey: signingKey,
        Issuer:     "tauth",
        // CookieName: optional; defaults to "app_session".
    })
}
```

The configuration mirrors your TAuth deployment:

- `SigningKey` must match the `jwt_signing_key` configured for the tenant whose cookies you validate.
- `Issuer` must match the issuer configured by the server (typically `"tauth"`; see `ARCHITECTURE.md`).
- `CookieName` defaults to `app_session` and should only be overridden if you have customised the cookie name on the TAuth side.

The constructor validates configuration up front and returns a typed error if required fields are missing.

### 6.8.2 Gin middleware integration

For Gin-based services, use the built-in middleware to protect routes and attach claims to the context:

```go
import (
    "log"

    "github.com/gin-gonic/gin"
    "github.com/tyemirov/tauth/pkg/sessionvalidator"
)

func main() {
    validator, err := newSessionValidator()
    if err != nil {
        log.Fatalf("invalid validator configuration: %v", err)
    }

    router := gin.Default()
    router.Use(validator.GinMiddleware(sessionvalidator.DefaultContextKey))

    router.GET("/api/me", func(context *gin.Context) {
        claimsValue, exists := context.Get(sessionvalidator.DefaultContextKey)
        if !exists {
            context.AbortWithStatus(http.StatusUnauthorized)
            return
        }
        claims := claimsValue.(*sessionvalidator.Claims)
        context.JSON(http.StatusOK, map[string]interface{}{
            "user_id":    claims.GetUserID(),
            "user_email": claims.GetUserEmail(),
            "display":    claims.GetUserDisplayName(),
            "avatar_url": claims.GetUserAvatarURL(),
            "roles":      claims.GetUserRoles(),
        })
    })

    _ = router.Run()
}
```

Key points:

- The middleware reads the `app_session` cookie from each request, validates it, and aborts with `401` when invalid.
- On success, it stores a `*sessionvalidator.Claims` value in the Gin context under the provided key (default `auth_claims`).
- Handler code can safely cast this value and use the helper methods (`GetUserID`, `GetUserEmail`, `GetUserDisplayName`, `GetUserAvatarURL`, `GetUserRoles`, `GetExpiresAt`) to drive authorization and UI decisions.

### 6.8.3 Manual validation flows

If you are not using Gin, or you need finer-grained control, use the lower-level helpers:

- `ValidateRequest(*http.Request)` – validates the session cookie on an incoming request and returns `*Claims`.
- `ValidateToken(string)` – validates a raw JWT string, for example when the token is forwarded between services.

Example with `net/http`:

```go
func handleProtectedRoute(response http.ResponseWriter, request *http.Request, validator *sessionvalidator.Validator) {
    claims, err := validator.ValidateRequest(request)
    if err != nil {
        http.Error(response, "unauthorized", http.StatusUnauthorized)
        return
    }
    // Use claims.* accessors here.
}
```

Using the shared validator keeps your services aligned with TAuth’s JWT format and validation rules, and avoids duplicating cryptographic or time-based logic across codebases.

---

## 7. Typical flows

### 7.1 First sign‑in

1. User clicks “Sign in with Google”, “Sign in with Apple”, or submits a password login form.
2. Google UI calls `/auth/nonce`, configures GIS with the nonce, and posts the returned credential to `/auth/google`; Apple UI navigates to `/auth/apple/start` and returns through `/auth/apple/callback`; password UI posts credentials to `/auth/password/login`.
3. TAuth validates the provider token or password credential, issues cookies, and returns profile JSON.
4. UI renders signed‑in state and begins using `apiFetch` for protected calls.

### 7.2 Silent refresh

1. An API call via `apiFetch` returns `401`.
2. `apiFetch` sends `POST /auth/refresh` with the refresh cookie.
3. On success, it retries the original request and broadcasts `"refreshed"`.
4. UI continues to operate with renewed session cookies.

### 7.3 Logout

1. User clicks “Sign out”.
2. UI calls `logout()`.
3. TAuth revokes the refresh token and clears cookies.
4. Helper broadcasts `"logged_out"`; all tabs transition to unauthenticated state.

---

## 8. Troubleshooting

Use this checklist when integrating:

- **401 from `/me` but refresh works** – Session cookie expired; ensure your client either uses `tauth.js` or calls `/auth/refresh` before retrying.
- **401 from `/auth/refresh`** – Refresh cookie missing or revoked; treat as “signed out” and prompt the user to sign in again.
- **No cookies set** – Verify:
  - The response comes from HTTPS (in production).
  - The tenant’s `cookie_domain` matches the registrable domain you expect.
  - CORS is configured correctly when using a split origin (`enable_cors` and `cors_allowed_origins` in `config.yaml`).
- **Tenant resolution failures** – The JSON response includes `error_code`, `error_message`, and `hint`, plus `origin`/`header_*` fields when applicable. Common codes:
  - `tenantresolver.missing_origin` – browser did not send `Origin`; enable header override for non-browser/same-origin clients.
  - `tenantresolver.unknown_origin` – add the origin to `tenant_origins`.
  - `tenantresolver.ambiguous_origin` – multiple tenants share the origin; provide `X-TAuth-Tenant`.
  - `tenantresolver.override_mismatch` or `tenantresolver.unknown_tenant_id` – header override does not match a configured tenant.
- **403 from `/auth/google` with `user_not_allowed`** – The email is not listed under the tenant’s `allowed_users` allowlist (or the list is empty).
- **404 from `/auth/apple/start` with `apple_login_not_configured`** – Add an enabled `apple_oauth` block to the resolved tenant.
- **401 from `/auth/apple/callback` with `invalid_state` or `invalid_apple_token`** – Confirm the callback URL matches the Apple Services ID, the tenant has the correct Services ID client, Team ID, Key ID, and private key, and the user completed the original `/auth/apple/start` redirect without reusing an old URL.
- **404 from `/auth/apple/native/config` with `native_apple_login_not_configured`** – Add the iOS App ID to `apple_oauth.native_client_ids` for the resolved tenant. For `platform=android`, add the app return address to `apple_oauth.android_redirect_uris`.
- **401 from `/auth/apple/native/sessions` with `invalid_authorization_code`** – Start sign-in again. Send the code once, within 60 seconds, with the original verifier and redirect URI.
- **401 from `/auth/apple/native` with `invalid_apple_token` or `invalid_nonce`** – Confirm that the iOS App ID audience is configured. Send a fresh TAuth nonce in the Apple request and TAuth exchange.
- **Google rejects the client or TAuth rejects the token** – Confirm:
  - The OAuth client type is **Web**.
  - All relevant origins are in the **Authorized JavaScript origins** list.
  - The `aud` claim in the ID token matches the tenant’s `google_web_client_id`.
- **Native login returns `native_google_login_not_configured`** – Add `google_native_client_id` or `google_native_clients` to the tenant config and ensure the native app sends `X-TAuth-Tenant` when it has no browser `Origin` header.
- **Native login returns `native_google_platform_not_configured`** – Add a matching `google_native_clients` entry for `platform: "ios"` or `platform: "android"`, or omit `platform` when all configured native clients share one acquisition flow. When unfiltered clients span different flows, discovery and exchange require an explicit platform and return `400 native_google_platform_required` if it is absent. Request fields cannot override the configured flow.
- **Signup returns `password_signup_not_configured`** – Enable both `account_management.enabled` and `account_management.password_signup.enabled`.
- **Password login returns `account_not_active`** – Complete email verification before logging in with a newly created account.
- **Unlink returns `last_identity`** – Link another login method before removing the current account's only identity.

For internal troubleshooting, see the [architecture guide](../ARCHITECTURE.md#11-troubleshooting-playbook).
- When multiple tenants share the same origin, list each frontend origin under `tenant_origins` so TAuth can resolve the tenant from the `Origin` header. You can override the mapping by adding `data-tenant-id="tenant-id"` to the script tag (see 4.1) or by calling `setAuthTenantId("tenant-id")` before `initAuthClient(...)`. The helper only sends `X-TAuth-Tenant` when you opt into an explicit override.

## GitHub login setup

GitHub-only tenants need no Google or password provider. See [the GitHub example](../examples/github/tenants.import.yaml.example).

1. Register a dedicated GitHub.com OAuth App for identity authentication.
2. Set its callback URL to the configured TAuth URL, for example `https://auth.example.com/auth/github/callback`.
3. Configure the tenant's `github_oauth` block.
4. Add each product origin to `tenant_origins`.
5. Run `tauth doctor --json service.yaml` after database bootstrap.
6. Run `tauth --config service.yaml preflight`.

```yaml
github_oauth:
  enabled: true
  client_id: "${GITHUB_CLIENT_ID}"
  client_secret: "${GITHUB_CLIENT_SECRET}"
  redirect_uri: "https://auth.example.com/auth/github/callback"
  scopes: [read:user, user:email]
```

An absent block disables GitHub login. The required scope set is `read:user user:email`, including when `scopes` is absent.
TAuth rejects other scopes and configurable provider endpoints. GitHub Enterprise is outside this provider contract.

TAuth requires one verified primary email from `/user/emails`. A private email is accepted.
The current `allowed_users` rules apply to this email.

After `initAuthClient`, connect a user control to one of these calls:

```javascript
await startGitHubLogin(); // Full-page login returns to the current page.
await startGitHubLogin({ mode: "popup" });
await startGitHubLogin({ mode: "popup", operation: "link" });
const loginURL = getGitHubLoginUrl();
```

A link requires an active account session and fresh GitHub authentication.
Matching emails never merge accounts. Existing account rules control unlinking and disablement.
The browser helper restores the profile through `/auth/session` after completion.

A popup `returnTo` must use the initiating page origin. The helper rejects another origin before authentication starts.
OAuth login returns a TAuth completion document before navigation to consent. This step keeps Strict session cookies.

Popup messages contain only status and correlation data. The helper checks the message origin and source window.

A resource scope can request the verified GitHub identity:

```yaml
scopes:
  - identifier: resource:use
    display_name: Use the resource
    description: Use this resource with your GitHub identity.
    identity_providers: [github]
```

Consent describes this disclosure. Signed `provider_identities` records contain only `provider` and `provider_id`.
The provider ID is the decimal GitHub user ID. Access without a disclosure scope contains no identity claim.

TAuth checks the current identity at code exchange and refresh. Unlinking a required identity prevents refresh.
Consent also records the disclosure policy. A change to that policy requires new consent.

An issued access token can disclose the previous identity until its configured expiry.
A Go resource reads `claims.ProviderIdentities` after `pkg/oauthvalidator` validates the token.

The consuming application owns GitHub repository authorization and repository credentials.
A TAuth identity claim grants no GitHub repository permission. TAuth keeps no GitHub provider token after identity retrieval.
See [GitHub operations and errors](#github-login-operations) for transaction and error details.

## GitHub login operations

Use a dedicated [GitHub OAuth App](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) for identity authentication.
Set the registered callback URL and `github_oauth.redirect_uri` to the same HTTPS URL.
The callback path is `/auth/github/callback`.
Keep the client secret in the server's private configuration.
GitHub API access remains inside TAuth during identity retrieval.

`GET /auth/github/start` accepts these query fields:

| Field | Contract |
| --- | --- |
| `tenant_id` | Specified tenant ID. Without it, `return_to` must identify one configured tenant origin. |
| `return_to` | Full product URL within one configured tenant origin. Required for session login and linking. |
| `operation` | `session`, `link`, or `oauth`. The default is `session`. |
| `oauth_request` | Current pending authorization request. Required only for `oauth`. |
| `popup` | `true` selects popup completion for session login or linking. |
| `correlation` | Random 32-byte base64url value. Required only with `popup=true`. |

The shipped helper creates these fields. Applications can call `getGitHubLoginUrl()` to obtain a full-page destination.
Call `startGitHubLogin({mode: "popup"})` from a user control to use a popup.
Use `operation: "link"` only with an active account session.
A popup failure rejects the returned promise and calls `onAuthError`.

The callback accepts GitHub's `code` and `state`, or a provider denial.
Both responses require one `iss` value equal to `https://github.com/login/oauth`.
A missing, empty, duplicate, or different issuer value returns HTTP 400 with `invalid_state` before the token exchange.
It checks the transaction and browser cookie before exchange.
Transactions expire after five minutes. Each callback can claim its transaction once.
A new login is necessary after an expired transaction, provider rejection, or ambiguous token exchange.
Do not resubmit an authorization code.

| Error | Meaning |
| --- | --- |
| `github_login_not_configured` | The selected tenant has no enabled GitHub provider. |
| `invalid_state` | The transaction is missing, expired, consumed, or bound to different browser or tenant inputs. |
| `invalid_return_to` | The destination is outside the tenant's exact origins. |
| `github_consent_denied` | GitHub did not approve the login. |
| `github_provider_rejected` | The token or identity response failed validation. |
| `github_verified_email_required` | GitHub did not return one verified primary email. |
| `user_not_allowed` | The verified email does not satisfy `allowed_users`. |
| `account_exists` | The identity belongs to another account in this tenant. |
| `account_disabled` | The account cannot authenticate or accept a link. |
| `invalid_oauth_request` | The pending authorization request is expired, consumed, or inconsistent with current client policy. |
| `store_failure` | A required transaction, identity, profile, or session write failed. |

Provider errors never contain provider response bodies or credentials.
Application access logs omit query strings. Configure external access logs to omit callback query strings too.

`identity_providers: [github]` on a resource scope requires a verified GitHub identity for that grant.
The consent page describes disclosure of the immutable user ID.
The signed claim has this shape:

```json
{"provider_identities":[{"provider":"github","provider_id":"9007199254740993"}]}
```

Validate the token's signature, issuer, audience, expiry, and scopes before reading this claim.
The Go validator returns typed `ProviderIdentities` records only after normal token validation.
A scope without `identity_providers` does not disclose the identity.
TAuth rejects code exchange or refresh when the required current identity is absent.
An existing token can disclose its signed identity until expiry.

Repository access requires separate authorization in the consuming application.
The consuming application owns repository credentials and permission checks.
TAuth does not request repository scopes or do repository operations.

Use these local qualification targets:

```bash
make test-github-config
make test-github-http
make test-github-oauth
make test-github-browser
make ci
```

These targets use deterministic local provider responses. They do not prove live GitHub connectivity.

For popup mode, `returnTo` must use the initiating page origin.
Both GitHub helpers reject another origin with `tauth.github_invalid_popup_origin` before window creation.
Full-page login can still return to another configured tenant origin.

OAuth login returns an HTTP 200 completion document before the browser navigates to consent.
The browser can send Strict session cookies to consent after this document loads.
The consent form policy lists only TAuth and the validated client return origin.

A consent grant records the disclosure policy for its requested scopes.
If `identity_providers` changes for those scopes, start a new authorization request and approve the new consent page.
Old codes and refresh tokens return `invalid_grant` when their policy differs from the current policy.
Pending login or consent requests also fail when their recorded policy changes.

The database upgrade adds an empty disclosure policy to existing OAuth records.
Those records cannot approve GitHub identity disclosure. New consent is necessary for that disclosure after the upgrade.
