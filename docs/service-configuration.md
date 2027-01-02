# Service and tenant configuration

TAuth reads service settings from YAML and active tenant revisions from its encrypted database.
The service file rejects a `tenants` field.
Owners create Apps and tenants through the [console](tenant-console-operations.md#tenant-management).

A provisioning client writes complete [tenant contributions](#provisioning-contributions) through the authenticated management API.
The [deployment guide](deployment.md) owns startup, transport, storage, and release procedures.

## Service settings

```yaml
server:
  listen_addr: ":8080"
  database_url: "${TAUTH_DATABASE_URL}"
  tenant_encryption_key: "${TAUTH_TENANT_ENCRYPTION_KEY}"
  enable_cors: true
  cors_allowed_origins: ["https://console.example.com"]
  enable_tenant_header_override: true
email_delivery:
  server_address: "${TAUTH_PINGWIN_ADDRESS}"
  connection_timeout_seconds: 3
  operation_timeout_seconds: 5
  key_setup_url: "${TAUTH_PINGWIN_KEY_SETUP_URL}"
```

The console origin must match the bootstrapped console tenant. Enable Apple or email/password for the reserved tenant with a private console provider profile. [Console sign-in configuration](tenant-console-operations.md#console-owner-sign-in)
The runtime adds active tenant origins to its CORS policy automatically.
Explicit non-tenant origins require `cors_allowed_origin_exceptions`.

Provider navigation and the Apple form callback do not require a Google origin in the application's CORS list.
The server encryption key must decode from base64 to exactly 32 bytes.

## Service field notes

The service YAML contains the server settings below and the required `email_delivery` block. It rejects the `tenants` field.

| Key | Purpose | Example |
| --- | --- | --- |
| `listen_addr` | HTTP listen address | `:8080` |
| `database_url` | Persistent service database DSN | `sqlite:///data/tauth.db` |
| `enable_cors` | Enable CORS for cross-origin UIs | `true` / `false` |
| `cors_allowed_origins` | Explicit CORS origins. Active tenant origins are added automatically | `["https://app.example.com","https://accounts.google.com"]` |
| `cors_allowed_origin_exceptions` | Allowed non-tenant origins that may appear in `cors_allowed_origins` | `["https://accounts.google.com"]` |
| `enable_tenant_header_override` | Allow explicit tenant selection for shared origins and non-browser clients | `true` / `false` |
| `tenant_encryption_key` | Base64 encoding of a 32-byte service encryption key | Service secret input |

The service operator owns the Pingwin endpoint. Tenants supply only their Pingwin API key and public page URLs.

| `email_delivery` key | Purpose | Example |
| --- | --- | --- |
| `server_address` | Host and port of the operator's Pingwin gRPC service. Every tenant sends through it. | `pingwin-grpc:50051` |
| `connection_timeout_seconds` | Positive deadline for the Pingwin connection | `3` |
| `operation_timeout_seconds` | Positive deadline for each send | `5` |
| `key_setup_url` | Optional HTTPS page where owners create a Pingwin API key. The tenant console links to it. | `https://pingwin.mprlab.com/` |

### Cookie and provider settings

Terminate HTTPS in the reverse proxy and keep the service port private. See [HTTPS](deployment.md#https).
Each tenant defines its cookie domain.
A shared domain such as `.example.com` permits cookies across matching subdomains.

An empty domain creates host-only cookies.
For localhost, keep the domain empty because browsers reject `Domain=localhost`.

SQLite URLs require an absolute path such as `sqlite:///data/tauth.db`.
Host-based forms such as `sqlite://file:/data/tauth.db` are rejected.
PostgreSQL accepts a standard DSN such as `postgres://user:pass@host:5432/dbname?sslmode=disable`.

For different browser and API origins, enable CORS and configure the permitted origins.
For the same origin, CORS can remain disabled.
Explicit non-tenant origins also require a matching `cors_allowed_origin_exceptions` entry.

Add each frontend origin to its tenant's `tenant_origins`.
Shared origins and native clients require explicit tenant selection.

Each tenant has a separate `jwt_signing_key` for HS256 session signatures.
Password credentials use normalized emails and salted Argon2id hashes for new passwords.
The native parser accepts the current Argon2id encoding and stored bcrypt hashes.

Startup reconciles configured password users with the persistent credential store, even while tenant password sign-in is paused.
A configured user removed from `password_auth.users` cannot authenticate after restart.

Browser Apple login requires `apple_oauth.enabled`, a Services ID, Team ID, Key ID, private key, and callback URI.
The private key uses PKCS8 ECDSA format.
Native Apple clients use `native_client_ids`.
Android apps use `android_redirect_uris`.

Account management requires the complete `email_delivery` block for email challenges.
Persistent identity is independent of `account_management.enabled`.
See the [application subject contract](application-subjects.md).

### Cookie modes

TAuth assumes HTTPS, and every cookie uses `Secure`, also for a loopback host.

A service with CORS selects `SameSite=None`.
A service without CORS selects `SameSite=Strict`.
Browser site rules still control whether requests carry cookies.

For local integration, keep the browser and API on one hostname with different ports.
A change between `localhost` and `127.0.0.1` changes the cookie site.
The [customer API example](../examples/tenant-app/README.md) requires the same cookie site and scheme.

## OAuth issuer and resource configuration

Enable the shared `oauth` block in service YAML and the tenant `oauth` block in its persisted configuration.

Each tenant that enables OAuth has its own issuer. The `issuer` value in service YAML is the origin of all issuers, and the tenant ID is the path of each one.
TAuth also puts the tenant ID before the paths of `authorization_endpoint`, `token_endpoint`, and `revocation_endpoint`.
All tenants share the login page, the consent page, and the verification keys.
For the tenant `product` and the next example, TAuth publishes these addresses:

| Item | Address |
| --- | --- |
| Issuer | `https://auth.example.com/product` |
| Metadata | `https://auth.example.com/.well-known/oauth-authorization-server/product` |
| Authorization | `https://auth.example.com/product/oauth/authorize` |
| Token | `https://auth.example.com/product/oauth/token` |
| Revocation | `https://auth.example.com/product/oauth/revoke` |
| Verification keys | `https://auth.example.com/oauth/jwks` |

The origin alone is not an issuer, and metadata without a tenant ID returns HTTP `404`.
Two tenants can register the same resource identifier. Each tenant can have that identifier only once.
A registration gives no authority over the endpoint: the protected resource accepts only the tokens of the issuer that it trusts.

The login page uses enabled Google, Apple, GitHub, and password providers.
It shows Apple only when `apple_oauth.redirect_uri` uses the [origin of the OAuth login page](usage.md#apple-sign-in-on-the-oauth-login-page).
TAuth requires authorization code with PKCE `S256`, one RFC 8707 resource, exact scopes, and an accepted redirect URI.

Registered native clients can declare a bounded loopback-port range.
Public clients can use a validated HTTPS Client ID Metadata Document.
Native metadata callbacks permit ports 1 through 65535 for a declared HTTP callback on `localhost` or a loopback IP address.
All other URI text must remain the same.
Each hostname and IP address needs its own declaration.
Dynamic Client Registration is unavailable.

See the [OAuth usage guide](usage.md#56-oauth-resource-authorization) for request and callback rules.
For MCP, set the resource identifier and each corresponding client grant to the full MCP endpoint URL.
See [MCP resource activation](oauth-operations.md#mcp-resource-activation) for existing tenants.

```yaml
oauth:
  enabled: true
  issuer: "https://auth.example.com"
  authorization_endpoint: "https://auth.example.com/oauth/authorize"
  token_endpoint: "https://auth.example.com/oauth/token"
  revocation_endpoint: "https://auth.example.com/oauth/revoke"
  jwks_uri: "https://auth.example.com/oauth/jwks"
  login_endpoint: "https://auth.example.com/oauth/login"
  consent_endpoint: "https://auth.example.com/oauth/consent"
  authorization_request_ttl: "5m"
  authorization_code_ttl: "1m"
  active_signing_key_id: "oauth-2026-08"
  signing_keys:
    - id: "oauth-2026-08"
      private_key_base64: "${TAUTH_OAUTH_ES256_PRIVATE_KEY_BASE64}"
  client_metadata:
    request_timeout: "3s"
    maximum_bytes: 5120
    minimum_cache_ttl: "1m"
    maximum_cache_ttl: "1h"

```

The next fragment illustrates the native tenant OAuth fields.
It is a field reference, not a service-file input.
[Provisioning contributions](#provisioning-contributions) use a separate resource schema.

```yaml
tenants:
  - id: "product"
    # The normal tenant fields and one issuer-page browser provider are also required.
    oauth:
      enabled: true
      access_token_ttl: "5m"
      refresh_token_ttl: "720h"
      consent_ttl: "720h"
      allow_client_metadata_documents: true
      resources:
        - identifier: "https://api.example.com"
          display_name: "Example API"
          scopes:
            - identifier: "documents:read"
              display_name: "Read documents"
              description: "Read documents from the Example API."
      clients:
        - id: "example-web-client"
          display_name: "Example Web Client"
          application_type: "web"
          redirect_uris:
            - "https://client.example.com/oauth/callback"
          grants:
            - resource: "https://api.example.com"
              scopes: ["documents:read"]
```

The signing keys must be PKCS8 P-256 private keys. TAuth signs new access tokens
with the `active_signing_key_id` and publishes all configured public keys. Add a
new private key, make it active, and replace the old entry with its PKIX P-256
`public_key` or `public_key_base64` value. Retain that verification-only entry
until every access token that uses it has expired. OAuth keys are separate from
tenant HS256 session keys.

The discovery document of each tenant is at
`/.well-known/oauth-authorization-server/<tenant-id>`. The complete endpoint and payload
contract is in [docs/openapi.yaml](openapi.yaml). Protected Go services
use [pkg/oauthvalidator](../pkg/oauthvalidator/README.md) to validate issuer,
signature, resource audience, expiry, and scopes.

## Provisioning contributions

A provisioning client sends one contribution for one tenant in the `provisioning` object of a configuration write.
The [provisioning procedure](tenant-console-operations.md#tenant-provisioning) describes credentials, generations, and activation.

The [OpenAPI contract](openapi.yaml) defines the envelope as `ProvisioningContribution`.
The `desired` object holds the normalized tenant resource. Its `kind` and `id` match the envelope, and its `version` is `1`.
The `outputs` object holds the resolved values for the output references in `desired`.

TAuth rejects unknown fields, unsupported kinds, missing outputs, and invalid tenant settings.
TAuth owns the mapping from the normalized resource to its native configuration.

The `tauth_github_tenant` kind requires enabled GitHub login and does not require Google configuration.
It uses the same tenant validation, private outputs, and OAuth disclosure policy as `tauth_tenant`.

A contribution cannot contain `allowed_users`. TAuth rejects the field as unknown and returns `422`.
The owner sets the list in [Allowed users](tenant-console-operations.md#allowed-users), and TAuth keeps it in the database. Each contribution keeps the stored list.
A new tenant permits all emails until the owner sets a list. If the tenant serves specified users only, set the list before you start the application.

Treat the contribution as a private value, because its outputs contain keys.

### Existing access and `allowed_users`

TAuth checks the active list each time a user uses existing access. For a user outside the list:

- TAuth does not renew the session. `/auth/session` reports no session, and `/auth/refresh` returns `401`. Both clear the session cookies.
- `/me` and the account endpoints return `403` with `error: "user_not_allowed"`. The user can still disable or erase the account.
- OAuth authorization requires a new sign-in, which the list refuses. Authorization codes and OAuth refresh tokens return `invalid_grant`.

A listed email gives access when it is the account email or the email of the account's password.

An issued session cookie or OAuth access token stays valid until it expires for services that validate it without a request to TAuth.
The TAuth route `/api/me` also reads only the session cookie.
The list does not delete sessions or OAuth grants. If you list the user again, credentials that have not expired can work again.
To end them permanently, [suspend the tenant](tenant-console-operations.md#activation-and-recovery) and activate it again. This ends the access of all users.

## Native tenant field reference

The following YAML illustrates native tenant fields and their nesting.
It is not an input to normal service startup or a production import command.
The current configuration authority is the owner database.

[Provisioning contributions](#provisioning-contributions) use a separate resource schema.
Consumer tests use the separate [fixture declaration](test-fixture.md#fixture-declaration).
The `tenants.import.yaml` examples record the former bounded migration input.

```yaml
tenants:
  - id: "demo"
    display_name: "Demo tenant"
    tenant_origins:
      - "https://demo.localhost"
      - "https://demo.example.com"
    google_web_client_id: "demo-client.apps.googleusercontent.com"
    google_native_client_id: "demo-native.apps.googleusercontent.com"
    google_native_clients:
      - platform: "ios"
        client_id: "demo-ios.apps.googleusercontent.com"
        redirect_uris: ["com.demo.app://oauth2redirect/google"]
      - platform: "android"
        acquisition_flow: "google_credential_manager"
        client_id: "demo-server-web.apps.googleusercontent.com"
    apple_oauth:
      enabled: true
      client_id: "com.demo.web"
      team_id: "APPLETEAMID"
      key_id: "APPLEKEYID"
      private_key_base64: "${APPLE_PRIVATE_KEY_BASE64}"
      redirect_uri: "https://auth.demo.example.com/auth/apple/callback"
    password_auth:
      enabled: true
      users:
        - email: "user@example.com"
          display_name: "Example User"
          avatar_url: "https://example.com/avatar.png"
          password_hash: "$2a$10$7EqJtq98hPqEX7fNZaFWoOhiG6MQT2Vjex6Dh2M1ngqRh5JalXH1V6"
    account_management:
      enabled: true
      password_signup:
        enabled: true
      email_verification_ttl: "30m"
      email_delivery:
        api_key: "${PINGUIN_TENANT_API_KEY}"
        email_verification_url: "https://demo.example.com/verify-email"
        password_reset_url: "https://demo.example.com/reset-password"
        password_link_url: "https://demo.example.com/link-password"
      password_reset_ttl: "15m"
    jwt_signing_key: "demo-signing-key"
    cookie_domain: "demo.example.com"
    session_cookie_name: "app_session_demo"
    refresh_cookie_name: "app_refresh_demo"
    session_ttl: "30m"
    refresh_ttl: "720h"
    nonce_ttl: "10m"
```

Each native Google client accepts optional `acquisition_flow`: `authorization_code` (the default on every platform) or `google_credential_manager`. Authorization-code clients retain their configured native audiences and redirect URIs, including Android. Credential Manager requires `platform: "android"`, a server/Web audience, and no redirects. All audiences for one normalized platform must select the same flow; conflicting flows are rejected before storage. Discovery and provider-management responses always include the effective flow.


Rules enforced at the tenant configuration boundary:

- IDs must use lowercase letters, digits, underscores, or hyphens (`demo`, `customer_b`).
- `display_name` is required so operators can distinguish tenants in logs.
- `tenant_origins` entries are validated and normalized as origins (scheme + host + optional port). Add every browser origin for this tenant, such as `https://app.example.com` or `https://localhost:8000`. If multiple tenants share the same origin, enable the header override and send `X-TAuth-Tenant`.
- `allowed_users` is optional. An absent list permits all emails. An empty list denies all logins.
  A populated list permits only the listed emails. The list also applies to [existing access](#existing-access-and-allowed_users).
- Login rejects an email outside `allowed_users`. Google and Apple browser redirects return `auth_error=user_not_allowed` to the verified frontend. JSON sign-in requests return `403` with `error: "user_not_allowed"`.
- Each tenant must configure at least one authentication provider. The provider can be browser Google, native Google, Apple, GitHub, or password login.
- `google_web_client_id` enables Google Identity Services. An optional `google_web_client_secret` and `google_web_redirect_uri` pair enables [Google web redirects](usage.md#google-web-redirect) for that client. The callback must use HTTPS, a lowercase host without the default port, and the exact path `/auth/google/callback`. Keep the secret in the encrypted tenant configuration. The [providers resource](tenant-console-operations.md#google-web-redirects) derives the callback from the customer API origin.
- `google_native_client_id` and `google_native_clients` enable the native Google endpoints. Each native Google client ID must be unique across tenants.
- `google_native_clients[].acquisition_flow` defaults to `authorization_code` for all platforms, including Android. Explicit `google_credential_manager` requires Android and rejects `redirect_uris`; its `client_id` is the server/Web OAuth audience, which can match this tenant’s `google_web_client_id`. Configure the Android package and signing certificate separately in Google. Discovery returns the effective `acquisition_flow` at the response and client levels.
- `apple_oauth.enabled` configures Apple for browser sign-in and provider lifecycle operations. `apple_oauth.native_client_ids` adds native Apple sign-in. Each native Apple client ID must be unique across tenants.
- `apple_oauth.android_redirect_uris` adds Apple sign-in for Android apps. List each exact app return address, such as `com.example.app:/apple`. The scheme must contain a period. TAuth rejects web addresses, userinfo, queries, fragments, and duplicates.
- Enabled Apple providers require a Services ID, Team ID, and Key ID. They also require a PKCS8 ECDSA private key and an HTTPS callback URI.
- Durations use Go's `time.ParseDuration` syntax, for example `15m` or `720h`. Zero or negative values are invalid.
- `cookie_domain` can be blank for host-only cookies. A specified value must be a valid registrable domain, for example `.example.com`.
- `password_auth.enabled` provides the default for password sign-in. Startup seeds configured password users even when the effective tenant policy pauses password sign-in.
  Persistent deployments keep credentials, refresh tokens, and profiles in the same database. Startup seeding reconciles the credential table, so users removed from `password_auth.users` can no longer authenticate after restart.
  Startup keeps inactive account credentials and profiles unchanged. An inactive configured account does not prevent startup or pending account disablement recovery.
- Tenant owners configure password policy in [Configuration](tenant-console-operations.md#password-policy). TAuth stores the policy under `password_auth.policy` in the tenant configuration. An empty policy accepts any nonempty password exactly as entered.
- TAuth stores owner [sign-in availability](tenant-console-operations.md#sign-in-availability) under `sign_in_policy`. Optional `google`, `apple`, and `password` booleans override the tenant's provider defaults. The console owns these overrides, and deployment contributions retain them.
- `account_management.enabled` enables the complete account lifecycle. `password_signup.enabled` requires account management.
- Owners can update native Google, Apple, password, and email-delivery settings through the [provider draft resource](tenant-console-operations.md#native-providers-and-email-delivery). Omitted fields preserve stored settings. Activate the configuration as a separate operation.
- `email_delivery` configures Pingwin for signup verification, password reset, password linking, and owner invitations. TAuth sends through the service's Pingwin endpoint. The API key selects the Pingwin tenant that supplies the sender and its SMTP relay, so an owner can use any SMTP relay through their own Pingwin tenant. A tenant cannot name a Pingwin address or deadline. TAuth adds the single-use token to the URL fragment of the matching public page.
- Set `email_delivery.password_invitation_url` to enable owner invitations for a password-enabled tenant. Select an exact configured HTTPS frontend origin. A loopback origin can use HTTP. The setup URL can contain a fixed query and must omit user information and fragments. The tenant frontend must serve the recipient page at that URL; TAuth does not host it. A version of the shared `mpr-password-auth` component with `mode="invitation-complete"` handles the token fragment and uses `POST /auth/password/invitation-acceptances`. A custom page can use the [`tauth.js` acceptance helper](usage.md#55-emailpassword-accounts).
- For invitation-only password access, set `password_auth.enabled: true` and `account_management.enabled: false`. Configure the invitation setup URL and Pingwin API key.
- To let existing password users reset a password independently, set `account_management.password_recovery_enabled: true`. This option defaults to false. It requires a Pingwin API key and a `password_reset_url` on an allowed frontend origin, with the same URL rules as an invitation. The verification and linking URLs are required for full account management. Public signup and authenticated account changes keep their own policy checks.
- The official Pingwin client is resolved through `go get github.com/tyemirov/pingwin@latest`. Its canonical send method is `/pingwin.NotificationService/SendNotification`; the integration test checks this literal wire path independently of generated server registration. Pingwin uses plaintext gRPC, so select a private network or approved tunnel and apply the operation deadline to each send.
- Pingwin delivers challenge tokens by email. Remove the obsolete `return_challenge_tokens` field from configuration.
- `session_cookie_name` / `refresh_cookie_name` must be specified for every tenant. Choose distinct cookie names for tenants that share a cookie domain, such as `app_session_notes` and `app_refresh_notes`.
- `nonce_ttl` defaults to `5m`.
- Configuration rejects the removed `allow_insecure_http` field. Stored tenants that contain it stay valid.
- Each account email page (`email_verification_url`, `password_reset_url`, `password_link_url`) must use HTTPS on a public domain or on one of the tenant's origins. A page on a loopback origin can use HTTP, such as `http://localhost:8081`.
- The Apple callback must use HTTPS on a public domain, because Apple does not accept `localhost`.
- The former bounded import expanded environment references such as `${TENANT_COOKIE_DOMAIN}` and `$TENANT_COOKIE_DOMAIN`.
  Runtime database reads do not expand tenant environment inputs.
  The native parser preserves Argon2id and bcrypt hashes as literal text.

The `internal/tenants` package validates complete tenant definitions before it returns domain objects.
Routing consumes these validated definitions:

- The resolver matches tenants by the request’s `Origin` header. Requests without an `Origin` header (or with an unknown origin) are rejected unless you enable the header override.
- Enable `enable_tenant_header_override` for non-browser clients or shared origins. TAuth then accepts a tenant ID or a frontend origin. Disable it only when every request uses one unique browser `Origin`.
- `internal/tenants.TenantMiddleware` attaches the resolved tenant to `gin.Context`.
  Handlers call `tenants.TenantFromContext` for the validated tenant configuration.
- Launch the server with `tauth --config=/path/to/service.yaml` after console bootstrap.
- For shared origins, set `data-tenant-id="tenant-a"` on the helper script tag.
  Alternatively, call `setAuthTenantId("tenant-a")` before `initAuthClient(...)`.
  The helper adds `X-TAuth-Tenant` only when a tenant ID is explicit.
  This header applies to `/auth/session`, `/me`, `/auth/*`, and logout calls.
  The helper does not add this header to application API requests.
  Restore hints are scoped by `baseUrl` and tenant ID.
- Refresh tokens, nonce pools, and the demo user store are keyed by tenant ID.
  Session JWTs contain `tenant_id`.
  Middleware rejects session cookies from another tenant.

## Configuration diagnostics

The `tauth doctor` command validates TAuth configurations and reports issues. Use it to verify your configuration before deployment or to audit multiple project configurations:

```bash
# Validate a single configuration
tauth doctor config.yaml

# Validate multiple configurations with cross-config checks
tauth doctor config.yaml other-config.yaml --cross-validate

# Output as JSON for CI/CD pipelines
tauth doctor config.yaml --json

# Check database connectivity
tauth doctor config.yaml --check-database
```

The doctor command performs comprehensive validation including:
- Configuration file syntax and structure
- Active database tenant requirements: lifetimes, signing keys, and origins
- CORS origin alignment with tenant origins
- Cookie scope isolation across tenants
- Cross-config validation (conflicting origins, shared signing keys)

The doctor reads active tenants from the bootstrapped database.
It requires the selected database and server encryption key.
See [preflight reports](usage.md#25-preflight-validation-pre-start) for redacted effective settings.
