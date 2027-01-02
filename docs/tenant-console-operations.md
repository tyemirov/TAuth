# Tenant console operations

F008 defines the tenant console delivery. F009 adds the owner database and console bootstrap.
The console tenant is `tauth-console`. Application tenants cannot change its configuration.
F026 adds Apple and email/password sign-in for console owners. Google is available after bootstrap. The service operator selects additional methods for the reserved console independently of application tenant settings.

## Production command contract

Use the [deployment guide](deployment.md#production-lifecycle) for the current production procedure:

```sh
make deploy
```

FWD completes missing preparation, publication, deployment, and verification through this one command.
The selected manifest retains the database and existing server encryption key.
The service applies the pending schema migrations at startup. The [database schema](deployment.md#database-schema) section lists the schema operation of each command.

## Service inputs

The [configuration reference](service-configuration.md) defines service fields.
The [deployment guide](deployment.md#https) defines HTTPS and database retention.

The service uses AES-256-GCM for stored secret values.
Each application secret binds its ciphertext to the tenant, secret ID, purpose, and encryption key ID.
The console configuration is encrypted in the database.
Owner accounts remain separate from application accounts.
Each owner binding contains the issuer, reserved console tenant ID, and authenticated subject.
The owner account ID remains the same after an email change.

## Bootstrap order

Production retains the console configuration in the database across releases.
Use this procedure to initialize the reserved console in a new installation.

1. Create a Google Web client for the console.
2. Add the exact console origin to the Google client's authorized JavaScript origins.
3. Add the same origin to `server.cors_allowed_origins`.
4. Create a private console tenant file with the fields below.
5. Supply the persistent database URL and encryption key through the service configuration.
6. Run the bootstrap command.
7. Start TAuth with the same service configuration.
8. Authenticate through Google in the reserved console tenant.
9. Send `PUT /api/management/owner-account` with the console session cookie.
10. Record the returned owner account ID for App administration and provisioning.

```yaml
id: tauth-console
display_name: TAuth console
tenant_origins: [https://tauth.mprlab.com]
google_web_client_id: REPLACE_WITH_GOOGLE_CLIENT_ID
jwt_signing_key: REPLACE_WITH_RANDOM_SESSION_KEY
session_cookie_name: tauth_console_session
refresh_cookie_name: tauth_console_refresh
session_ttl: 15m
refresh_ttl: 720h
account_management:
  enabled: true
  email_delivery:
    api_key: REPLACE_WITH_PINGUIN_KEY
    email_verification_url: https://tauth.mprlab.com/app/verify
    password_reset_url: https://tauth.mprlab.com/app/reset
    password_link_url: https://tauth.mprlab.com/app/link
```

This bootstrap example enables Google. The account management block holds the console's Pingwin API key and challenge pages. TAuth sends through the Pingwin endpoint in the service `email_delivery` block. Enable console email sign-in to use them.
The bootstrap command resolves environment inputs before it stores the console configuration.
Do not include the console tenant in the application tenant YAML.
Keep the console cookie domain empty. This value creates host-only cookies on the API hostname.

```sh
tauth --config service.yaml console-bootstrap --tenant-file console.yaml
tauth --config service.yaml
```

An identical bootstrap retry succeeds, also after an upgrade that changes the stored console format; the retry stores the console in the current format. A changed configuration fails with `management.bootstrap_conflict`.
A missing bootstrap record or an incorrect encryption key prevents service startup.
The `--tenant-file` option initializes the console or confirms the current configuration. Use a provider profile to update sign-in methods on a retained console.
On a new database, the bootstrap command first applies the schema migrations. On a retained database, each bootstrap command stops with `pending schema migrations` until the service has applied them.

## Console owner sign-in

The console header shows one icon per enabled sign-in method. The Google and Apple icons start their provider flows. The email icon expands the email and password form below the icons.

Owners who already manage Apps sign in, open **Sign-in methods** in the avatar menu, and select the method to add. Confirm with an enabled method already linked to the same owner, then complete enrollment. Each confirmation authorizes one enrollment attempt for the selected method and expires within five minutes. Open an email enrollment link while signed in to the owner account that requested it. Signing in independently with a new provider identity can create a separate workspace.

Configure Apple with a Services ID for the console and a Sign in with Apple key. Register the HTTPS callback on the API host. [Apple web setup](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web)

Configure Pingwin and the email challenge pages on the exact console origin to enable email sign-in, verification, and recovery. Set `signup_enabled: true` to let new owners enroll with email. With the setting off, existing owners can add email under **Sign-in methods**.

1. Stop the TAuth service that uses the retained database and back up the database and its encryption-key reference.
2. Prepare a private provider profile with the desired blocks. Keep its provider credentials in the private input location. The profile uses literal values.
3. Apply the profile with `tauth --config service.yaml console-bootstrap --provider-file console-providers.yaml`.
4. Restart TAuth and verify `apple_enabled`, `password_enabled`, and `password_signup_enabled` at `/.well-known/tauth-console`.
5. Open the console with an existing owner account. Link an enabled method, sign back in with it, and verify access to the same Apps. For email, also verify recovery through the delivered link.

```yaml
apple_oauth:
  enabled: true
  client_id: com.example.console
  team_id: APPLE_TEAM_ID
  key_id: APPLE_KEY_ID
  private_key_base64: BASE64_OF_APPLE_P8_FILE
  redirect_uri: https://api.example.com/auth/apple/callback
email_password:
  signup_enabled: true
  email_delivery:
    api_key: PINGWIN_API_KEY
    email_verification_url: https://console.example.com/app/verify/
    password_reset_url: https://console.example.com/app/reset/
    password_link_url: https://console.example.com/app/link/
```

The command applies the supplied blocks together and preserves the rest of the encrypted console configuration. It reuses existing owner records, signing keys, and sessions. Identical retries succeed. If an installation repeats `--tenant-file` during startup, update that private bootstrap input to match the applied settings before its next run.

## Console Google client replacement

Use `console-google-client-replace` to correct the console Google client ID.
The command changes only that field in the console configuration.
It encrypts the updated configuration and updates its digest.
It keeps console keys, owner bindings, application tenants, and sessions.
Existing sessions keep their original expiry. New Google login uses only the replacement client after restart.
The command requires an exact match with the current client ID.
An unchanged replacement or stale expected value fails without a configuration change.

1. Add the console origin to the replacement Google Web client's authorized JavaScript origins.
2. Stop all TAuth service instances that use this database.
3. Back up the database and its encryption-key reference.
4. Run the command with the current and replacement client IDs.
5. Update the private console bootstrap input with the replacement client ID.
6. Restart TAuth with the same database and encryption key.
7. Verify the client ID at `/.well-known/tauth-console`.
8. Complete Google login through the tenant console.

```sh
tauth --config service.yaml console-google-client-replace \
  --expected-client-id "$CURRENT_GOOGLE_CLIENT_ID" \
  --client-id "$NEW_GOOGLE_CLIENT_ID"
```

The command prints the console tenant ID and current Google client ID as JSON.
If the command fails, keep the service stopped and correct the reported input or database error.
If the receipt is lost, inspect `/.well-known/tauth-console` after restart before another replacement.
The original bootstrap input fails after replacement. An identical bootstrap with the new client ID succeeds.

For the local Compose stack, build the current source with `make up` before the procedure.
Stop the API with `docker compose -f local/compose.yml stop tauth`.
Keep the database volume. Run the replacement command through the Compose service:

```sh
docker compose -f local/compose.yml run --rm --no-deps tauth \
  --config /config/service.yaml console-google-client-replace \
  --expected-client-id "$CURRENT_GOOGLE_CLIENT_ID" \
  --client-id "$NEW_GOOGLE_CLIENT_ID"
```

Set `TAUTH_CONSOLE_GOOGLE_CLIENT_ID` in `.cache/tauth-local/runtime.env` to the new client ID.
Keep every other value in that file. Start the local stack with `make up`.
The API bootstrap address is `https://localhost:8082/.well-known/tauth-console`.
The console address is `https://localhost:8081/app/`.

## Owner resources

Send the exact console `Origin` on owner requests.
For `PUT`, also send `X-TAuth-CSRF: 1`.
The endpoint accepts the reserved console session cookie only.
Every verified console identity can create an owner account, regardless of login order or email spelling.
The stable console subject binding controls access. Email matches do not merge accounts.
No owner account has special tenant functionality.

Configure `admin.emails` in service YAML to grant access to `GET /api/management/accounts`.
Use the most recently verified email from a linked Google identity. Owners can use any linked sign-in method and retain directory access while that Google email is approved. An Apple or email/password credential with an approved address does not grant directory access on its own.
Successful Google confirmation for session-key export or adding a sign-in method also refreshes the verified email for the linked identity.
Configuration can list approved email spellings explicitly. An empty list grants no administrator access.
The account directory shows registered owners and supports `limit` and `cursor`.
Ordinary users and provisioning credentials cannot read the directory.
Administrators retain the same tenant ownership checks as all other users.

```yaml
admin:
  emails: [administrator@example.com]
```

`PUT /api/management/owner-account` returns `201` for creation and `200` for an identical retry.
`GET /api/management/owner-account` returns the current owner or `404` before provision.
Both resources use `Cache-Control: no-store, no-transform`.
Owner deletion fails while owned tenants exist.

## Acceptance records

Use `make test-console` for local CLI, HTTP, database, and encryption checks.
The HTTP tests use a TLS listener, SQLite, and an injected Google validator.
These tests do not prove live Google connectivity.
Record live Google qualification separately from software acceptance.

Production deployment uses the current manifest and retained database.
Deployment and live-provider evidence remain separate from release and publication records.

## App hierarchy

F017 established account → Apps → tenants as the ownership model.
App membership is required.
Each tenant and its App must have the same owner.
Tenant settings, accounts, and sessions remain isolated within each App.

## Tenant configuration storage

Runtime reads use encrypted database revisions without tenant environment expansion.
The service rejects the `tenants` YAML field, including an empty array.
New application tenants use the [management API](#tenant-management).
Consumer tests use the [isolated fixture tool](test-fixture.md).
The former import examples document historical data shapes only.

## Tenant management

F010 adds owner resources under `/api/management/tenants`.
The [OpenAPI document](openapi.yaml) defines the request and response fields.
All cookie requests require the exact console Origin. Mutations also require `X-TAuth-CSRF: 1`.
Send JSON with `Content-Type: application/json`.
Responses use `Cache-Control: no-store, no-transform`. A proxy that compresses a response changes its `ETag`, and TAuth rejects the changed value with `412`. The `no-transform` directive prevents that compression. CORS exposes `ETag` and `Location`.

Create an App with `POST /api/management/apps` and its `name`.
Create an active tenant with `app_id`, `name`, `application_origin`, and `google_web_client_id`.
The workspace supplies `app_id` from the selected App. The three tenant fields remain mandatory.
The App must belong to the current owner.
Use `GET /api/management/tenants?app_id=APP_ID` to list its tenants.
App reads return an ETag. App name updates require that ETag with `PATCH /api/management/apps/APP_ID`.
The workspace loads Apps automatically and shows every App with its tenant count.
Select an App to expand its tenant list. Select a tenant to edit its configuration.
The same nested list supports desktop and mobile layouts.
The compact layout uses the Smith MPR styling tokens.
The service generates the tenant ID, keys, cookie names, and session lifetimes.
Creation validates and publishes the complete configuration in one transaction.
A failed creation leaves no tenant record.
The optional customer API origin supports integration instructions and does not control creation.
A customer API origin must use HTTPS, because TAuth derives HTTPS callback addresses for it. Another scheme returns `422` with `management.api_base_url_https_required`.
Use one `Idempotency-Key` for each POST operation. Keep the same body and precondition on a retry.
A changed retry returns `409`. Successful creation returns `201` and a resource Location.
An owner can create up to 100 tenants. The service permits up to 60 recorded mutations per owner per minute.
Request bodies have a 32 KiB limit.

Collections use ascending opaque IDs, `limit` from 1 through 100, and `cursor`.
The default limit is 50. Send the returned `next_cursor` for the next page.
An empty `next_cursor` marks the last page.
Concurrent creation can change later pages. Each page remains owner scoped.

Read the configuration ETag before each configuration PUT or activation POST.
Read the tenant ETag before a metadata PATCH or suspension PATCH.
A missing precondition returns `428`. A stale precondition returns `412`.
Configuration PUT creates an immutable revision and applies it immediately to a tenant that is not suspended.
It preserves imported provider and account fields outside the editable Google, origin, lifetime, password policy, sign-in policy, and allowed users settings.
A failed configuration update preserves the previous revision and runtime.
Edits to a suspended tenant do not resume authentication.
Session lifetimes range from one minute through one hour. Refresh lifetimes cannot exceed 90 days.

### Password policy

Select a tenant, open **Configuration**, and expand **Email and password**. The console automatically saves valid edits in a configuration revision.
The `password_policy` object accepts `minimum_length` from zero through 1024 Unicode code points and an optional `require_character_mix` flag for uppercase, lowercase, a digit, and punctuation or a symbol.
An empty policy accepts any nonempty password exactly as entered. Omit `password_policy` from Configuration PUT to preserve it, or send `{}` to remove its requirements.
The console owns this setting. TAuth preserves it when a provisioning contribution changes other configuration. A contribution containing a policy is invalid.
The policy applies to password signup, invitation acceptance, recovery, changes, and linking. Existing passwords continue to authenticate after a policy change.

### Allowed users

To limit sign-in to specified emails, open **Configuration**, expand **Allowed users**, and turn on **Allow only listed emails to sign in**. Enter one email per line. The console saves a valid list when you leave the field, so a partial list does not end the access of other users. The section title shows who can sign in under the saved list.
The console does not save an empty or incomplete list. To stop all sign-ins, use **Pause authentication**.
When you turn the switch off, all emails can sign in.

Configuration PUT accepts an optional `allowed_users` field. Omit it to keep the current list, send `null` to remove the list, or send `[]` to permit no one. TAuth stores emails in lowercase. It returns `422` with `management.allowed_users_invalid` for an invalid or duplicate email.
An active list also applies to users who signed in before the change. See [existing access](service-configuration.md#existing-access-and-allowed_users).
Deployments do not change the list. A [provisioning contribution](service-configuration.md#provisioning-contributions) cannot contain `allowed_users`.

### Sign-in availability

In Configuration, use **Allow sign-in** under **Google sign-in**, **Email and password**, or **Apple sign-in**. Google and Apple require configured provider credentials. Email and password can be enabled before an invitation or signup creates the first account. Enter Apple credentials under **Apple sign-in** and invitation delivery in **Invitations**, or set both through the provider resource or the tenant's deployment contribution.

The switches control new sign-ins and credential actions. The tenant retains its client IDs, signing keys, password credentials, and invitation history. Existing sessions follow their normal refresh, expiry, and logout behavior. Apple provider events and revocation continue using the configured Apple credentials.
The Google and Apple switches apply to both browser and native sign-in.
Turning the Google or Apple switch back on removes that method's owner override, so the method follows its provider configuration again.

Keep at least one sign-in method available. The console locks a switch that cannot change and shows the reason under the method's title: missing Google or Apple credentials, or the last method that is on. A tenant that issues OAuth resource tokens requires Google web, email and password, or GitHub for the hosted authorization page. Use **Pause authentication** to suspend the tenant.

Configuration reads include a sparse `sign_in_policy` object and the effective `providers` list for that revision. Configuration PUT preserves the policy when the object is omitted and replaces its explicit overrides when the object is supplied. The optional `google`, `apple`, and `password` booleans override the configured provider defaults. An empty object returns all three methods to their configured defaults. Owner policy persists through deployment contributions. Select **Activate configuration** to apply a saved provider or deployment draft. Changes made during suspension become effective when the tenant resumes.

### Apple credentials

In Configuration, expand **Apple sign-in**. Enter the Services ID and the Team ID, and choose the `.p8` private key file that Apple provided. The console reads the Key ID from a file named `AuthKey_<KEYID>.p8`, because each Apple key has its own Key ID. For a file with another name, enter the Key ID. Optionally list native App IDs and Android return addresses, one per line.

TAuth derives the Return URL from the customer API origin as `<customer API origin>/auth/apple/callback`, because the customer API forwards that route to TAuth. The form shows the Return URL with a copy button; register it for the Services ID at Apple. Apple credentials require a customer API origin. Without one, the Apple form stays locked, and the section names the missing field. The form unlocks when the origin is saved. After Apple is configured, the console does not save an empty customer API origin, unless a deployment contribution manages the tenant. With Apple enabled, a change of the customer API origin changes the Return URL immediately, so register the new Return URL at Apple. Other configuration edits keep the stored Return URL. If a stored Return URL differs from the derived one, the form shows the URL that the next Apple credential save stores; register it at Apple first. A provisioning contribution keeps the Return URL that it supplies for a bound tenant.

The console saves when every required value is valid, after an edit is committed or Enter is pressed. Until then, it shows what is needed next to the field. The first save enables the Apple provider and stores all credentials together. Later saves send only changed values. The console reads the key file in the browser, checks that it is under 8 KiB and contains one `PRIVATE KEY` block, and sends it once. TAuth validates the key, stores it encrypted, and reports only that a key is saved. Choose a new file only to replace the key.

Each save creates a draft revision. Select **Activate configuration** to apply it. Activation allows Apple sign-in unless the owner turned the Apple switch off. While the draft is pending, the other Configuration settings stay locked. Further Apple and delivery edits create newer draft revisions. A tenant that has never been activated shows the Apple and delivery forms as read-only. A save that TAuth rejects because a deployment contribution owns the tenant, or because another kind of draft is pending, makes both forms read-only with the reason. The console clears any chosen key or typed API key at that point. Kept field edits save after activation unlocks the forms.

Leaving the tenant saves pending Apple and delivery edits first. If an edit is incomplete, cannot be saved, or is in a locked form, the console stays on the tenant and shows the field or the reason. Leaving again discards the edit.

### Google web redirects

1. Configure the tenant's Google web client ID, HTTPS customer API origin, and permitted HTTPS frontend origins.
2. Read `GET /api/management/tenants/{tenant_id}/configuration/providers`. Register the returned `google_web.redirect_uri` as an authorized redirect URI for that web client in Google Cloud. The customer API must forward both `/auth/google/start` and `/auth/google/callback` to TAuth with the public API host intact.
3. Use the [provider draft procedure](#native-providers-and-email-delivery) with a `google_web` object that contains the current `client_id` and its write-only `client_secret`. A missing HTTPS customer API origin returns `409`. A different client ID or an empty secret returns `422`.
4. Activate the draft and verify that Google sign-in is allowed. Confirm that the [start request](usage.md#google-web-redirect) redirects to Google with the registered callback.

The view reports `client_secret_configured`. Repeat the draft and activation steps to rotate the secret. Changing the web client ID clears the saved credential and requires a new draft. Changing the API origin changes the callback immediately, so register the new URI with Google before the move. Other edits preserve the secret. The Google sign-in switch controls redirects, Google Identity Services, and native sign-in together.

### Native providers and email delivery

Use `GET /api/management/tenants/{tenant_id}/configuration/providers` to read the latest provider revision and configuration ETag. The resource returns public [Google web settings](#google-web-redirects), effective native Google audiences, and public Apple, password, email-delivery, and OAuth settings. Apple and email keys appear only as `key_configured` booleans.

Send `PATCH` to the same resource with `If-Match` and the fields to change. Console sessions require the exact console Origin and `X-TAuth-CSRF: 1`. Provisioning bearer credentials require the current owner, App, tenant grant, and `configure` operation; reads require `read`. Bearer requests carry their authorization header without browser Origin or cookies. Credentials are checked again inside the shared mutation transaction.

- `google_native_clients` replaces the complete native Google audience list, including a standalone desktop audience previously configured through `google_native_client_id`. Omitting the list preserves it. Each entry accepts optional `acquisition_flow`, which defaults to `authorization_code` on every platform and retains configured code-flow redirects. Explicit `google_credential_manager` requires Android, a server/Web audience, and no redirects. All audiences for one normalized platform must use the same flow. Responses include the effective flow even when the input omitted it.
- `apple` accepts partial `enabled`, `client_id` (Services ID), `native_client_ids` (App IDs), `android_redirect_uris` (Android return addresses), `team_id`, `key_id`, and write-only `private_key` fields. The read-only `redirect_uri` is the derived Return URL. An Apple change without a customer API origin returns 409 `customer_api_configuration_required`. Omitted fields preserve stored values. Use the [owner sign-in switch](#sign-in-availability) to disable sign-in while keeping a configured Apple provider. TAuth owns the Apple network endpoints, scopes, and server-event settings.
- `password` accepts `enabled`, `account_management_enabled` and `recovery_enabled` booleans. The last setting permits existing password users to recover access independently of full account management. It defaults to false. Full account management includes password recovery. Existing signup policy and configured user records are retained.
- `email_delivery` accepts a write-only `api_key` and public challenge URLs including `password_invitation_url`. Omit the key to retain it. The service configuration owns the Pingwin address and deadlines, and a request that names them returns `400`. The view reports `key_configured` and, when the operator configures it, the `key_setup_url` page where owners create a Pingwin API key.
- `oauth` authorizes OAuth clients, such as MCP clients, for the tenant's protected resources. It accepts `enabled`, the three lifetimes, `allow_client_metadata_documents`, and `resources`. Use the [MCP endpoint procedure](oauth-operations.md#add-an-mcp-endpoint-to-a-tenant).

Unknown fields and explicit `null` values return `400`. Empty keys and invalid canonical tenant settings return `422`. Error responses, audit events, and retry receipts contain no key material.

A successful change returns `200` with one new encrypted draft revision and its ETag. Both console and bearer mutations are draft-only. Activate the returned revision through the existing activation resource with a fresh configuration ETag and `Idempotency-Key`; bearer activation separately requires `activate`. Provider edits preserve suspension. Failed runtime construction preserves the active revision and records the failed activation.

A valid no-op returns the existing revision. Missing preconditions return `428`; stale preconditions return `412`, including no-op requests. A pending draft can be edited only when the same provider resource created it. Unrelated pending drafts return `409 management.configuration_draft_conflict`. Contribution-bound tenants return `409 management.configuration_provisioning_bound`: existing credentials do not prove control of the contribution owner/ID tuple. Scoped reads remain available.

### Password recovery for invited users

In **Invitations**, expand **Delivery setup**. Enter the **Password reset URL** and enable **Allow password recovery**. The form saves automatically. Wait for **saved but not active**. In **Configuration**, review the draft and select **Activate configuration**.

For an application that uses invitation-only enrollment, enable email and password sign-in and configure Pingwin. In the provider draft, set `email_delivery.password_reset_url` to the application's reset page. Use HTTPS and an exact tenant frontend origin. A fixed query is allowed. TAuth adds the single-use token in the URL fragment. Set `password.recovery_enabled` to true, keep `password.account_management_enabled` false and activate the reviewed revision. The same email delivery key supports invitations and resets.

Verify the reset page with a test account. Confirm the user can set a new password and sign in to the original account. A successful reset request acknowledges receipt. Delivery and completion require their own checks. To suspend independent recovery, turn off `password.recovery_enabled` and activate that revision.

### Account invitations

Open the tenant's **Invitations** section. Until invitations work, **Finish invitation setup** lists each step and marks the completed ones:

1. **Allow email and password sign-in.** **Allow** turns on the sign-in method in place and saves the configuration.
2. **Add a Pingwin API key.** TAuth sends invitations through the operator's Pingwin service. In Pingwin, add your SMTP relay, such as Gmail, SES, or Postmark, and create an API key. When the operator configures a key setup page, **Delivery setup** links to it.
3. **Set the invitation setup URL.** Enter an HTTPS page on one of the tenant's frontend origins that serves the invitation form. A loopback origin can use HTTP.
4. **Activate the configuration.** **Activate** applies the latest saved revision in place and shows an activation error under the steps. A suspended tenant shows **Resume** instead.

**Add key** and **Enter URL** open **Delivery setup** in the same section, highlight the field, and state why invitations need it. Delivery setup saves when every value is valid, after an edit is committed or Enter is pressed, and creates a draft revision. A contribution-bound tenant shows that its deployment manifest manages the delivery steps. Serve the shared invitation form at the setup URL. For invitation-only access, keep public signup and account management disabled.

The API key field is write-only. The console sends a typed key once and clears the field after TAuth stores it, when the tenant changes, and when the page closes. Invitation edits preserve the password reset URL. The provider resource and deployment contribution also support email verification and account linking URLs through `email_delivery`.

Open the active tenant's **Invitations** section, enter the recipient email, and select **Send invitation**. TAuth records the invitation before requesting delivery and creates the credential at acceptance. The owner view shows the latest invitations and the recorded Pingwin outcome. A queued or sent result is evidence of transport handoff. Check the destination inbox for receipt.
The invitations resource reports `requirements`, every remaining step for the latest saved revision, and `enabled` for the active configuration. A saved change that awaits activation keeps the steps visible as **Apply saved invitation changes**. Existing invitation records remain visible.

The setup link expires after 48 hours and can be used once. The recipient selects a password and receives the normal application session after acceptance. For an expired invitation or a confirmed failure without a Pingwin notification ID, select **Send invitation** again to issue a fresh link. An application invitation to the same address also replaces such a failure. A request with the same idempotency key reads the existing invitation. A dispatch left in progress for more than one minute appears as uncertain. Use the Pingwin event log to reconcile it.

### Application invitations

Use **Invitations → Application invitations** to let a trusted backend register recipients and release their invitations for delivery. Only the tenant owner can change this permission. It starts off. The permission and credential apply immediately, independently of configuration revisions, provisioning, public signup, and password recovery.

1. Complete the [account invitation setup](#account-invitations) for the active tenant.
2. Select **Issue credential**. Store the value in the backend's secret store, then select **Clear credential**. TAuth shows it once. Closing the section, switching tenants, or signing out clears the field.
3. Configure the backend's Go invitation client with the HTTPS TAuth API origin, App ID, tenant ID, and invitation credential. Keep the credential out of browser configuration and logs.
4. Turn on **Allow application invitations**. The backend can register a recipient for 24 hours. **Registered · email pending** means TAuth has reserved the address. Only release creates the single-use setup link and requests email delivery. The 48-hour link lifetime starts at release.

Turn off **Allow application invitations** to pause registrations and releases. The backend can still read its own invitation status. **Revoke credential** removes that access too. **Rotate credential** immediately replaces the current credential. Use it if the first response was lost. Update the backend's secret store after rotation. The replacement credential can resume the same requests. These actions leave released links subject to the tenant's sign-in policy and the original expiration.

The owner API uses `GET /api/management/tenants/{tenant_id}/application-invitations` to read the permission, credential status, and version. Send `POST` to the same resource with the owner session, console Origin, `X-TAuth-CSRF: 1`, the current ETag in `If-Match`, and a new `Idempotency-Key` for each decision. The JSON body has one `action` field. Use `enable`, `disable`, `rotate` (including initial issuance), or `revoke`. Replaying the same request returns the recorded metadata. Only a new rotation returns the credential. On `412`, read the current state and review the change again.

### Application origins

Production addresses require HTTPS and DNS hostnames.
DNS ownership verification is not a creation or activation prerequisite.
The optional origin-proof API records DNS evidence without controlling activation.
The service rejects reserved console hostnames and hostnames that another active tenant uses.
Local development permits the frontend origins `localhost`, `127.0.0.1`, and `::1` with HTTP or HTTPS. The customer API origin requires HTTPS.
Creation detects these local addresses and enables the tenant-header setting.
Each local request must send the exact tenant ID in `X-TAuth-Tenant`.
New tenants have distinct session and refresh cookie names.

### Activation and recovery

Run one TAuth instance with the control database.
The service serializes management mutations and locks the database bootstrap row for each transaction.
Activation validates the complete candidate revision and builds all runtime consumers before commit.
Those consumers include origin resolution, CORS, providers, cookies, account policy, email delivery, and OAuth policy.
The transaction then commits the active revision and activation record.
A successful commit is followed by one runtime pointer replacement before the response.
An existing request retains its original snapshot until completion.
The service closes retired email clients after their last request completes.

An invalid activation returns a typed error with an activation resource in `details.activation`.
Its Location identifies the stored failed activation. The previous active revision remains in use.
A crash before commit leaves the previous revision active.
A crash after commit restores the committed revision on restart.
Multiple service instances require a separate revision-distribution design.

Startup and runtime publication apply the same CORS allowlist validation.
Each explicit service origin must belong to an active tenant or an explicit service exception.
An origin replacement or suspension that breaks this rule returns `422` before publication.
The previous tenant state and active revision remain in use and remain valid after restart.
The runtime adds active tenant origins automatically, so application origins do not need duplicate entries in service configuration.

Before a change that removes an explicitly listed application origin:

1. Remove that application origin from `server.cors_allowed_origins`. Keep the console origin in the list.
2. Restart the service with the corrected service configuration.
3. Read the current resource ETag.
4. For activation, use a new `Idempotency-Key` for the corrected attempt.
5. Retry the tenant change.

Set tenant state to `suspended` with PATCH to stop new authentication and refresh requests.
The service publishes a snapshot without that tenant and waits for requests from retired snapshots.
It then revokes tenant refresh sessions, OAuth refresh grants, consents, and authorization codes.
A successful suspension response means those revocations are completed.
If suspension returns `503` or the request is canceled, read the current tenant ETag and retry the suspension.
Activation returns `409` until pending suspension completes.
Startup completes revocation for every suspended tenant before it accepts requests.
Activation can restore a suspended tenant, but revoked refresh credentials remain invalid.

Offline validators can accept an issued access token until its expiry.
For managed session cookies, that limit is the session lifetime at issuance, at most one hour.
Imported tenants retain their configured lifetime. OAuth access tokens retain the issuer's configured access-token lifetime.
Suspension does not make an offline validator contact TAuth.
Audit records contain resource identifiers, revisions, operations, results, and times. They contain no session keys or provider secrets.


## Tenant provisioning

A provisioning client configures tenants through the authenticated management API.
It sends [provisioning contributions](service-configuration.md#provisioning-contributions). FWD does not provision tenants.
Record the client version and the TAuth version with the provisioning evidence.

Create credentials through `/api/management/provisioning-credentials` with the owner cookie, console Origin, and CSRF header.
Supply `app_id`, a name, permitted operations, explicit tenant IDs, and the `allow_create` grant.
Every granted tenant must belong to that App. Newly provisioned tenants inherit the credential's App.
Operations are `read`, `configure`, `activate`, `suspend`, and `proofs`.
A creation grant adds each created tenant to that credential's tenant grants.
The service stores a digest and shows the generated token once.
A repeated creation request returns metadata without the token. Revoke a lost token and issue another.
DELETE revokes the credential. GET returns metadata only.

The client sends `Authorization: Bearer <token>` to the TAuth service origin, without browser cookies or Origin.
Store each token in the client's private configuration.
Assign each contribution the credential for its destination App.
Keep credentials for removed contributions until their tenant suspension succeeds.
Never place the token in a manifest, public output, URL, or browser configuration.

Credential creation and initial provisioning share the owner mutation budget.
If the service returns `management.mutation_rate_exceeded`, wait for the one-minute budget to expire.
Then repeat the unchanged operation.

B106 passed the [installed release qualification](production-release-qualification-2026-09-30.md) with Gateway v5.0.0 and sealed TAuth v2.2.6.
That dated record describes the earlier cutover.
Current deployment uses the [production lifecycle](deployment.md#production-lifecycle).
Publication and live Google qualification retain separate evidence records.

The client sends an exclusive `provisioning` configuration object with the contribution and application generation.
A machine request with the console shape or a null `provisioning` value returns `422`.
In a contribution, `account_management.return_challenge_tokens` can be omitted or set to `false`.
The API rejects `true`, `null`, and other value types.
The field has no native configuration or runtime representation. Challenge tokens remain available only through email delivery.
Activation uses the shared management activation service without a DNS ownership prerequisite.
Provisioning writes keep the stored `allowed_users` list. A contribution that contains the field returns `422`.
An identical generation and contribution retain the configuration revision.
A changed contribution at the same generation fails. A console edit causes a revision conflict.
A provisioning client cannot overwrite that edit or reactivate a suspended tenant.
Existing validator keys and cookie settings must match the active tenant contract.
Provisioning writes keep `require_tenant_header` from the active tenant configuration.
This rule applies to the first write after import and to later generations.
For a tenant without an active revision, loopback origins set it to `true`.
Loopback origins still control origin validation for each configuration write.
Advanced provisioning integrations can retain their existing API topology without the console API-base field.
Public console integration setup requires that field before it can produce complete settings.

Use the [production command contract](#production-command-contract) for deployment.
Deployment retains existing console ownership, application tenants, and credentials.
Record publication, deployment, and live-provider qualification results separately.

The operator supplies the service settings, which include the database URL and the encryption-key input.
`validate-service-config` validates that file without database access.
Normal startup requires the bootstrapped database and its encryption key.
A later deployment failure does not reverse a committed tenant revision.
Retry the management request with its persisted contribution binding and activation receipt.


## Browser workspace

The Pages artifact serves the tenant workspace at `/app/`.
It preserves the documentation homepage and `/tauth.js`.
`/app/runtime.json` selects the separate HTTPS API origin.
The browser reads `/.well-known/tauth-console` for the reserved tenant, Google client ID, and enabled owner sign-in methods.
The returned console origin must match the page origin exactly.
Change the public runtime file before artifact publication when the API hostname changes.
Never put a session key or provisioning credential in this file.

The workspace uses the pinned MPR-UI account controls, footer, and theme controls.
The footer offers Light, Sunrise, Dark, and Forest palettes. The selected palette applies to the workspace, header, and footer and remains active through header updates. The browser remembers the selection and synchronizes open console pages. If saving fails, the workspace keeps the previous palette and shows an error.
The destination owner sees imported tenants after signing in with a linked method.
Another owner starts with an empty collection and can create a tenant from the three required fields.

Tenant navigation shows one label per tenant.
The label is the display name when present, or the tenant ID when the display name is empty.
The mobile selector and detail heading use the same label.
The detail view also shows the tenant ID.

The workspace shows loading status and request errors. Anonymous visitors see the product introduction and a link to the public homepage.
The workspace shows authentication status as text.
A tenant with no active configuration cannot accept sign-ins, even when all required inputs are present.
A suspended tenant requires Resume tenant before authentication can continue.

Tenant and section selection use the URL fragment, which works on GitHub Pages without a route rewrite. The `section=integration` destination selects Configuration and expands **Browser and backend integration**.
Anonymous bootstrap preserves bookmarked App, tenant, and section destinations through login.
Sign-out clears the destination from an established session.
The service authorizes each selected tenant before its details appear.

Configuration shows **Application** and each sign-in method in separate rows. The Application row contains frontend origins, the customer API origin, and local development settings.
The **Google sign-in**, **Email and password**, and **Apple sign-in** rows each show their **Allow sign-in** switch. Expand **Google sign-in** for the web client ID and the authorized JavaScript origins. Expand **Apple sign-in** for the Apple form, which shows whether a private key is saved. **Invitations** contains [application invitations](#application-invitations), delivery setup, invitation sending, and the invitation list. The delivery form stays locked until the tenant has a frontend origin. **Send invitation** stays disabled until the address is complete and has no open invitation.
Google sign-in, email and password, Apple sign-in, session settings, and browser and backend integration stay collapsed until selected.
Browser and backend integration contains code examples, session-key export, and setup checks.
Valid Configuration edits apply automatically unless the tenant is suspended.
The console checks each Configuration edit before it sends the change. If a value is incomplete or conflicts with another setting, the edit stays on the page and the console shows what the field needs next to it. Leaving the tenant opens that field. When the owner completes the other setting, the edit saves without another change.
The session lifetime is a number of minutes, and the refresh lifetime is a number of hours. An unchanged field keeps its exact stored duration. The console removes a trailing slash and repeated lines from origins when the owner leaves the field.
**Local development** stays on while an origin uses localhost.
App and tenant names persist automatically. The name is the only inline metadata input.
TAuth still validates every change. The workspace shows request failures and the conflicts that only TAuth can detect, such as an origin that another tenant uses. Automatic saves do not produce success announcements.
Transient failures retry without discarding edits.
The workspace updates on a timer, on reconnect, and when the page becomes visible.
It has no manual save, refresh, or reload buttons.

The avatar menu includes **Sign-in methods** when Apple or email sign-in is enabled. The console saves pending workspace edits before sending the owner to Apple for enrollment or confirmation. If a save fails, the edits remain in the workspace and the redirect waits for a retry.
**Admin** opens the account-directory modal for authorized administrators.
The modal loads its account list automatically. Escape or Close returns focus to the avatar.
Administrator access does not change tenant ownership or grant access to another workspace.

The Google form lists the exact Authorized JavaScript origins.
Other imported provider settings remain in the stored configuration.
Creation requires a name, application origin, and Google OAuth client ID. The optional environment describes the tenant's intended use, such as Web production or Mobile test.
The Create button stays disabled until all three fields are valid. The dialog names the next field to complete. **Create App** works the same way for its name.
A successful creation makes the tenant active without another action.
The heading shows the App and tenant names beside their respective icons. The tenant's environment appears when set. Each pencil icon edits its name inline.
Enter, Escape, or focus departure finishes a valid edit. Leaving an empty name restores the saved name. Failed edits remain available for correction.
The authentication status control pauses or resumes authentication. Pause requires confirmation.
Configuration contains bounded session lifetimes. Select **Copy** beside the immutable **Tenant ID** to copy it to the clipboard.
The footer contains the Documentation link.

Background updates preserve pending edits.

Only fields that the user changes replace their stored values.
The latest accepted edit wins for each field.
Concurrent changes to untouched fields remain intact.
Validation errors apply only to the input version that produced the request.
Newer input retries automatically after an older request fails.
Temporary request failures, including rate limits, also retry automatically.

Account and tenant changes cancel pending requests and clear protected page state.

`make test-console-browser` drives Chromium against the real TLS service and test database.
Google token validation, DNS, the setup-check network destination, and the expiry clock are injected for routine acceptance.
`make test-console-pages` builds and checks the static artifact.
Live Google qualification and Pages publication remain separate operations.

## Application integration and key export

**Browser and backend integration** reads the active revision. Accepted configuration edits update the public snippets automatically.
The generated browser page uses `https://tauth.mprlab.com/tauth.js`, an explicit tenant ID, and the customer API origin.
The [customer application example](../examples/tenant-app/README.md) supplies the complete proxy and validator instructions.
The browser and customer API must share a cookie site and scheme.
Their origins can differ. The TAuth service origin can belong to another site.
The proxy converts upstream cookies to host-only cookies on the customer API.
Google uses the browser frontend origin as its authorized JavaScript origin.
This first integration uses the Google credential callback and nonce exchange. It does not require a Google redirect callback URL.
See the [Google JavaScript reference](https://developers.google.com/identity/gsi/web/reference/js-reference) for the nonce and callback fields.

The disclosure shows session-key export for each active tenant. Backend settings require a customer API origin. Setup checks require a public HTTPS customer API origin and local development turned off in the active revision. The Google browser example also requires enabled Google web sign-in with a client ID.
Key export uses the active revision, including when a newer configuration is not active.
Draft and suspended tenants cannot export a key.

Public settings contain the tenant ID, API origin, cookie name, and session lifetime. With Google web sign-in enabled, they include the Google client ID and browser example.
They contain no session key, provisioning credential, or provider secret.
The backend receives the session key as base64. Decode it before validator construction.
Base64 is transport encoding and does not encrypt the key.
A session key permits token signing. Keep it in the backend secret store.

`POST /tenants/{id}/reauthentications` creates a five-minute transaction for `session-key-export`.
The transaction binds one owner account, tenant, active revision, and export operation for five minutes.
The owner confirms with a currently enabled method linked to that account.
Google supplies a new ID token with the transaction nonce.
Email/password verifies the linked credential at `/auth/account/password/confirmations`.
Apple verifies an account-bound authorization started at `/auth/account/apple/authorizations`.
If pending edits save a new active revision before the Apple redirect, start a new export for that revision.
For email and Apple, the browser submits the confirmation cookie and transaction ID to `POST /tenants/{id}/key-exports`.
An expired or consumed transaction, different owner or tenant, or changed active revision prevents export.

Provisioning credentials cannot create or read authentication transactions or key exports.

The first successful export response contains `session_key_base64` and uses `Cache-Control: no-store, no-transform`.
The resource Location, audit event, and idempotent retry contain metadata only.
If the first response is lost, start a new authentication transaction.
The workspace clears the displayed key on dismissal, expiry, tenant change, page exit, or logout.
It rejects late authentication and export responses after those transitions.
It stores no key in browser storage or URLs.

## Setup checks

`POST /tenants/{id}/setup-checks` accepts the active revision and its ETag.
The request cannot supply a destination URL, path, protocol, header, or credential.
The service uses the verified active API origin and a configured frontend origin.
Local development configurations cannot run server-side checks.

The checker resolves DNS once and rejects private, loopback, link-local, reserved, and mixed public/private answers.
It pins the accepted address for TLS connections and verifies the destination hostname.
It uses HTTPS, a three-second deadline, and a 16 KiB response limit.
It follows no redirects and uses no environment proxy.
It sends no owner cookie, session key, or provisioning credential.

The fixed checks require these results:

| Route | Result |
| --- | --- |
| `POST /auth/nonce` | `200`, exact credentialed CORS, and a nonce issued for this tenant. |
| `GET /me` | `401` with exact credentialed CORS. |
| `GET /private` | `401` with exact credentialed CORS. |

The checker consumes the returned nonce through the tenant nonce store.
It records the tenant, revision, time, state, and bounded evidence codes.
It does not store response bodies, cookies, DNS addresses, or secrets.
A retry returns the same result without another probe.
The disclosure shows the latest result for the active revision.
A new active revision requires a new check.

A successful setup check does not prove Google sign-in or protected application authorization.
Complete the browser acceptance steps separately.

## Session key replacement

Key replacement is an explicit operator cutover with one current key.
The operator supplies a new key to TAuth and every downstream session validator.
The CLI creates a new draft for a suspended tenant and does not activate that draft.
The owner must activate the new revision after backend installation.
Earlier revisions cannot be selected for activation.
The audit operation records the owner, tenant, and new revision without the key.

1. Stop tenant changes in the console and provisioning clients.
2. Record the owner ID, tenant ID, latest revision, and affected backend instances.
3. Put protected application routes into maintenance and stop traffic to all old validator instances.
4. Suspend the tenant and wait for a successful response.
5. Stop the TAuth service and back up the database with its encryption-key reference.
6. Generate a new key in the operator secret store. Use at least 32 random bytes encoded as hexadecimal text.
7. Base64-encode that exact text for transport. Keep the encoded value in a private operator input file.
8. Run the command below with the recorded owner, tenant, and latest revision.
9. Install the same base64 value as `TAUTH_SESSION_KEY_BASE64` in every backend instance.
10. Replace all old validator instances before you resume protected traffic.
11. Restart TAuth and sign in to the console.
12. Resume the tenant with the new revision.
13. Confirm that an old session token fails validation and a new Google login reaches the protected API.
14. Run a new setup check and resume application traffic.
15. Keep provisioning paused for this tenant. Its earlier contribution revision must not overwrite the operator change.
16. Remove the temporary key input and record the cutover result without secret values.

```sh
tauth --config service.yaml tenant-key-replace \
  --owner-id "$OWNER_ID" --tenant-id "$TENANT_ID" --revision "$REVISION" \
  < replacement.key.b64
```

The command rejects an active tenant, incomplete suspension, different owner, stale revision, invalid key, or unchanged key.
It reads the key from standard input and prints a secret-free draft receipt.
If any step fails, keep the tenant suspended and the customer routes in maintenance until the installation is completed.
Manual key replacement creates a deliberate provisioning revision conflict for a provisioned tenant.
This delivery does not provide an operation to adopt a conflicting producer revision.
Console management remains available after the cutover.

The new active revision uses only the replacement key.
Every validator must reject the previous key after the cutover.
Suspension revokes refresh credentials before this operation.

Ordinary logout removes the browser cookies and revokes the addressed refresh credential.
A copied access cookie can remain valid at an offline validator until its original expiry.
Managed session lifetimes range from one minute through one hour. Imported tenants retain their configured lifetime until changed.
Suspension alone has the same offline access-cookie limit.
Key replacement ends that acceptance when every validator uses the new key.

## Production delivery record

Local issue acceptance and production operations have separate records.
Do not use deterministic Google fixtures as evidence of live-provider connectivity.
Record these inputs before production work:

| Input | Required record |
| --- | --- |
| TAuth release | Exact released version and source revision. |
| FWD runtime | Installed version used for the operation. |
| Website artifact | Image digest, Pages repository, `gh-pages` publication, and selected release marker. |
| Console Google client | Client ID, exact JavaScript origin, and provider project reference. |
| Service | Database URL reference, encryption-key reference, API origin, and one runtime instance. |
| Destination owner | Verified Google identity, stable console subject, and resulting owner account ID. |
| Retained data | Existing cutover receipts, tenant inventory, and validator references. |
| Provisioning credential | Secret-store reference, owner, operations, and tenant grants. |
| Customer acceptance | Frontend origin, API origin, Google client, tenant ID, and backend release. |

Run `make deploy` and record the following evidence for the selected version. See [the production command contract](#production-command-contract).

- Release evidence identifies the exact FWD version, TAuth version, website artifact, and selected release marker.
- Retention evidence identifies existing receipts, owner identity, tenant inventory, and preserved tenant settings.
- Deployment evidence identifies the database configuration, single runtime instance, health checks, and repeated resource convergence.
- Website evidence identifies the `gh-pages` publication, public `/.mprlab-release.json` marker, API origin, and console bootstrap response.
- Software acceptance covers isolated ownership, immediate tenant authentication, protected access, refresh, logout, cookie attributes, and denied origins.
- Live Google qualification records provider connectivity and the destination owner's public console login separately.

B143 removed the completed data-transfer tools.
Existing completion receipts remain historical evidence.

A failed check leaves the associated production record incomplete.
Keep tenant changes frozen if database retention or deployment verification fails.
Correct the current contract before retry. Do not restore runtime tenant YAML as a second configuration authority.

## September 27, 2026 local correction record

B093 removes the personal-email and first-owner enrollment rules.
F016 adds the configured administrator account directory and keeps every workspace owner-scoped.
I213 moves migration code outside the application into a separate deployment executable.

The local GORM schema cleanup removed the obsolete first-owner column and foreign key.
A comparison of all 33 database tables found no changes to other stored values.
The local database contains one existing console account and no application tenants at this checkpoint.
The updated local stack is active at `http://localhost:8081/app/`.
Its console uses the operator-selected Google client ID `212947889486-vr99ionvvoie1ke2ee8qelv34oglseoj.apps.googleusercontent.com`.
The administrator email list contains the two spellings approved by the operator.

Focused HTTP, deployment migration, Chromium, and full `make ci` checks passed.
The operator previously confirmed live Google authentication. A new live session after this update is not part of automated acceptance.
The production tenant transfer, production administrator configuration, release, publication, and deployment have not run in this correction.
The current production command contract supersedes this historical manual cutover procedure.
