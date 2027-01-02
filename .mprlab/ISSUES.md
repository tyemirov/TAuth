# ISSUES

Completed implementation entries are in the [archive](ISSUES-ARCHIVE.md).
Planning and recurring entries stay in this tracker with unresolved work.

## BugFixes

- [ ] [B175] (P1) Keep the Android Credential Manager flow in provisioning contributions
  `nativeClientResource` in `internal/deploymentconfig/contribution.go` has no `acquisition_flow`. A contribution for a tenant with `google_credential_manager` changes that client to `authorization_code` without an error, so the Android app can no longer use Credential Manager. The new provisioning binding also prevents a correction through the provider resource.
  Requirements: Let a contribution set the flow. Do not change the flow of an existing client without an explicit value.
  Evidence: On v2.2.54, `ResolveContribution` accepted an Android client without redirects and returned an empty flow.

- [x] [B174] (P1) Keep the sign-in restriction in provisioning contributions
  A new contribution for a tenant with a stored `allowed_users` list removed that list, so all emails could sign in.
  Requirements: Keep the stored list for each contribution. Let only the owner configuration change the list.
  Decision: The database is the only source of the list. A contribution cannot contain `allowed_users`, because a deployment could then restore a user whom the owner removed.
  Resolution: A provisioning write keeps the stored list. TAuth rejects a contribution that contains `allowed_users` with `422`. F033 adds the owner setting.
  Validation: `TestConsoleProvisioningKeepsAllowedUsers` saves each value as the owner and signs in two users on the OAuth login page before and after the next contribution. `TestConsoleProvisioningRejectsAllowedUsers` verifies that a contribution with the field changes nothing.
  Remaining: A new tenant permits all emails until the owner sets a list. The MailGoblin setup runbook puts the list in its first contribution and must change.
  Changed files: `internal/controlplane/provisioning.go`, `cmd/server/provisioning_allowed_users_test.go`, `docs/service-configuration.md`, `docs/tenant-console-operations.md`, and `CHANGELOG.md`.

- [x] [B173] (P1) {B172} Keep the shared JWKS request after the first request is cancelled
  `pkg/oauthvalidator` used the context of the first request for the JWKS request that concurrent validations share. When that client disconnected, the validator cancelled the JWKS request and stored the error. All waiting requests, and new requests that needed the refresh in the next five seconds, failed although the key source was healthy.
  Requirements: Make the shared JWKS request independent of the cancellation of any single request. Limit its time, also for a caller-supplied HTTP client without a timeout. Return the cancelled request promptly. Keep one shared request and the five-second refresh limit.
  Resolution: The validator gets the keys in a separate goroutine that does not use the context of any request. Each request, including the first, waits for the result or for its own cancellation. The `Timeout` of the configured HTTP client limits the JWKS request. A client without a `Timeout` gets a limit of five seconds.
  Validation: The tests in `pkg/oauthvalidator/refresh_test.go` cover the cancelled first request, a waiting request, a later request, the time limit, the isolation from request values, and recovery after a missing context. Before the fix, the cancellation tests failed with `context canceled` and the time-limit test never completed. `make test-oauth-validator`, `make test-github-oauth`, and `make lint` passed.
  Changed files: `pkg/oauthvalidator/validator.go`, `pkg/oauthvalidator/refresh_test.go`, `pkg/oauthvalidator/README.md`, and `CHANGELOG.md`.

- [x] [B172] (P1) Report an unavailable key source from the OAuth validator
  An independent review of the NameSignal MCP endpoint found that `pkg/oauthvalidator` returned `ErrInvalidToken` when it could not get the signing keys. During a key outage, a protected resource rejected valid tokens with HTTP 401, asked users to sign in again, and could not log the cause.
  Requirements: Return a distinct exported error when the key source is unreachable, returns a status other than 200, or returns a malformed document. Keep `ErrInvalidToken` for invalid tokens, including an unknown key ID from an available key source.
  Resolution: The validator returns `ErrKeySourceUnavailable` with the cause as text. Requests that wait for a refresh and requests in the five seconds after a failed refresh receive the same error. Expired keys that the validator cannot refresh yet also give this error. Cached keys remain in use during an outage until they expire.
  Validation: The tests in `pkg/oauthvalidator/key_source_test.go` failed with `oauthvalidator.invalid_token` before the fix and pass after it. They send requests to a local HTTP key server. `make test-oauth-validator`, `make test-github-oauth`, and `make lint` passed.
  Remaining: NameSignal, LLM Proxy, and MailGoblin must update TAuth and handle the new error. They return 401 for it until then.
  Changed files: `pkg/oauthvalidator/validator.go`, `pkg/oauthvalidator/key_source_test.go`, `pkg/oauthvalidator/README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, and `Makefile`.

- [x] [B171] (P0) Register the LLM Proxy MCP endpoint in the production tenant
  LLM Proxy v1.12.49 advertises `https://llm-proxy-api.mprlab.com/mcp` as its OAuth resource. The production `llm-proxy` tenant still registered the bare origin, so TAuth rejected each Claude Code connection with `invalid_target`.
  Resolution: Saved and activated revision 2 of the tenant through the management API on 2027-01-01. All other visible settings stayed the same. The tenant now has a provisioning binding, so the console no longer accepts provider edits for it.
  Validation: Before the change, live TAuth accepted only the bare origin. After the change, `make test-live-mcp-oauth` passed for Claude Code and Codex, and the bare origin returned `invalid_target`. A complete live sign-in was not tested.

- [x] [B170] (P1) {I240} Correct the tenant console guidance defects
  A code review of I237 through I240 found console defects. An autosave rewrote a partly typed origin, so `https://api.example.com:` followed by `8443` became `https://api.example.com8443`. A held Configuration edit stayed unsaved after the owner completed the setting that blocked it. The checklist could stop without a reason. Two checks refused changes that TAuth accepts.
  Requirements: An autosave does not change the text that an owner is typing. A held edit saves when nothing blocks it. Each checklist action either completes or shows the reason. The console does not refuse a change that TAuth accepts.
  Resolution:
  - An origin field shows the stored value after the owner leaves it. Until then, text with the same meaning stays as typed.
  - The console checks a held edit again when the provider settings or the stored configuration change.
  - The checklist opens the Configuration field that stops its password step, and it reports a save that did not finish before **Resume**.
  - A tenant that a deployment contribution manages can have an empty customer API origin. A new Google client ID no longer requires an HTTPS customer API origin.
  - An incomplete edit keeps the session key export dialog open with its message.
  - A failed background read no longer hides the reason that a provider form is locked. Locked forms with unsaved edits also warn once before the owner leaves the tenant.
  - Unrelated actions keep the mark on a held field. An error from TAuth adds to the field's help text and no longer replaces it.
  - Pausing authentication during a held edit shows the suspended state immediately.
  - `make test-proxy-trust` selects the trusted proxy validation test under its current name.
  Validation: The regression tests failed without the corrections and pass with them. `make test-js`, `make verify-js`, `make test-console-browser`, `make test-proxy-trust`, `make test-console-pages`, and `make lint` passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `web/app/workspace.js`, `web/app/provider-settings.js`, `web/app/invitations-view.js`, `web/app/requirements.js`, `web/app/need.js`, `Makefile`, `tests/console-requirements.test.js`, `tests/console-workspace.browser.cjs`, `tests/console-owner-signin.browser.cjs`, and `docs/tenant-console-operations.md`.

- [x] [B169] (P1) Save console provider settings behind a compressing proxy
  On December 16, 2026, the production console could not save an Android return address for a tenant. The form showed "Apple credentials are not saved yet. Retrying…" and each `PATCH` to the provider resource returned 412. The production Caddy site compresses responses longer than 512 bytes and adds the encoding name to the `ETag`. The console received `"configuration-1-zstd"`, sent it in `If-Match`, and TAuth expected `"configuration-1"`. Every management write that uses the ETag of a response that long had the same defect.
  Requirements: Management clients must receive the exact `ETag` that TAuth sends. Stale revisions must still return 412.
  Resolution: All `/api/management` responses use `Cache-Control: no-store, no-transform`, so a proxy does not compress them or change their `ETag`.
  Validation: `TestManagementRevisionsPassThroughCompressingProxy` sends management requests through a proxy that compresses responses as Caddy does. It failed before the fix with `"configuration-1-gzip"` and passes after it. The pinned production Caddy image (v2.11.2) changed the `ETag` of a `no-store` response and kept the `ETag` of a `no-store, no-transform` response. The full `cmd/server` and `internal/controlplane` tests, `make test-console-browser`, and `make lint` passed. The fix was not tested in production.
  Changed files: `internal/controlplane/http.go`, `internal/controlplane/management_http.go`, `cmd/server/management_proxy_test.go`, the management tests in `cmd/server/`, `docs/openapi.yaml`, and `docs/tenant-console-operations.md`.

- [x] [B168] (P1) Store the user's name from the first Apple browser sign-in
  The F031 code review found that a person who first signs in with Apple on the website or Android gets an account that shows the email address as the name. Apple sends the name once, in the `user` form field of the callback. `bindAppleCallbackInbound` accepted that field, but TAuth did not read it. The callback took the name only from an ID token claim that Apple does not send. The tests passed because their ID tokens contained a `name` claim.
  Requirements: Read `name.firstName` and `name.lastName` from `user` for application sign-in. Limit the length of the stored name. Keep the stored name when a later authorization omits it. Malformed JSON or an unusable name must not stop a valid sign-in. Do not use the field for email or identity, because Apple does not sign it.
  Resolution: The callback stores the first and last name for website and Android sign-in. The name follows the account display name rules: 200 characters at most and no control characters. TAuth logs a warning without the name and continues when the name is unusable. TAuth no longer reads a `name` claim from Apple ID tokens, and the test tokens no longer contain one. A person who signed in before this change keeps the email address as the name until Apple sends the name again or the person changes it through `PATCH /auth/account`.
  Validation: `TestAppleBrowserSignInKeepsTheFirstName` failed before the fix for both sign-in types and passes after it. It covers the first name, a later sign-in without a name, unusable values, and an unsigned email address. `make test-authkit`, `make lint`, `make test-js`, and the `cmd/server`, `internal/controlplane`, `internal/oauthserver`, and `internal/tenants` tests passed. Sign-in with Apple's production service was not tested.
  Changed files: `internal/authkit/apple_oauth.go`, `internal/authkit/routes.go`, the Apple HTTP tests in `internal/authkit/`, `docs/openapi.yaml`, `docs/usage.md`, and `ARCHITECTURE.md`.

- [x] [B164] Use the service clock for fixture session timestamps
  I233 validation stopped in `make test-test-fixture-runtime` when the disabled test account received 401 before the account-state check. The fixture signed session claims with the host clock and validated them on the Docker clock.
  The fixture now takes its token timestamps from the healthy service's HTTP `Date` header. With the test client's clock three seconds ahead, the unchanged fixture failed with 401. The corrected fixture returned the expected responses for active, disabled, and unknown accounts before and after container restart.
  Final `make ci` passed. Changed file: `tests/test-fixture-runtime.sh`.

- [x] [B163] (P0) {B162} Bootstrap the console in the B162 production database reset
  I233 supersedes the database reset for the retained v2.2.37 production database.
  The first v2.2.38 deployment on December 9, 2026 stopped with `app_deploy.capability_unhealthy` because `tauth-api` exited at startup. On a database created by v2.2.37, v2.2.38 exits with `control_store.migrate.sqlite: SQL logic error: table apps__temp has no column named UNIQUE (1)`; `docs/deployment.md` requires an empty database for this release. With the database removed as documented, startup still exits with `management.read_console: record not found`, because service startup reads the console tenant and the procedure omits the console bootstrap. `docs/tenant-console-operations.md` also states that production retains its console, and that a missing bootstrap record prevents only console startup.
  Requirements: The production reset procedure moves the earlier database out of the retained volume, bootstraps the console tenant in the empty database with the release image and the service's own configuration and environment, and then runs `make deploy`. It records the console inputs that the reset removes. The console operations guide states that a missing bootstrap record prevents service startup.
  Validation: Rehearse the documented commands with the release image on a database created by v2.2.37: the service fails before the reset and returns HTTP 200 from `/health` after it.
  Resolution: The production lifecycle in `docs/deployment.md` names both startup errors and gives a five-step reset: prepare the console tenant file, stop `tauth-api`, move the database files to `/data/pre-b162`, run `console-bootstrap` in the same image with the stopped container's volumes and environment, and run `make deploy`. The move fails when `/data/pre-b162` exists, so a repeated run keeps the moved database. The console operations guide says that the first B162 deployment uses the bootstrap order and that a missing bootstrap record prevents service startup.
  Validation: With an image built from v2.2.38 source, a container that used a database created by the v2.2.37 binary exited with `control_store.migrate.sqlite`. The documented commands, run verbatim, moved the three database files and bootstrapped the console; a repeated move failed on the existing backup and moved nothing. The restarted container returned HTTP 200 from `/health`. Before the change, the v2.2.38 binary on an empty database exited with `management.read_console: record not found`. `git diff --check` passed.
  Changed files: `docs/deployment.md`, `docs/tenant-console-operations.md`.

- [x] [B160] Rerun `make up` against existing local data
  `make up` stopped with `management.bootstrap_conflict` from `console-bootstrap` when `.cache/tauth-local` already held a bootstrapped console. The services then started only after running the compose step without bootstrap.
  Validation: A second `make up` on an existing local runtime must start the stack and keep its data.
  Cause: Bootstrap compared the stored digest, a hash of the encoding written by the release that stored the console. After the console schema gained fields, an unchanged `local/console.yaml` no longer matched. On a copy of the local database bootstrapped on September 28, 2026, HEAD code returned `management.bootstrap_conflict`, and the stored console re-encoded under HEAD equaled the file.
  Resolution: `Store.Bootstrap` compares the stored console in the current encoding with the file and stores a match in the current encoding. A changed console still fails with `management.bootstrap_conflict` and leaves the stored console unchanged.
  Validation: `TestBootstrapMatchesConsoleStoredByEarlierRelease` failed before the fix and passes after it. HEAD with the fix bootstrapped the database copy twice. `make test-local-lifecycle` covers repeated `make up`. Final `make ci` passed.
  Changed files: `internal/controlplane/store.go`, `internal/controlplane/bootstrap_test.go`, `internal/controlplane/email_transport_bridge_test.go`, `docs/tenant-console-operations.md`, and `docs/deployment.md`.

- [x] [B161] (P1) Reject unprotected Pingwin addresses in tenant email delivery
  The tenant console accepts any Pingwin server address, and the service checks only that a value is present. The Pingwin client in `github.com/tyemirov/pingwin` v1.1.14 connects with plaintext gRPC (`insecure.NewCredentials()`). `docs/service-configuration.md` requires a private network or an approved tunnel, but the console placeholder suggests `pingwin.example.com:443`. On the hosted service, an owner can send the Pingwin API key, invitation links, and password reset links unencrypted to a public host. An owner can also make the service connect to hosts on the operator network. Source review found this on December 9, 2026; no live send was attempted.
  Validation: A tenant email delivery setting that sends the Pingwin API key or challenge links over an unprotected connection to a host that the operator did not approve fails validation and sends nothing.
  Resolution: Implemented under F029. Tenants no longer name a Pingwin address or timeouts. The service configuration names the operator's Pingwin endpoint in `email_delivery`, and service startup requires a host and a numeric port. The providers resource and tenant configuration reject `server_address`, `connection_timeout_seconds`, and `operation_timeout_seconds`. Service startup and console bootstrap remove the stored fields through the one-off bridge that M408 removes, and log each tenant whose stored address differed from the service address.
  Validation: Go tests reject tenant transport fields with 400, require the service block, and send through the service address. The bridge test rewrites legacy revisions, including one that the current schema rejects, and a second run changes nothing.
  Changed files include `internal/appconfig/config.go`, `internal/controlplane/email_transport_bridge.go`, `internal/controlplane/providers.go`, `internal/tenants/config.go`, `cmd/server/main.go`, `cmd/server/console.go`, and `internal/deploymentconfig/render.go`.

- [x] [B165] (P0) Match the selected manifest to the current FWD delivery contract
  `make deploy` stopped with `manifest structure contract`. FWD v9.3.43 rejects the `publications` catalog and `publication` references. It requires an artifact for each service image and a snapshot for each GitHub Pages site.
  Resolution: Declare the existing GHCR repository in `resources`. Bind the service image to its artifact and registry, put the Pages delivery fields in the site's `snapshot`, and move the test fixture binaries to `targets.github_releases`. Provider names, delivery bindings, CI, deadlines, and polling stay the same. The repository guides name the current catalogs.
  Validation: The FWD v9.3.43 offline converter reported an equivalent manifest with 244 equal comparisons, and the changed manifest holds the same data as its candidate. The installed FWD v9.3.43 plan commands accepted the manifest and stopped at the clean-checkout requirement. `make test-repository-contract`, `make test-go`, and `make lint` passed.
  Changed files include `.mprlab/deploy/resources.yml`, `.mprlab/AGENTS.DEPLOYMENT.md`, `.mprlab/AGENTS.DOCKER.md`, `.mprlab/POLICY.REPOSITORY.md`, and `tests/repository_neutrality_contract_test.go`.

- [x] [B166] (P1) Keep browser test sessions when pages enter the back-forward cache
  `make deploy` stopped in application CI when `owner workspace uses the real management service` reported `Navigation timeout of 30000 ms exceeded`. The server had answered the API requests of the new page.
  Cause: Chrome can drop a page's DevTools session when a navigation puts a page in the back-forward cache. Puppeteer then waits for events that never arrive. A script with static pages and no TAuth code reproduced the loss with Chrome 142 and Chrome 152. With Chrome 142, 16,596 navigations with the cache gave 5 hangs, and 16,886 navigations without the cache gave none.
  Resolution: The console workspace tests start Chrome with the back-forward cache off. A separate test keeps the cache on for the browser Back contract of B132. The restored page reports its palette through `localStorage` to a second page that never navigates.
  Validation: Before the change, repeated runs of the palette scenario under load reproduced the `make deploy` failure. After the change, 438 runs of that scenario and 876 runs of the browser Back test under load did not reproduce it. The browser Back test fails when palette synchronization is disabled. Each `make ci` step passed when run on its own.
  Remaining: In 2 of 2,038 runs under heavy load, the console page stopped responding after it loaded a tenant. The cause is unknown.
  Changed file: `tests/console-workspace.browser.cjs`.

- [x] [B167] (P1) Remove wall-clock limits from the server cancellation test
  `Go Tests` failed on `master` at `face65d` because `TestRunServerHonorsContextCancellation` allowed one second for server startup. The hosted runner needed more time.
  Resolution: The test waits for the server to start or exit, cancels the context, and then waits for the exit result. It has no time limit of its own.
  Validation: The test passed 20 consecutive runs with the race detector. `make test-go` passed.
  Changed file: `cmd/server/main_test.go`.

- [x] [B159] (P0) Declare polling for the post-CI repository read
  `make deploy` stopped after CI with `app_release.source_drift: resolve repository default branch: polling execution policy required: operation=app_lifecycle.repository_read`. Gateway reads the remote default branch under the `ci` phase policy, and the manifest declared polling for that read only through the lifecycle phase entries.
  Resolution: Declare `app_lifecycle.repository_read` polling at the application level in the selected manifest, so the `ci` phase resolves it as the release, publish, and deploy phases do.
  Validation: Policy resolution from Gateway v9.3.29 sources failed for the `ci` phase before the change and passed for the `ci`, `app-release`, `app-publish`, and `app-deploy` phases after it. `make test-repository-contract` passed.
  Changed files include `.mprlab/deploy/resources.yml`.

- [x] [B154] (P1) Verify an existing console sign-in method before linking another
  A signed-in owner must confirm with a linked Google, Apple, or email and password credential before adding a new one. Bind the confirmation to the owner and the method being added, and use it once.
  Resolution: Require a five-minute, single-use authorization for console enrollment. Bind it to the linked identity and current provider settings. Start Google verification with a fresh nonce after a failed attempt.
  Validation: HTTP rejected wrong-account, wrong-provider, expired, and replayed confirmations. Chromium retried a rejected Google confirmation and linked all three methods using existing credentials. Independent review and final `make ci` passed.
  Changed files include `internal/authkit/console_link_authorization.go`, `internal/authkit/console_apple.go`, `web/app/owner-methods.js`, and their tests.

- [x] [B155] Reconcile configured password users while password sign-in is paused
  Users listed in service configuration must be able to sign in when an owner enables the method after a restart.
  Resolution: Reconcile configuration-managed credentials for every active tenant, including an empty set. Preserve account-managed passwords when the password configuration is removed.
  Validation: HTTP enabled a paused provider on the running service and authenticated its configured user. The retained-store test removed the password block and verified that the linked credential still worked. Final `make ci` passed.
  Changed files: `cmd/server/main.go`, `internal/authkit/database_user_store.go`, and `cmd/server/review_setup_regressions_test.go`.

- [x] [B156] Save pending console edits before redirecting to Apple
  Apply the workspace save guards before Apple enrollment and key-export confirmation. Keep edits available for retry when a save fails.
  Resolution: Wait for pending configuration and name saves. A save that changes the active revision retires the export challenge and prompts the owner to start a new export.
  Validation: Chromium preserved queued edits when a provider draft blocked either Apple redirect. It saved a new revision before an export, retired the stale challenge, and confirmed a fresh export. Final `make ci` passed.
  Changed files: `web/app/workspace.js`, `web/app/owner-methods.js`, `web/app/integration.js`, and `tests/console-owner-signin.browser.cjs`.

- [x] [B157] Show backend setup for tenants with Google web sign-in paused
  Provide backend settings for an active tenant with a customer API origin and setup checks when the origin uses HTTPS. Show the Google browser example when Google web sign-in is enabled.
  Resolution: Build backend settings independently of Google. Use the same active-revision prerequisite for the setup-check control and its API.
  Validation: HTTP returned backend settings and ran setup checks for a password-only tenant. Activating local development preserved the backend settings and marked setup checks unavailable. Final `make ci` passed.
  Changed files include `internal/controlplane/integration.go`, `internal/controlplane/setup.go`, `web/app/integration.js`, and `cmd/server/sign_in_policy_test.go`.

- [x] [B158] Refresh verified Google email during console confirmation
  Record a changed email from the linked Google identity when session-key export succeeds. Apply the same identity check to confirmation for linking a sign-in method.
  Resolution: Record the linked Google email in the key-export transaction and after valid Google link confirmation. Refresh directory access in the open workspace after either confirmation.
  Validation: HTTP authorization followed the newly verified email and rejected proof from another identity. Chromium updated the Admin menu after confirmation without a reload. Independent review and final `make ci` passed.
  Changed files include `internal/authkit/console_google_attestation.go`, `internal/controlplane/integration.go`, `web/app/workspace.js`, and `cmd/server/review_setup_regressions_test.go`.

- [x] [B153] Preserve verified password links across service restart
  Evidence: Startup reconciliation removed a verified linked password that the database recorded as managed by service configuration.
  Resolution: Write the linked credential as account-managed in the transaction that consumes the verification challenge.
  Validation: The SQLite regression reopens the store, reconciles configured users, and verifies both signup and linked credentials. Final `make ci` passed.
  Historical scope: The prior console accepted Google only. Previously misclassified customer credentials can require a new verified link after startup reconciliation.
  Changed files: `internal/authkit/database_user_store.go` and `internal/authkit/password_link_reconciliation_test.go`.

- [x] [B150] (P1) Retry Google nonce issuance after temporary database contention.
  Evidence: The PoodleScanner auth route returned HTTP 500 when SQLite reported a busy writer during nonce issuance.
  Requirements:
  - Return HTTP 503 when SQLite contention prevents nonce insertion.
  - Retry nonce issuance up to three times after HTTP 503. Increase the delay between attempts and add jitter.
  - Verify recovery after SQLite releases its writer lock, the four-attempt limit, and immediate failure for other statuses.
  Implementation: The nonce route returns HTTP 503 before nonce insertion. The standalone and shared browser clients retry nonce issuance with increasing delays. Canceling the operation clears pending retries.
  Focused validation: The HTTP tests reproduce contention in deferred and immediate SQLite transactions. Client tests verify the retry limit, cancellation, and permanent errors. Chromium verifies recovery and cancellation with the shared client. Final `make ci` passed.

- [x] [B149] (P1) {F023} Keep password policy under tenant console control.
  Goal:
  Keep policy changes in the tenant owner Configuration workflow and apply the stored tenant policy to password requests.

  Requirements:
  - Reject caller-supplied policy in password request bodies and Gateway tenant contributions.
  - Preserve policy during provisioning and preserve the existing protections for pending drafts and conflicting configuration edits.
  - Verify the owner can set and clear a policy in the console and that the same two-letter password is evaluated against the resulting policy.

  Validation:
  - The local HTTP regression reproduced acceptance of extra policy data and now verifies HTTP 400 without consuming the invitation.
  - Headless Chromium set and cleared policy in the real console. TAuth rejected `ab` under the configured policy, then accepted the same invitation request and authenticated the account after the policy was cleared.
  - Provisioning tests verify that contribution payloads reject policy data and preserve stored policy through replay and new generations. Repeated policy edits work while a bound tenant is suspended, and pending Gateway drafts retain their activation boundary.
  - Independent review verified the password request schema and provisioning revision behavior.
  - Final `make ci` passed.

  Changed files include `internal/authkit/request_limits.go`, `internal/authkit/routes.go`, `internal/authkit/password_invitation_preview.go`, `internal/controlplane/provisioning.go`, `internal/controlplane/resources.go`, `internal/deploymentconfig/render.go`, and their tests and documentation.

- [x] [B162] Remove application-authored SQL
  `.mprlab/POLICY.md` requires zero application-authored SQL. A December 9, 2026 search found 57 SQL statements and fragments passed to the ORM in 9 files, including raw inserts, recursive refresh-family queries, control-plane `CREATE TABLE` statements with a PostgreSQL `DO $$` block, SQLite `PRAGMA` and `sqlite_master` reads, and migration bridges.
  Requirements: Replace each statement with ORM models and structured APIs. Where the ORM has no structured API for a statement, record the gap and the proposed approach for a decision before implementation.
  Resolution: A search of application code and scripts finds no SQL statements or fragments.
  - Predicates, inserts, updates, joins, subqueries, and `EXISTS` checks use `gorm.io/gorm/clause` expressions and ORM models. `EXISTS` and correlated subqueries became `IN` and `NOT IN` subqueries on non-null keys. The `COALESCE` and `CASE` profile updates became conditional updates. An independent review found no statement whose rows, writes, or locks changed.
  - P004 decisions: refresh tokens store `root_token_id`, the first token of their rotation chain. One update locks the family root, a separate update revokes the family, and cleanup deletes families with an expired root and no live token. Control-plane tables are GORM models created by `AutoMigrate`; `schema.go`, the `CHECK` constraints, and the `tenant_providers` table are deleted, and the active revision has no database foreign key. Writable SQLite stores add `_pragma=journal_mode(WAL)` to the connection string. The retention audit feature is deleted.
  - Deleted migration bridges and old-schema checks: the application-subject conversion and startup checks, the App hierarchy check, the Pingwin transport bridge (M408), the console Google attestation backfill, the version 9 erasure fix, `RemoveInitialOwner`, the `app-hierarchy`, `repair-import`, and `cleanup-schema` commands, and the schema-upgrade tests.
  - The first deployment of this release needs an empty database. `docs/deployment.md` records the production and local procedure.
  - `internal/authkit/structured_subquery_sql_test.go` records the generated SQL for SQLite and PostgreSQL, including the refresh family statements. Every management test checks that an active tenant names a stored configuration revision. `TestControlModelsCreateReferencedTablesFirst` checks that PostgreSQL creates each referenced control-plane table before the tables that reference it.
  Validation: A search of application code and scripts finds no SQL statements or fragments. Final `make ci` passed on SQLite.
  - PostgreSQL 17 (`postgres:17-alpine`, local container, December 9, 2026): a one-off test overlay gave each `internal/authkit`, `internal/oauthserver`, `internal/controlplane`, and `cmd/server` test its own PostgreSQL database. `cmd/server`, `internal/controlplane`, and `deployment/migrations` passed. A server test database held the control-plane tables, active tenants, and the composite origin foreign key.
  - The remaining PostgreSQL failures are SQLite-only tests: SQLite triggers and `PRAGMA` statements that inject failures, WAL and `_pragma` connection-string checks, SQLite driver-label checks, and SQLite SQL renderings. One invitation test compares `time.Time` values with `reflect.DeepEqual`; PostgreSQL returns the same instants in the local time zone, so the comparison fails on location only.
  - A one-off PostgreSQL race of a token replay against a rotation of the same family ran 300 times with both orders. No rotation issued a token that stayed valid after the replay.
  Changed files: `internal/authkit` stores, `structured_subquery.go`, and their tests; the `internal/controlplane` models, `store.go`, `schema_order_test.go`, and deleted `schema.go`, `email_transport_bridge.go`, and `retention_audit.go`; `cmd/server/main.go`, `console.go`, and `management_test.go`; deleted `cmd/retentionaudit`; `deployment/migrations`; `Makefile`; `.mprlab/deploy/resources.yml`; `.mprlab/TENANT-CONSOLE.md`; `.mprlab/TERMINOLOGY.md`; `ARCHITECTURE.md`; and `docs/deployment.md`, `docs/application-subjects.md`, `docs/account-lifecycle.md`, and `docs/tenant-console-operations.md`.

## Improvements

- [ ] [I252] Revoke the grants of an MCP endpoint when an activation adds or removes it
  Goal:
  After an owner removes an MCP endpoint, a user must sign in and consent again before a client can use that endpoint.

  Evidence:
  - Activation of a revision without an OAuth resource leaves its consents and refresh tokens valid in the database. Only tenant suspension calls `RevokeTenantGrants`.
  - While the endpoint is removed, a refresh fails with `invalid_target`. If the same tenant adds the endpoint again, an old refresh token works until it expires. The refresh token lifetime can be 90 days.
  - `docs/oauth-operations.md` gives `{"oauth": {"enabled": false}}` as the procedure to remove MCP access.
  - This defect was found by source review. No test reproduces it yet.

  Requirements:
  - Write a failing test that reproduces the defect before the fix.
  - In `activate` and `publishConfiguration`, compare the OAuth resources of the previous active revision with those of the new revision. Revoke the grants of each resource that the activation adds or removes.
  - Revoke consents and refresh tokens, and delete unused authorization codes, for that tenant and resource only.
  - Revoke in the transaction that changes the active revision, and only after the new runtime builds successfully. A failed activation revokes nothing.
  - Revoke also when a resource is added. A request on the old configuration can save a grant after the removal.
  - Keep the grants of a resource that is in both revisions. A changed resource URL is a removal and an addition.
  - Document that issued access tokens stay valid until they expire, for 15 minutes at most.
  - Exclude removed scopes. TAuth revokes a grant with a removed scope at its next use, but an unused grant works again if the scope returns.

  Validation:
  - HTTP tests remove an endpoint, add it again, and verify that the old refresh token is refused and that authorization asks for consent. They cover the provider resource and provisioning contributions.
  - A test saves a grant after the removal and verifies that the next addition revokes it.
  - Tests verify that a retained resource keeps its grants, that other tenants keep theirs, and that a failed activation revokes nothing.

- [x] [I251] Require the tenant ID in the OAuth validator configuration
  Goal:
  A protected resource accepts access tokens from its own tenant only.

  Evidence:
  - All tenants share one issuer. `pkg/oauthvalidator` checks the issuer, audience, and scopes, but it checks only that the `tenant_id` claim is not empty. `Config` has no tenant ID.
  - If another tenant claims the URL of a protected resource, the validator accepts the tokens that this tenant issues for it.

  Requirements:
  - Add a required `TenantID` to `oauthvalidator.Config`. Return `ErrInvalidConfig` when it is empty.
  - Return `ErrInvalidToken` when the `tenant_id` claim is different from the configured tenant ID.
  - Do not add an optional mode or a compatibility path. This is a breaking change to the Go API, and each protected resource must set its tenant ID when it updates TAuth.

  Deliverables:
  - The validator change, with updates to `pkg/oauthvalidator/README.md`, `ARCHITECTURE.md`, and `CHANGELOG.md`. The changelog identifies the breaking change.

  Validation:
  - Unit tests cover an empty tenant ID, a matching tenant, and a token from another tenant with the correct issuer, audience, and scopes.
  - The integration tests in `internal/oauthserver` validate issued tokens with the configured tenant ID.
  - `make test-oauth-validator` and `make lint` pass.

  Resolution: I250 replaces this issue. With one issuer per tenant, the exact issuer match in `pkg/oauthvalidator` rejects the tokens of other tenants. The validator did not change, so the defect remains until I250 is completed.

- [x] [I250] Give each tenant its own OAuth issuer
  Goal:
  Each tenant has its own OAuth issuer, so a tenant that registers the MCP endpoint URL of another operator gets no usable authority over that endpoint.

  Evidence:
  - All tenants share one issuer. TAuth checks a resource identifier only for its format and for uniqueness among active tenants. The first tenant that activates a URL owns it, and the activation of the real operator then fails with `422`.
  - Authorization requests for a claimed URL go to the login of the wrong tenant. The access tokens have the issuer and audience that the real endpoint accepts.
  - This defect was found by source review. No test reproduces it yet.
  - `pkg/oauthvalidator` already requires an exact issuer match. `internal/appconfig/oauth.go` rejects an issuer with a path.
  - WorkOS AuthKit and Amazon Cognito give each customer environment or user pool its own issuer. RFC 8414 permits an issuer with a path for multi-tenant hosting, and the MCP specification defines its discovery.

  Decision:
  - Use one issuer per tenant instead of a DNS proof of hostname control. Owners then publish no DNS record, and TAuth checks none.
  - This issue replaces I251. An exact issuer match rejects the tokens of other tenants without a change to the Go API.
  - Use the tenant ID in the issuer path, because it does not change while the tenant exists.
  - Keep the login page, the consent page, and the JWKS shared by all tenants. The Google, Apple, and GitHub callback addresses then stay the same.

  Requirements:
  - First, test a prototype issuer with a path, `https://<auth-host>/<tenant-id>`, with Claude Code and Codex. If one of them cannot complete discovery and authorization, stop and request a decision.
  - Publish RFC 8414 metadata for each tenant issuer at `/.well-known/oauth-authorization-server/<tenant-id>`. Include only the scopes of that tenant.
  - Bind authorization, token, and revocation requests to the tenant of the issuer. Find a resource only in that tenant.
  - Use the tenant issuer in the `iss` claim of access tokens and in the `iss` parameter of authorization responses.
  - Permit different tenants to register the same resource identifier. Keep the identifier unique in one tenant.
  - Remove the shared issuer. Do not keep a fallback or a compatibility route for it.
  - Document the changes that each protected resource must make: the issuer that it advertises and the issuer that it validates. State that users must connect their clients again.

  Validation:
  - HTTP tests register the same resource in two tenants. They verify that each issuer starts the login of its own tenant, and that a validator for one issuer rejects the tokens of the other.
  - HTTP tests verify that an authorization code or a refresh token of one tenant fails at the token endpoint of another tenant.
  - HTTP tests verify the metadata of each tenant issuer, and that the shared issuer metadata is not available.
  - Discovery and authorization tests cover the published Claude Code and Codex client documents.

  Resolution:
  - Each tenant that enables OAuth has the issuer `https://<auth-host>/<tenant-id>` with its own metadata, authorization, token, and revocation addresses. The shared issuer and its metadata return `404`.
  - The issuer path selects the tenant. TAuth finds the resource only in that tenant. The stores compare the tenant before they consume a code, rotate a refresh token, or revoke a grant, so a request to another issuer changes nothing.
  - The service YAML does not change. Its `issuer` is the origin, and TAuth adds the tenant ID to the issuer and to the authorization, token, and revocation endpoints.
  - `docs/oauth-operations.md` gives the procedure for protected resources and users.

  Evidence:
  - Prototype: Claude Code 2.1.358 and Codex CLI 0.177.4 completed discovery, authorization, and the token exchange with a path issuer on a local stub. Claude Code then listed the tools of a stub MCP server. Neither client requested the shared metadata.
  - The new two-tenant tests failed before the change with `tenant.oauth_duplicate_resource`, which reproduces the blocked activation.

  Remaining:
  - Each protected resource must change its advertised and validated issuer in the same operation as the TAuth deployment. `make test-llm-proxy-release` fails until LLM Proxy releases this change, because LLM Proxy v1.12.50 advertises `https://tauth-api.mprlab.com`.
  - A registered client ID must still be unique among all tenants. This issue did not change that rule.

  Validation: `go test ./...`, `make lint`, `make test-oauth-validator`, `make test-oauth-metadata`, `make test-oauth-login`, `make test-oauth-consent`, `make test-github-oauth`, `make test-apple-oauth`, `make test-apple-oauth-browser`, `make test-js`, `make test-oauth-provider-bootstrap-runtime`, `make test-local-lifecycle`, and `make test-repository-contract` passed. The tests cover all changed Go statements. `make test-live-mcp-oauth` and `make ci` did not run.

  Changed files include `internal/oauthserver/`, `internal/appconfig/oauth.go`, `internal/tenants/config.go`, `internal/preflight/report.go`, `internal/doctor/doctor.go`, `cmd/server/main.go`, `cmd/server/runtime.go`, the OAuth tests, `docs/`, `ARCHITECTURE.md`, `pkg/oauthvalidator/README.md`, and `CHANGELOG.md`.

- [x] [I249] (P2) {B174} End existing access when a user leaves the `allowed_users` list
  TAuth checks `allowed_users` at sign-in only. A user who signed in before the list changed can still refresh the session. The OAuth refresh path also checks only the account state. `/oauth/authorize` and the consent page accept the session cookie of this user without a check of the list, so the user can also authorize a new OAuth client. The owner must suspend and activate the tenant to end this access.
  Requirements: Decide whether activation of a shorter list revokes the sessions and OAuth grants of users outside the list, or whether each refresh checks the list. Apply one rule to application sessions, OAuth grants, and new OAuth authorizations. Refuse a new authorization also when the session cookie has not expired, because revocation of refresh credentials does not invalidate that cookie.
  Validation: Sign in a user, activate a list without this user, and verify that the session refresh and the OAuth refresh are refused. With the session cookie of this user, verify that `/oauth/authorize` and consent approval issue no authorization code. Verify that listed users keep their access.
  Decision: TAuth checks the active list at each use of existing access. Activation revokes nothing, so a user who is listed again can use credentials that have not expired.
  Resolution: `requireAllowedAccount` applies the active list to session reads, session refresh, `/me`, `/auth/account` requests, OAuth authorization, consent approval, and OAuth code and refresh exchanges. It also applies to email verification, password reset completion, and the Android Apple code exchange, because the list can change before these steps complete. A listed email of the account's password also gives access, because password sign-in accepts it. A removed user can still disable or erase the account.
  Remaining: Issued session cookies and OAuth access tokens stay valid until they expire for services that validate them without a request to TAuth. `/api/me` also reads only the session cookie.
  Validation: The new tests in `internal/authkit/allowed_users_session_http_test.go` and `TestConsoleAllowedUsersEndExistingAccess` failed on each listed path before the fix and pass after it. They also verify that listed users keep their access. `make test-authkit`, `make test-oauth-login-browser`, `make lint`, and the `internal/oauthserver`, `internal/controlplane`, and `cmd/server` tests passed. `make ci` did not run.
  Changed files: `internal/authkit/routes.go`, `internal/authkit/account_management.go`, `internal/authkit/account_profile.go`, `internal/authkit/android_apple_login.go`, `internal/authkit/allowed_users_session_http_test.go`, `cmd/server/provisioning_allowed_users_test.go`, `docs/service-configuration.md`, `docs/usage.md`, `docs/openapi.yaml`, `ARCHITECTURE.md`, and `CHANGELOG.md`.

- [x] [I248] (P1) Assume HTTPS and remove the protocol checks
  Two `allow_insecure_http` settings and the detection of `localhost` let TAuth issue cookies without `Secure`. Trusted-proxy settings let TAuth classify the protocol of each request. HTTPS is a concern of the deployment.
  Requirements: Do not inspect the protocol, and always assume HTTPS. Remove both settings, the loopback exception, and the trusted-proxy settings. Require HTTPS for production addresses, and permit loopback HTTP page origins. Keep loopback HTTP callbacks of native OAuth clients. Serve the local stack over HTTPS.
  Resolution: The transport policy, its settings, and `https_required` are removed, and cookies always use `Secure`. The deployment keeps the TAuth HTTP port private. Account email pages and OAuth resource identifiers can use HTTP on a loopback host without a setting. Stored tenants need no migration, because a stored `allow_insecure_http` value has no effect. The customer API origin and the OAuth issuer require HTTPS. The local stack and the examples use a Caddy edge.
  Before the release, remove the rejected settings from the private production configuration.
  Validation: `go test ./...`, `npm test`, `make lint`, `make verify-js`, `make test-console-browser`, `make test-console-pages`, `make test-local-lifecycle`, `make test-test-fixture-runtime`, `make test-installed-gateway`, `make test-llm-proxy-release`, and both bootstrap runtime targets passed.
  Changed files include `internal/appconfig/config.go`, `internal/authkit/protocol_http_test.go`, `internal/tenants/config.go`, `cmd/testfixture/main.go`, `local/stack.sh`, and `docs/deployment.md`.

- [x] [I247] (P1) {B171} Test MCP authorization with the production LLM Proxy contract
  The OAuth tests used an invented tenant, resource, and client, and no check compared the deployed MCP endpoint with the deployed tenant.
  Requirements: Use the production tenant, resource, scope, and client documents. Replace only the responses of external services. Check deployed endpoints against deployed tenants.
  Resolution: The OAuth tests use the `llm-proxy` tenant and the published Claude Code and Codex documents. The production metadata resolver validates those documents from a replaced HTTP response. `make test-llm-proxy-release` runs the released LLM Proxy with its production configuration and authorizes the resource that it advertises. `make test-live-mcp-oauth` follows discovery from the deployed endpoint to the login page. Registered-client tests keep an invented client, because LLM Proxy registers none.
  Validation: `make test-llm-proxy-release`, `make test-live-mcp-oauth`, `make lint`, and the `cmd/server`, `internal/oauthserver`, and OAuth browser tests passed.
  Changed files include `internal/oauthserver/client_metadata.go`, `internal/testsupport/mcp.go`, `cmd/server/provisioning_oauth_test.go`, `cmd/server/provisioning_llm_proxy_release_test.go`, `tests/live_mcp_oauth_test.go`, `Makefile`, and `docs/oauth-operations.md`.

- [x] [I246] (P1) Install the Puppeteer browser before browser tests
  `make deploy` stopped in CI because the Chrome version that Puppeteer requires was not installed. The operator had to install it manually.
  Resolution: `make install-browser` installs that Chrome version. Each Make target that runs browser tests depends on it, so `make ci` and `make deploy` install Chrome automatically. An installed version needs no network access.
  Validation: `TestSecurityBrowserRefresh` failed without Chrome. `make install-browser` then installed Chrome 142.0.7444.59, and a second run passed with network access blocked. `make test-authkit`, `make test-js`, and `make test-repository-contract` passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `Makefile` and `README.md`.

- [x] [I245] (P1) {I242} Serialize session changes with refresh in `tauth.js`
  A refresh response that arrived after a logout or a new sign-in restored the cookie of the earlier session. The refresh overlap made this more likely, because a second refresh also receives a session cookie.
  Decision (December 2026): The user chose to run sign-in and sign-out under the refresh lock.
  Resolution: Google and password sign-in, email verification, password reset completion, invitation acceptance, password change, password and Google linking, unlinking, disablement, and logout use the lock that session reads and refreshes use. Tabs on other origins and redirect sign-in stay outside the lock.
  Validation: The 11 lock tests in `tests/auth-client.test.js` failed without the lock and pass with it. `make test-js` and `make verify-js` passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `web/tauth.js`, `tests/auth-client.test.js`, `docs/authentication-limits.md`, `docs/usage.md`, and `CHANGELOG.md`.

- [!] [I243] (P1) {I241} Require the expected user on password change, unlink, and disable
  The user decided that `X-TAuth-Expected-User` becomes required on `POST /auth/account/password/change`, `/unlink`, and `/disable`. Without the header, these requests can still act on the account of another browser user.
  Blocked: mpr-ui and the Kamu app do not send the header. Enforcement would reject their requests. Both need a released version that sends it, and installed Kamu versions need an update.
  Requirements: A request to one of the three routes without the header returns 428 Precondition Required with `{"error":"expected_user_required"}` and changes no account, session, or cookie. A missing session still returns 401 first. An empty, repeated, or different value still returns 412 with `expected_user_mismatch`. The header stays optional on the other `/auth/account` routes. `web/tauth.js` reports a missing profile before it sends one of these requests.
  Deliverables: The server check, HTTP tests for the three routes, the updated `web/tauth.js` behavior, and the updated OpenAPI, usage guide, architecture, and changelog. Announce the requirement to customers who call these routes without `tauth.js` before the release.

- [x] [I244] (P1) {I241} Send the expected user from `tauth.js` account actions
  The public browser helper did not name the displayed user, so its password change, unlink, and disable requests did not use the I241 protection.
  Resolution: `changePassword`, `unlinkAccountIdentity`, and `disableAccount` send the `user_id` of the loaded profile in `X-TAuth-Expected-User`. A mismatch rejects with `expected_user_mismatch` and keeps the profile. Without a loaded profile, the helper sends no header.
  Delivery order: Deploy the TAuth API before the helper. An older API does not permit the header in CORS preflight, so the browser blocks these three actions.
  Validation: The header test in `tests/auth-client.test.js` failed before the change and passes after it. `make test-js` and `make verify-js` passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `web/tauth.js`, `tests/auth-client.test.js`, `docs/usage.md`, `ARCHITECTURE.md`, and `CHANGELOG.md`.

- [x] [I242] (P1) Accept the previous refresh token for a short overlap
  Any second use of a rotated refresh token revoked its family. Tabs on different origins that share a TAuth session cannot share a browser lock, so two simultaneous refreshes signed the user out.
  Decision (December 2026): The user selected a 10-second window without a limit on reuse inside it. A stolen token also works during the window.
  Requirements: Inside the window, the immediately previous token renews only the session cookie. Other reuse and older ancestors revoke the family. A revoked token never qualifies. Both stores and both routes use one contract. OAuth refresh tokens do not change.
  Resolution: The `rotated_at_unix` column separates rotation from revocation. The store decides the overlap under the family lock and requires an active, unused successor. `Revoke` now ends the whole family, because a logout can address a token that another tab rotated a moment earlier. Every revocation and purge takes the refresh capacity lock before the family rows, so it cannot deadlock with a logout on PostgreSQL and it also revokes a concurrent successor. The window starts after the rotation has its locks. Schema migration `202612190000_refresh_rotation` adds the column and leaves tokens from earlier releases revoked.
  Validation: The `TestRefreshOverlap` tests and `TestSecurityConcurrentRefreshKeepsOneSession` failed before the change and pass after it. They cover concurrent rotation, window expiry, older ancestors, logout, user revocation, and tenant suspension on the memory and SQLite stores. The store tests also passed five times with the race detector on PostgreSQL 18.7, selected with `TAUTH_TEST_POSTGRES_URL`. The `TestRefreshRevocation` tests, `TestRefreshOverlapStartsAfterLockWait`, and `TestMemoryRefreshTokenStoreRevokesExpiredToken` reproduced four review defects before their fixes and pass after them. All Go tests, `make test-js`, and `make lint` passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `internal/authkit/refresh_overlap.go`, `internal/authkit/refresh_errors.go`, `internal/authkit/database_refresh_store.go`, `internal/authkit/memory_refresh_store.go`, `internal/authkit/stores.go`, `internal/authkit/routes.go`, `internal/databaseschema/databaseschema.go`, their tests, `docs/authentication-limits.md`, `docs/usage.md`, `docs/deployment.md`, `ARCHITECTURE.md`, and `CHANGELOG.md`.

- [x] [I241] (P1) Let clients state the expected user for account actions
  Account requests act on the account of the shared session cookie. Another browser tab can replace the signed-in user between the client's check and the request, so a password change, unlink, or disable can reach the wrong account. A browser lock cannot cover tabs on other origins or the gap between check and action.
  Requirements: A client can name the user it expects. TAuth compares that user with the authenticated session of the same request and rejects a mismatch without any account change. CORS preflight permits the transport.
  Resolution: `X-TAuth-Expected-User` carries the public user ID. Every route under `/auth/account` returns 412 with `expected_user_mismatch` when the header names another user, is empty, or is repeated. A repeated erasure request with a known status key keeps its recovery behavior. The header is optional, so `web/tauth.js`, the console, mpr-ui, and mobile clients continue to work without it.
  Decision (December 2026): The header becomes required on password change, unlink, and disable. I243 turns on enforcement after the clients send it.
  Validation: `TestExpectedUserMismatchChangesNoAccount` and `TestExpectedUserHeaderPassesPreflight` failed before the change. The password change and disable requests reached the wrong account. Both pass after the change. `make test-authkit`, `make test-js`, `make lint`, and the `cmd/server`, `internal/web`, `internal/oauthserver`, and `internal/controlplane` tests passed. `make ci` did not run. No release, publication, or deployment ran.
  Changed files: `internal/authkit/expected_user.go`, `internal/authkit/routes.go`, `internal/authkit/account_erasure.go`, `internal/web/cors.go`, `internal/authkit/expected_user_http_test.go`, `cmd/server/expected_user_cors_test.go`, `docs/openapi.yaml`, `docs/usage.md`, `docs/account-lifecycle.md`, `ARCHITECTURE.md`, and `CHANGELOG.md`.

- [x] [I240] {I231,I232} Prevent avoidable tenant console errors
  The console let an owner enter values that TAuth then refused. With a stored Return URL and an empty customer API origin, the Apple form accepted an Android return address, the save failed, and the value was lost on return.
  Requirements: If a control has a prerequisite, the console disables it and names the field to complete. The console does not send an edit that it can recognize as incomplete or in conflict with another setting. TAuth still validates every change.
  Resolution: The Apple form follows the saved customer API origin, and the delivery form follows the saved frontend origins. Each sign-in switch, the local development setting, **Create App**, **Create tenant**, **Send invitation**, and the owner sign-in method buttons stay disabled while they cannot work, with the reason beside them. Configuration checks origins, lifetimes, the password minimum, and dependent provider settings before it saves, and shows what a field needs next to it. Leaving the tenant opens that field. The session lifetime is a number of minutes, and the refresh lifetime is a number of hours. An empty App or tenant name restores the saved name. Checklist activation waits for a save in progress.
  Remaining errors: request failures, incorrect sign-in details, and conflicts that only TAuth can detect, such as an origin that another tenant uses or the sign-in method that an OAuth authorization page requires.
  Validation: Browser and unit tests cover the locked controls and the held edits. B170 adds the tests for the disabled owner sign-in method buttons and for checklist activation during a save. `make test-js`, `make verify-js`, `make test-console-browser`, the `^TestConsole` Go tests, `make test-console-pages`, and `make lint` passed. Renders at 390, 800, and 900 pixels show the locked Apple form with its reason. No release, publication, or deployment ran.
  Changed files: `web/app/requirements.js`, `web/app/need.js`, `web/app/workspace.js`, `web/app/provider-settings.js`, `web/app/provider-payloads.js`, `web/app/invitations-view.js`, `web/app/owner-methods.js`, `web/app/client.js`, `web/app/index.html`, `web/app/workspace.css`, `tests/console-requirements.test.js`, `tests/console-provider-forms.test.js`, `tests/console-workspace.browser.cjs`, `tests/console-owner-signin.browser.cjs`, and `docs/tenant-console-operations.md`.

- [x] [I239] {I237} Serve the health endpoint at `/healthz`
  TAuth served `GET /health` with an empty body. The FWD convention for HTTP services is `/healthz` with HTTP 200 and the plain text body `OK`. FWD accepts any declared path, so the earlier path did not block deployment.
  Requirements: `GET /healthz` replaces `GET /health` without an alias. OAuth endpoints cannot use the `/healthz` path. The manifest, runtime scripts, and guides use the new path.
  Resolution: `GET /healthz` returns HTTP 200, the plain text body `OK`, and `Cache-Control: no-store`. TAuth no longer registers or reserves `/health`. The public health observation and the four endpoint health checks in the manifest use `/healthz`.
  Validation: The updated Go tests and `make test-repository-contract` failed before the change and pass after it. `make test-empty-tenant-bootstrap-runtime`, `make test-oauth-provider-bootstrap-runtime`, `make test-managed-proxy-trust`, `make test-test-fixture-runtime`, `make test-oauth-login-browser`, `make test-installed-gateway`, `make verify-js`, and `make lint` passed. No release, publication, or deployment ran.
  Consumers: LoopAware I084, Prompts I033, Hecate I029, PoodleScanner I097, and `marcopolo.github.io` B008 change their probes to `/healthz`. The first three use the published `latest` image, so their checks need a published TAuth image that contains this change. `interview_room`, NameSignal, and `tyemirov.github.io` select earlier TAuth versions that serve `/health`. Each one must change its probe together with its TAuth version. NameSignal also requires an empty health body, and its browser origin already uses `/healthz` for its own service.
  Changed files: `cmd/server/main.go`, `cmd/server/main_test.go`, `cmd/server/account_disablement_test.go`, `internal/web/health.go`, `internal/web/health_test.go`, `internal/appconfig/oauth.go`, `internal/appconfig/oauth_test.go`, `.mprlab/deploy/resources.yml`, `tests/repository_neutrality_contract_test.go`, `tests/empty-tenant-bootstrap-runtime.sh`, `tests/oauth-provider-bootstrap-runtime.sh`, `tests/managed-proxy-trust.sh`, `tests/test-fixture-runtime.sh`, `tests/oauth-authorization.browser.test.js`, `ARCHITECTURE.md`, and `docs/usage.md`.

- [x] [I238] {I237} Remove the unused deployment config renderer
  FWD no longer calls `render-deployment-config`. The operator supplies the service configuration, and the management API configures tenants. The command, its tests, and several guides still described the earlier Gateway flow.
  Requirements: Remove the command and the code that only it uses. Keep `ResolveContribution` for the management API and the contribution migration command. Keep coverage for contribution validation, service configuration validation, and managed proxy trust.
  Resolution: TAuth no longer has `render-deployment-config`, the render request, or the `tauth_authorization_server` resource. Contribution tests now call `ResolveContribution` directly. Service configuration and proxy-trust tests read the `managed.yaml` service fixture. The guides describe a generic provisioning client and contain no renderer contract. The change also removes `make test-gateway-provisioning` and the test code that ran the Gateway provisioning client, because FWD no longer contains that client. The HTTP provisioning tests keep the same assertions.
  Validation: Go tests for the changed packages, `npm test`, `npm run verify`, `make test-github-config`, `make test-managed-proxy-trust`, and `make lint` passed. No release, publication, or deployment ran.
  Changed files: `cmd/server`, `internal/deploymentconfig`, `tests/managed-proxy-trust.sh`, `tests/fixtures/provisioning`, `tests/fixtures/service-config`, `Makefile`, `.gitignore`, `.mprlab/TERMINOLOGY.md`, `ARCHITECTURE.md`, `docs/advanced-apple-events.md`, `docs/deployment.md`, `docs/github-resource-credentials.md`, `docs/openapi.yaml`, `docs/service-configuration.md`, `docs/tenant-console-operations.md`, and `docs/usage.md`. Removed `tests/deployment-config-renderer.sh`, `tests/deployment-config-renderer-cases.mjs`, and `tests/fixtures/deployment-config`.

- [x] [I237] {B165} Match the manifest and deploy target to FWD v9.3.43 policy
  B165 moved the manifest to the current FWD catalogs. The manifest, `make deploy`, and the guides still followed earlier FWD rules for deadlines, private inputs, and runtime checks.
  Requirements: The manifest declares only inputs and policies that FWD uses. `make deploy` only delegates to FWD. The guides describe the FWD environment and deadline rules.
  Resolution: The `app-deploy` budget is `1h` instead of `5h10m`, because FWD starts it after publication and also uses it to limit lock waits. The manifest no longer declares `tauth-oauth-es256-private-key-base64`, which no target used but FWD required in the environment file. It also no longer declares `deployment.http-health` polling, which FWD uses only for checks attached to a target. `make deploy` no longer checks for the FWD executable, and the shell reports a missing command. The guides state that FWD resolves manifest variables only from the selected file and does not configure tenants or render TAuth configuration.
  Validation: `make test-repository-contract` failed on the unused input and the deployment budget before the change and passes after it. In a separate clone with fixture values, FWD v9.3.43 admitted the changed manifest and stopped at the clean-checkout requirement. With the same values, it rejected the earlier manifest for the missing OAuth key variable. `make test-installed-gateway` and `make lint` passed. No release, publication, or deployment ran.
  Changed files: `.mprlab/deploy/resources.yml`, `Makefile`, `tests/installed-gateway.sh`, `tests/repository_neutrality_contract_test.go`, `.mprlab/POLICY.REPOSITORY.md`, `.mprlab/POLICY.md`, `.mprlab/AGENTS.DEPLOYMENT.md`, `docs/deployment.md`, `docs/tenant-console-operations.md`, `ARCHITECTURE.md`, and `README.md`.

- [x] [I236] Put the password policy under Email and password
  The Configuration form shows **Password policy** as a separate section after **Apple sign-in**, away from the sign-in method that uses it.
  Requirements: **Email and password** is a disclosure heading like **Google sign-in** and **Apple sign-in**, and it contains the password policy. Its **Allow sign-in** switch stays visible in the title row and does not expand or collapse the section.
  Resolution: The password policy fields moved into the **Email and password** details. The separate section and the unused `.provider-heading` styles are gone. The fields, their automatic saves, and the `password_policy` API are unchanged.
  Validation: `make test-console-browser` passed. It covers the title opening and closing the policy fields, the switch position at desktop and 390-pixel widths and with enlarged text, the switch name, and automatic saves of the policy. A render at 900 and 390 pixels shows the fields under **Email and password**.
  Changed files: `web/app/index.html`, `web/app/workspace.css`, `tests/console-workspace.browser.cjs`, and `docs/tenant-console-operations.md`.

- [x] [I235] Make the tenant console provider titles expandable
  The Google and Apple sections show a title and then a separate credentials disclosure that holds everything in the section.
  Requirements: **Google sign-in** and **Apple sign-in** are the disclosure headings. Remove the "Google credentials" and "Apple credentials" headings. Keep each **Allow sign-in** switch visible in its title row, and do not expand or collapse the section when an owner uses it. Keep the provider settings load failure visible while the Apple section is collapsed. **Email and password** has no details and stays a plain title. Fields, saving, and validation do not change.
  Resolution: The provider titles are the summaries of their own details, and the credentials headings are gone. Each switch sits in the title row outside the summary, so it changes sign-in only. With enlarged text on a narrow screen, the title moves below the switch. Each switch name includes **Allow sign-in**, so it differs from the title that expands the section. The provider settings load failure appears above the Apple title in both states.
  Validation: `make test-console-browser` covered both titles opening and closing their fields, the switch position at desktop and 390-pixel widths and with enlarged text, the switch names, the switch labels leaving the details unchanged, and the load failure next to the Apple title while the section is collapsed and expanded. `make test-js`, `make verify-js`, `make test-console-pages`, and `make lint` passed.
  Changed files: `web/app/index.html`, `web/app/workspace.css`, `tests/console-workspace.browser.cjs`, and `docs/tenant-console-operations.md`.

- [x] [I234] (P1) Adopt versioned schema migrations for the TAuth database
  Goal: TAuth changes its persistent schema only through gormigrate schema migrations. New and existing databases get the same sequence of schema migrations.
  Smith I016 makes versioned schema migrations mandatory for each Go application with a persistent database. The Governor normalizer warns that `go.mod` requires `gorm.io/gorm` without a direct `github.com/go-gormigrate/gormigrate/v2` requirement.
  The Pingwin v1.2.0 deployment failed because GORM `AutoMigrate` ran only on an empty database. B163 and I233 show the same risk in TAuth: the v2.2.38 startup could not upgrade the v2.2.37 database.
  The next Governor update adds these rules to `.mprlab/POLICY.md` and to the Persistence and Testing sections of `.mprlab/AGENTS.GO.md`.
  Smith I017 adds a shared schema migration runner and schema check to `tyemirov/utils`. If that package is released before this work starts, use it.
  Database inventory:
  - TAuth database: `server.database_url` in the service configuration, which the `tauth.native-config` asset holds. Production uses the database file in volume `mprlab-nginx-gateway_tauth-data`, mounted at `/data`.
  - The server opens the database as six stores: `control_store`, `refresh_store`, `user_store`, `nonce_store`, `oauth_store`, and `github_login_store`.
  Current schema code:
  - `ensureSchemaVersion` in `internal/authkit/database_helpers.go` keeps a hand-rolled version for each store in a `schema_migrations` table with `store_name` and `version`.
  - If the stored version differs from the code version, the store runs `AutoMigrate` for its models and writes the version. This runs without a transaction and without a schema check.
  - `github_login_transactions` and `auth_transient_capacity_locks` belong to more than one store.
  - `deployment/migrations` makes `tenant_imports` with `AutoMigrate`. Only `cmd/testfixture` and `internal/testconfig` use it (M409).
  - The live control and refresh tables come from the I233 conversion. The other tables come from earlier `AutoMigrate` runs.
  - The hand-rolled table uses the `schema_migrations` name that the Go guide gives to the gormigrate migration history.
  Requirements:
  - Record the database inventory in a source-controlled document.
  - Before adoption, make the schemas of all live databases in the inventory equal.
  - Set the baseline schema to that live schema. Include each orphaned column, which is a column that the live database has and the current models do not declare.
  - Use one sequence of schema migrations for all six stores in the database.
  - In the first schema migration, use frozen model copies of the baseline schema. On a database without application tables, make the baseline schema. On a database with the baseline tables, run the schema check against the baseline schema.
  - Replace the hand-rolled per-store versions with the gormigrate migration history in the first schema migration.
  - Remove the orphaned columns in a later schema migration.
  - Remove `ensureSchemaVersion` and each `AutoMigrate` call. Do not call ORM schema synchronization outside a schema migration.
  - Apply the pending schema migrations and the schema check in one transaction. If the schema check finds a difference, roll back the transaction.
  - The `tauth-api` service (the root `tauth` command) is the one process that applies the schema migrations to a retained database.
  - The `console-bootstrap --provider-file`, `console-google-client-replace`, `tenant-key-replace`, `doctor`, and `preflight` commands compare the migration history with their migration list and run the schema check. They do not apply schema migrations.
  - Decision (December 11, 2026): a new database is a one-off manual operator step. `console-bootstrap --tenant-file` stays that step: on a database without tables, it applies the same schema migrations and the schema check before it stores the console. On any other database, it compares like the commands above. Regular schema migrations run in `tauth-api` with gormigrate.
  - Decision (December 11, 2026): TAuth does not check database availability and has no retry for schema migrations. `tauth-api` applies the schema migrations at startup as an ordinary database call. A failure stops startup with an error that names the operation, the driver, and the cause. A request whose database call fails returns a server error.
  - Do not add down migrations.
  Validation:
  - In unit tests, make a new database only through the schema migrations. Then run the schema check. The test must fail when a model changes without a schema migration.
  - Apply the schema migrations to a copy of the baseline schema with the hand-rolled `schema_migrations` table, orphaned columns, and rows. Verify that the rows stay.
  - Apply the other schema migration tests in the Testing section of `.mprlab/AGENTS.GO.md`.
  - Verify that the Governor normalizer gives no schema migration warning for `go.mod`.
  - Run `make ci`.
  Resolution (December 11, 2026): `github.com/go-gormigrate/gormigrate/v2` v2.1.7 is a direct requirement. `internal/schemamigration` applies a gormigrate sequence inside the caller's transaction and runs the schema check; `internal/databaseschema` holds the TAuth sequence and frozen baseline; `internal/databasemigration` supplies the current models. `tauth-api` migrates at startup, `console-bootstrap --tenant-file` migrates only a database without tables, and the other commands, `doctor`, and `preflight` verify. Stores, the control plane, and the tenant import change no schema. Startup also rejects a recorded schema migration that the sequence does not contain.
  Production evidence: a read-only snapshot of the live database matched the current models except the orphaned `deployment_migrations` table and `tenant_imports`, the table of the current `migrations.Receipt` model (M409). It had no orphaned columns. `202612110000_baseline_v2_2_38` freezes that schema, and `202612110001_drop_deployment_migrations` removes the orphaned table. The snapshot copy was deleted.
  Rehearsals: a new database made only through the schema migrations equals the production schema in columns, types, nullability, defaults, and indexes. A database made by the v2.2.38 stores, with the production-only tables and rows added, was adopted and kept the row count of each retained table. After v2.2.38 tries to start on a migrated database, it stops with `control_store.schema.sqlite`, and the next start keeps the history. On PostgreSQL 17, a new database migrated, verified, migrated again, and accepted writes from all six stores.
  Independent review found that a v2.2.38 start attempt made the next start drop the history, that has-many foreign keys depended on model order, and that startup ignored unknown history. Each is fixed with a test. The check confirms foreign keys by name and does not compare column defaults or foreign key actions; `docs/deployment.md` states this. The Governor normalizer reports no schema migration warning.
  Pending production operation: the next `make deploy` applies the schema migrations to the production database. Earlier releases do not start on it afterward.
  Changed files: `go.mod`, `go.sum`; new `internal/schemamigration`, `internal/databaseschema`, `internal/databasemigration`, and the `schema_models.go` files in `internal/authkit` and `internal/oauthserver`; `internal/authkit/database_helpers.go` and the store constructors; `internal/controlplane/store.go`; `internal/oauthserver/database_store.go`; `internal/runtimeconfig/load.go`; `internal/testconfig/database.go`; `deployment/migrations/tenants.go`; `cmd/server/main.go`, `console.go`, `console_client.go`, `key_replace.go`; `cmd/testfixture/main.go`; tests in those packages, with `internal/controlplane/schema_order_test.go` moved to `internal/databaseschema`; `docs/deployment.md`, `docs/tenant-console-operations.md`, `ARCHITECTURE.md`, and `.mprlab/TERMINOLOGY.md`.

- [x] [I233] (P0) {B162} Migrate the retained v2.2.37 production SQLite database
  The operator selected a one-time conversion of the retained database to the v2.2.38 schema. This supersedes the empty-database procedure in B163 for this cutover. Preserve tenant and user IDs, owner and provider bindings, password credentials, tenant keys, OAuth grants, and application refresh-token families. Verify the conversion on a consistent snapshot before replacing the live database.
  On December 9, 2026, the operator-hosted conversion rebuilt the control and refresh tables on a copy with the v2.2.38 ORM models. It authenticated the stored configurations and derived each refresh token's family root. The released image opened the converted production database with the existing server key.
  Verification covered SQLite integrity and foreign keys, every stored revision reference, encrypted configuration, and a row comparison before production traffic resumed. An interrupted restore retained the entire original database. The live service preserved 21 application tenant IDs, 73 account IDs and their public user IDs, 73 provider links, and both password hashes. Two new refresh tokens had pre-cutover parents and retained the same tenant, user, and family root. Public health and console discovery returned HTTP 200.
  The private recovery record holds the pre-cutover file set, sealed snapshots, converter source, and results. The service uses its ordinary v2.2.38 startup path. Independent review and final `make ci` passed.
  Policy review (December 11, 2026): The archived converter contains no SQL statements or fragments. Its Go source uses GORM structured queries and `Migrator` methods. It reads the SQLite catalog `sqlite_schema` and the `pragma_integrity_check` and `pragma_foreign_key_check` table-valued functions by name, and sets `_pragma=foreign_keys(...)` in its connection strings. Its Python host scripts copy databases with the SQLite Online Backup API.
  The deployment guide keeps no procedure for the completed cutover; this entry and the private recovery record keep it. The guide states that startup `AutoMigrate` does not convert every earlier schema, and that a local v2.2.37 database is removed before v2.2.38 starts, as P004 decided.
  Changed documents include `ARCHITECTURE.md`, `docs/deployment.md`, and `docs/tenant-console-operations.md`.

- [x] [I225] Use the standard MPR Lab header and footer on the public site
  The homepage and integration guide use `mpr-header` with the console owner's sign-in methods in place of the "Tenant console" link, and `mpr-footer` with the four-way theme control and the MPR Lab projects menu. An interactive sign-in opens `/app/`. A signed-in visitor reaches the console from the avatar menu. Theme choice is shared with the console. The homepage no longer shows the sign-in flow diagram.
  Resolution: `docs/site.js` loads the console bootstrap and the shared account controls. `docs/landing.css` defines the four palettes. The console footer uses the same projects menu.
  Validation: `make test-js` covered the no-JavaScript page contract, the header redirect, the console menu item, the theme choices, and the fallback project links. Chromium on the local stack showed the Google sign-in control, the projects menu, all four palettes, and no console errors.
  Changed files include `docs/index.html`, `docs/usage.html`, `docs/landing.css`, `docs/site.js`, `web/app/owner-auth.js`, `web/app/index.html`, `web/app/workspace.css`, and `tests/docs-landing.browser.test.js`.

- [x] [I226] Compact the tenant console password policy and session key rows
  Minimum characters is a narrow numeric field on one row with the character-mix requirement. The backend session key description and its export action share one row. The integration panel no longer asks for a customer API origin when none is set.
  Validation: `make test-console-browser` passed, including the key export without a customer API origin.
  Changed files include `web/app/index.html`, `web/app/workspace.css`, `web/app/integration.js`, and `tests/console-workspace.browser.cjs`.

- [x] [I001] Redesign the public TAuth landing page.
  The indexable homepage explains supported sign-in methods, tenant isolation, sessions, account recovery, and OAuth. The signed-out console has a compact product introduction without a duplicate sign-in notice. The integration guide starts with a static quickstart, and canonical metadata, structured data, the sitemap, and robots rules agree on the public entry points.
  Validation: Independent SEO and Smith styling reviews, Chromium with JavaScript disabled and unavailable CDN modules, narrow console rendering, and the Pages artifact check.
  Changed files: `docs/index.html`, `docs/landing.css`, `docs/usage.html`, `docs/robots.txt`, `docs/sitemap.xml`, `web/app/index.html`, `web/app/workspace.css`, `web/app/workspace.js`, and the public-page and console tests.

- [x] [I002] Consolidate tenant configuration and clarify the App hierarchy.
  Application and Google settings use separate compact rows. Configuration contains a browser and backend disclosure with a bookmark destination. The tenant header shows the immutable ID and a clipboard action. App and tenant icons distinguish the hierarchy, and tenant creation accepts an optional environment.
  Validation: Chromium verified desktop and narrow layouts, copied IDs, signed-out bookmarks, setup results, fresh key exports, and pointer access below the sticky header.
  Changed files: `web/app/index.html`, `web/app/workspace.css`, `web/app/workspace.js`, `web/app/integration.js`, `README.md`, `docs/usage.md`, `docs/tenant-console-operations.md`, and `tests/console-workspace.browser.cjs`.

- [ ] [I227] Add a Content Security Policy to the tenant console
  The console page loads the Google Identity Services script and has no Content Security Policy, so every script on the page can read form fields, including the write-only Apple key and Pingwin API key before they are sent. Define a policy that allows the console origin, `accounts.google.com`, the mpr-ui assets, and the runtime API origin from `runtime.json`. The API origin varies by deployment, so the policy needs a delivery mechanism that the static Pages host supports.

- [x] [I228] Use illustrations on the public homepage
  The hero leaves its right half empty, and the capability cards contain only text. Add a decorative illustration of application sign-in, the resulting session, and an API session check beside the hero text. Add an icon to each capability card. The header shows a TAuth mark with the name. The name links to the homepage only from other pages.
  Requirements: The illustration and icons use the four site palettes, are hidden from assistive technology, and contain no interactive controls. Phone-width layouts can omit the illustration. Update the landing test that requires a hero without a figure.
  Open decision: the TAuth mark. The repository has no logo asset.
  Resolution: The hero shows a decorative sign-in, session, and API check illustration beside the text. The illustration is hidden from assistive technology and omitted at phone width. Each capability card has an icon. The header shows a TAuth mark with the name; the brand is plain text on the homepage and links to it from the integration guide. Decision: the TAuth mark is an inline SVG letter T in a rounded square.
  Validation: `tests/docs-landing.browser.test.js` covers the illustration, icons, and brand link in each palette.
  Changed files: `docs/index.html`, `docs/usage.html`, `docs/landing.css`, `web/app/palette.js`, and `tests/docs-landing.browser.test.js`.

- [x] [I229] Present TAuth as a hosted service on the public pages
  Owners use the hosted tenant console and API, so the public pages do not emphasize self-hosting. Remove "Self-hosted" from the homepage eyebrow, title, description, and structured data. Make the tenant console the primary homepage action and the integration guide the secondary action. Replace the "Try it locally" `make up` card with the `tauth.js` and `initAuthClient` snippet for `https://tauth-api.mprlab.com`. Move self-hosting and the database choice into one FAQ answer. Rename "Common questions" to "FAQ". Apply the same emphasis to the integration guide quickstart and the signed-out console introduction.
  Open decision: whether every visitor can enroll as an owner on the hosted console. The primary homepage action depends on it.
  Resolution: The homepage drops "Self-hosted" from the eyebrow, title, description, and structured data. **Open the tenant console** is the primary action and the integration guide the secondary action. The local `make up` card became a `tauth.js` and `initAuthClient` snippet, and self-hosting with the database choice is one FAQ answer. "Common questions" is now "FAQ". The integration guide quickstart starts with the hosted console. The current contract settles the open decision: each verified Google user can enroll as an owner.
  Changed files: `docs/index.html`, `docs/usage.html`, `docs/usage.md`, and `tests/docs-landing.browser.test.js`.

- [x] [I230] Align the tenant console sign-in provider sections
  Remove the "Add Apple credentials to allow sign-in." hint. Keep the Apple status line for the provider settings load failure. Show Google sign-in as a collapsible section, like Apple credentials and Password policy.
  Validation: `make test-console-browser` covers the collapsed Google section and the Apple section without the hint.
  Resolution: The Apple hint is gone; the status line remains only for a provider settings load failure. Google sign-in is a collapsible section like Apple credentials and Password policy.
  Validation: `make test-console-browser` covered the collapsed Google section and the Apple section without the hint.
  Changed files: `web/app/index.html`, `web/app/provider-settings.js`, `web/app/workspace.css`, and `tests/console-workspace.browser.cjs`.

- [x] [I231] Derive the Apple Key ID and return URL in the tenant console
  Owners enter the Services ID, Team ID, and private key file, plus optional App IDs. The console reads the Key ID from the `AuthKey_<KEYID>.p8` file name and accepts a typed Key ID only when the file name does not contain one. The Apple return URL is `<Customer API origin>/auth/apple/callback`, because the customer API proxies that route to TAuth. The console shows the return URL read-only with a copy action, like the Google authorized JavaScript origins.
  Requirements: The service derives the stored Apple redirect URI from the Customer API origin, and the providers resource no longer accepts it. Obtain independent architect review of the providers resource change before implementation.
  Open decision: the Apple return URL for a tenant without a Customer API origin.
  Resolution: The console reads the Key ID from `AuthKey_<KEYID>.p8` and accepts a typed Key ID only when the file name has none. The service derives the Apple redirect URI as `<customer API origin>/auth/apple/callback`, and the providers resource no longer accepts `redirect_uri`. The form shows the Return URL read-only with a copy action. Decision: Apple credentials require a customer API origin, and a write without one returns 409 `customer_api_configuration_required`. A configuration edit changes the stored Return URL only when the customer API origin changes. A stored Return URL that differs from the derived one stays until the next Apple save, and the form shows the URL that save stores. Contribution-bound tenants keep the Return URL of their contribution.
  Validation: Go tests cover derivation on the first save, a moved origin, a cleared origin, an unrelated edit that keeps a different stored URL, and an Apple save that derives it. `make test-js` and `make test-console-browser` cover Key ID parsing and the read-only Return URL.
  Changed files include `internal/controlplane/providers.go`, `internal/controlplane/resources.go`, `web/app/provider-settings.js`, `web/app/provider-payloads.js`, `web/app/workspace.js`, `web/app/index.html`, `docs/openapi.yaml`, `docs/tenant-console-operations.md`, and `cmd/server/providers_test.go`.

- [x] [I232] Show all invitation setup steps in the Invitations section
  "Set up email sign-in" opens Configuration and focuses the email and password switch. After a pointer click, Chromium draws no focus indicator, and the page gives no reason for the move. The service reports one missing requirement at a time. An owner returns to Invitations up to four times: allow email and password sign-in, configure email delivery, set the invitation setup URL, and activate the configuration.
  Requirements: The invitations resource reports every missing requirement. The Invitations section lists each remaining step with its state. The email and password switch, the invitation setup URL, and activation work in place. A step that opens Configuration scrolls to and highlights its field, states why invitations need it, and offers a return to Invitations.
  Resolution: The invitations resource reports `requirements`, every missing step for the latest saved revision, plus `configuration_inactive` when that revision is not active. A send while invitations are unavailable returns 409 `management.invitations_not_enabled` with the same list in `details.requirements`. **Finish invitation setup** in Invitations lists the four steps with their states. **Allow** and **Activate** (or **Resume** for a suspended tenant) work in place and show activation errors under the steps. **Add key** and **Enter URL** open Delivery setup in the same section, highlight the field, and state why invitations need it. Contribution-bound tenants see that the deployment manifest manages delivery.
  Validation: Go tests assert the full requirement list in each tenant state and the 409 details. `make test-js` covers the client contract. `make test-console-browser` completed every step from the checklist without leaving Invitations.
  Changed files include `internal/controlplane/invitations.go`, `internal/controlplane/management.go`, `docs/openapi.yaml`, `web/app/index.html`, `web/app/client.js`, `web/app/invitations.js`, `web/app/invitations-view.js`, `web/app/workspace.js`, `web/app/workspace.css`, `docs/tenant-console-operations.md`, `cmd/server/sign_in_policy_test.go`, `cmd/server/invitations_test.go`, `tests/console-invitations.test.js`, and `tests/console-workspace.browser.cjs`.

## Maintenance

### Recurring

- [ ] [M400R] (P2) Backlog hygiene and archive
  Goal:
  Keep the issue tracker reliable, readable, and focused on active work while preserving resolved history in the appropriate archive.

  Requirements:
  - Cadence: run weekly during active development and before each release cut.
  - Validate section names, identifier prefixes, recurrence suffixes, priority markers, dependencies, and duplicate IDs against the current `issues-md-format.md`.
  - Reconcile stale statuses, duplicate issues, broken references, obsolete instructions, and entries filed under the wrong section.
  - Before archival, update source documents with durable results from each resolved non-recurring issue.
  - Preserve the complete issue entry and its ID in the repository archive.
  - Keep active, blocked, planning, and recurring entries visible in `ISSUES.md`.

  Deliverables:
  - Normalized `ISSUES.md` structure and statuses.
  - Updated archive with complete entries removed from the active tracker.
  - A short `Last run:` note summarizing the cleanup and any follow-up issues filed.

  Validation:
  - Re-read `ISSUES.md` after edits and confirm every issue is under the right section with a unique section-aware ID.
  - Confirm recurring entries remain open and keep the `R` suffix.
  - Confirm no active, blocked, recurring, or planning work was archived.

  Last run 2026-12-02: Archived 38 resolved entries. Preserved the complete entries and validated unique IDs and declared dependencies across both files.
  Open, taken, planning, and recurring work stays active. TA-434 retains its existing ID.

- [ ] [M401R] (P2) Polish open issues
  Goal:
  Keep unresolved work executable by making each open issue concrete, ordered, and testable.

  Requirements:
  - Cadence: run weekly during active development and before handing a repo to automated execution.
  - Review every unresolved non-recurring issue for missing context, dependencies, repro steps, acceptance criteria, and validation expectations.
  - Make priorities concrete and ensure each open issue has actionable deliverables.
  - Merge duplicate open issues or add explicit dependency links when separate entries must remain.
  - Do not close or implement issues as part of this polish pass unless that work is separately requested.

  Deliverables:
  - Open issues with enough detail for a person or agent to execute without rediscovery.
  - New or updated dependency markers where ordering matters.
  - A short `Last run:` note listing the number of issues polished and any blockers found.

  Validation:
  - Sample the open entries after the pass and confirm each has clear next actions and validation expectations.
  - Confirm no recurring runbook was marked complete.
  - Confirm duplicates were merged or explicitly cross-referenced.

- [ ] [M402R] (P2) Architecture and policy review
  Goal:
  Catch architecture, policy, and workflow drift before it becomes hidden maintenance debt.

  Requirements:
  - Cadence: run monthly, before large refactors, and after major framework or runtime changes.
  - Review the codebase, docs, and workflow against `AGENTS.md`, `POLICY.md`, stack guides, and the current architecture notes.
  - Look for drift from forward-only contracts, edge-validation boundaries, smart-constructor usage, testing policy, and module ownership.
  - Classify each finding by its requested outcome. Record concrete scope, priority, and validation.
  - Close the pass with a no-action note only when the review finds no actionable drift.

  Deliverables:
  - Correctly classified issues for each actionable architecture or policy drift finding.
  - Updated notes on areas reviewed and areas intentionally left unchanged.
  - A short `Last run:` note with the review scope and outcome.

  Validation:
  - Confirm every finding is represented as an issue with owner-readable context and validation criteria.
  - Confirm no implementation changes were mixed into the review runbook unless separately requested.
  - Confirm all recurring runbooks remain open.

- [ ] [M403R] (P1) Dependency and security audit
  Goal:
  Keep third-party dependencies, runtime versions, and security-sensitive configuration within the current supported contract.

  Requirements:
  - Cadence: run weekly for active apps and before each release cut.
  - Inspect package managers, lockfiles, language toolchains, container bases, and generated clients for known vulnerabilities or stale direct dependencies.
  - Review auth, secret, CORS, CSP, SQL, network, and service-authorization configuration for drift from the current contract.
  - Prefer current supported dependencies; do not add compatibility shims for obsolete dependency behavior.
  - File each actionable vulnerability, unsupported runtime, or security-contract gap under its outcome-based issue section.

  Deliverables:
  - Documented audit commands or data sources used for the pass.
  - Updated issues for each actionable dependency or security finding.
  - A short `Last run:` note with clean result or follow-up issue IDs.

  Validation:
  - Rerun the repository-native audit, lint, or dependency checks used for the pass.
  - Confirm every finding is either filed, fixed under a separate issue, or explicitly marked not applicable with evidence.
  - Confirm no secrets or private payloads were written into the tracker.

  Last run 2026-08-21: A Codex Security source scan created issues B055 through B065.

- [ ] [M404R] (P1) CI, release, and artifact health
  Goal:
  Keep the repository's validation, release, publication, and generated artifact surfaces trustworthy.

  Requirements:
  - Cadence: run before every release, publish, or deploy, and weekly for critical services.
  - Verify repository-native CI, lint, format, coverage, release, publish, Docker image, Pages, and artifact workflows still match the documented contract.
  - Check generated artifacts, release tags, published images, and Pages outputs for source-to-public drift.
  - File concrete follow-up issues for failing gates, stale artifacts, missing release prerequisites, or undocumented workflow changes.
  - Do not perform production deployment from this runbook unless the operator explicitly requests that deployment.

  Deliverables:
  - Recorded gate status and artifact surfaces inspected.
  - Follow-up issues for each reproducible CI, release, publish, or artifact drift problem.
  - A short `Last run:` note with commands run and any skipped surfaces.

  Validation:
  - Use repository-native `make` targets or documented release helpers for checks.
  - Confirm release and deployment ownership boundaries remain separate.
  - Confirm public or published artifacts match the intended source revision when that surface is inspected.

- [ ] [M405R] (P1) Code contract and static hygiene
  Goal:
  Keep source contracts explicit, current, and statically guarded against policy drift.

  Requirements:
  - Cadence: run monthly and before large refactors.
  - Scan for dead code, unused exports, duplicated literals, silent fallbacks, legacy aliases, compatibility reads, and zero-but-invalid domain states.
  - Check static analysis, coverage, schema, and contract guards that are supposed to prevent drift.
  - File each concrete violation under its outcome-based issue section.
  - Keep the current canonical contract only; do not preserve obsolete behavior unless a product requirement explicitly says so.

  Deliverables:
  - Issue entries for each actionable static hygiene or contract violation.
  - Notes on static tools, searches, and contract guards used during the pass.
  - A short `Last run:` note with clean result or follow-up issue IDs.

  Validation:
  - Rerun the relevant static checks, contract tests, or repository searches used to identify drift.
  - Confirm every finding has a narrow follow-up issue and does not duplicate existing backlog work.
  - Confirm no implementation changes were mixed into the audit unless separately requested.

- [ ] [M406R] (P1) Production drift and health
  Goal:
  Detect when production, public, or scheduled runtime state has drifted from the intended repository contract.

  Requirements:
  - Cadence: run weekly for deployed services and after each publish or deploy.
  - Compare current source, runtime configuration, published images, public routes, scheduled jobs, and health checks for drift.
  - Inspect real operator-facing surfaces rather than assuming merged source is deployed.
  - File follow-up issues for stale images, stale Pages output, missing routes, failed monitors, invalid production config, or undocumented runtime differences.
  - Stop before production deploy or destructive operator actions unless the operator explicitly requests them.

  Deliverables:
  - Recorded source revision, public artifact, route, image, or health surfaces inspected.
  - Follow-up issues for each source-to-runtime drift finding.
  - A short `Last run:` note with evidence links or commands used.

  Validation:
  - Verify inspected production or public surfaces directly where access is available.
  - Confirm any deploy-required finding is filed with the exact publish/deploy boundary and owner.
  - Confirm no production state was changed by the audit unless explicitly requested.

- [ ] [M407R] (P2) Documentation and runbook hygiene
  Goal:
  Keep durable documentation and runbooks aligned with the current behavior users and operators actually rely on.

  Requirements:
  - Cadence: run before release cuts and after merge bursts that change user-facing or operator-facing behavior.
  - Review README, ARCHITECTURE, PRD, CHANGELOG, docs, runbooks, setup guides, and local workflow notes for stale behavior or missing new contracts.
  - Update docs when closed issues changed durable behavior, public APIs, operator workflows, release semantics, or deployment expectations.
  - Remove or rewrite stale instructions instead of preserving obsolete alternatives.
  - File separate issues for documentation gaps that require product or implementation decisions.

  Deliverables:
  - Updated documentation or filed follow-up issues for each gap.
  - A short `Last run:` note listing docs inspected and changes made.
  - Cross-references from archived issue history to durable docs when useful.

  Validation:
  - Check links, command names, paths, and public contract descriptions touched by the pass.
  - Confirm docs describe the current canonical path only.
  - Confirm issue archive and active tracker references remain consistent.

  Last run 2026-12-02: Reviewed 38 resolved entries against the current architecture, integration, and operator guides.
  Updated the architecture, application subjects, account lifecycle, deployment, and console operations guides.

- [x] [M408] {F029} Remove the tenant Pingwin transport bridge
  `internal/controlplane/email_transport_bridge.go` removed stored tenant Pingwin addresses and timeouts at service startup and console bootstrap.
  Resolution: Deleted the bridge, its test, and both calls. The P004 decision replaces the existing database with an empty one, so no stored configuration needs the bridge.
  Validation: `make ci` passed without the bridge.
  Changed files: `internal/controlplane/email_transport_bridge.go`, `internal/controlplane/email_transport_bridge_test.go`, `cmd/server/main.go`, and `cmd/server/console.go`.

- [ ] [M409] Move tenant import setup out of the deployment migration package
  No service binary registers `migrations.NewCommand`. Its `tenant-ownership`, `freeze-source`, and `freeze-contribution` commands run only in tests. Test setup and `cmd/testfixture` call `migrations.Apply` to seed tenants through map inserts and a `tenant_imports` receipt table.
  Requirements: Delete the unregistered commands with their tests. Move tenant seeding into test support or `cmd/testfixture`, and write tenants through the control-plane models.
  The `examples/multi-tenant` and `examples/tauth-demo` Compose files mount `tenants.import.yaml`, which no service command reads. Remove the mounts and import files, or replace them with the current console setup.
  Validation: No production package imports the migration package, and `make ci` passes.


### Other work

- [ ] [TA-434] (P1) Add `tauth doctor` to proactively diagnose auth misconfiguration.
  Provide a CLI command that reads `config.yaml` and prints a focused, actionable report (and stable error codes) for common “can’t authenticate” issues: origin not configured/unknown, ambiguous origins requiring tenant override, CORS allowlist missing the frontend origin, cookie scope collisions, cookie_domain/localhost pitfalls, missing/incorrect `enable_tenant_header_override` for shared-origin clients, and JWT validation parameters to sync with downstream services (issuer, session cookie name, tenant signing key fingerprints). Include a dedicated check/hint for issuer mismatch with common downstream validators (e.g. expecting `mprlab-auth` vs TAuth issuer `tauth`).

## Features

- [x] [F034] (P1) Add an MCP endpoint to a tenant without a complete contribution
  Only a provisioning contribution could set a tenant's OAuth resource. A contribution replaces all sign-in settings, needs every private value, and cannot contain the Credential Manager flow (B175). The NameSignal MCP endpoint was live, but TAuth rejected each connection with `invalid_target`.
  Requirements: Change the OAuth lifetimes, client metadata setting, and resources through the provider resource. Keep all other tenant settings. Keep registered clients and GitHub credential keys, and do not disclose the keys. Create a draft that needs activation.
  Resolution: `PATCH /api/management/tenants/{tenant_id}/configuration/providers` accepts `oauth`, and `GET` returns the public OAuth settings. `enabled: false` removes the settings. A tenant with a provisioning binding still returns `409`.
  Validation: HTTP tests use a tenant with Google web, iOS, Android Credential Manager, Apple, password, email, and allowlist settings. They compare the complete stored tenant before and after activation, and send Claude Code and Codex authorization requests. They also cover rejected settings, unchanged requests, removal, registered clients, and GitHub keys.
  Remaining: The release, the deployment, and the NameSignal activation are production operations.
  Changed files: `internal/controlplane/providers_oauth.go`, `internal/controlplane/providers.go`, `cmd/server/providers_oauth_test.go`, `cmd/server/provisioning_oauth_test.go`, `docs/openapi.yaml`, `docs/oauth-operations.md`, `docs/tenant-console-operations.md`, `ARCHITECTURE.md`, and `CHANGELOG.md`.

- [x] [F033] (P2) {B174} Edit the `allowed_users` list in the tenant console
  An owner could not see or change the list in the console.
  Requirements: Show and edit the list in Configuration. Separate unrestricted sign-in from an empty list. Prevent an accidental empty list. Keep the owner's list through contributions.
  Resolution: The owner configuration API returns and accepts `allowed_users`. Omission keeps the list, `null` removes it, and `[]` permits no one. The console has an **Allowed users** section with a switch and one email per line. It saves a valid list when the owner leaves the field and holds an empty or invalid list. The section title shows the saved restriction. A change to the list alone is an owner policy change, so the next contribution does not conflict.
  Validation: HTTP tests cover the field values, rejected lists, and sign-in before and after the next contribution. Unit tests and a Chrome test cover the editor. `make test-console`, `make test-console-browser`, `make test-js`, `make verify-js`, and `make lint` passed.
  Changed files include `internal/controlplane/management.go`, `internal/controlplane/resources.go`, `internal/controlplane/provisioning.go`, `internal/tenants/config.go`, `web/app/workspace.js`, `web/app/requirements.js`, `web/app/index.html`, `docs/openapi.yaml`, and `docs/tenant-console-operations.md`.

- [x] [F032] (P1) Add Apple sign-in to the OAuth login page
  Let a user who has only an Apple account authorize an MCP client without an existing website session.
  Requirements: Show an Apple control only for tenants that can complete Apple sign-in on the issuer. Use the existing Apple flow and continue the same pending authorization request. Keep the website user ID as the token subject.
  Resolution: The login page showed Google, GitHub, and password controls only. `GET /oauth/login?provider=apple` now starts the tenant's Apple flow for the pending request. The browser cookie holds the login page address, so Apple does not receive the pending request. The callback issues the normal session and continues to consent. A failed sign-in returns to the login page with a message. The page shows no control when Apple sign-in is off or the Apple return URL uses another host, because session cookies belong to the callback host.
  Validation: HTTPS tests with a local Apple service cover the shared user ID, a first Apple sign-in, unavailable controls, cancellation, provider failure, the allowlist, a disabled account, a foreign callback, another browser, and replay. A Chrome test covers Apple's cross-site form return with Strict session cookies. Live Apple sign-in was not tested.
  Changed files include `internal/authkit/apple_oauth_login.go`, `internal/authkit/apple_oauth.go`, `internal/authkit/oauth_login_completion.go`, `internal/authkit/routes.go`, `internal/oauthserver/server.go`, `docs/usage.md`, `docs/oauth-operations.md`, and `docs/openapi.yaml`.

- [x] [F031] Add Apple sign-in for Android apps
  Let a native Android app complete Sign in with Apple in the system browser and receive the normal TAuth session in its own cookie jar.
  Requirements: `apple_oauth.android_redirect_uris` lists the exact app return addresses. Discovery, start, callback, and code exchange use these addresses. The browser receives no session. The user keeps the public user ID of Apple sign-in on iOS and the website.
  Resolution: `GET /auth/apple/native/config?platform=android` returns the app settings. `GET /auth/apple/start` accepts a registered `redirect_uri`, the app's `state`, and a PKCE S256 challenge, and keeps them in the signed Apple state. The callback returns a one-time code or an error code to the app. `POST /auth/apple/native/sessions` exchanges the code and verifier for the session. The provider grant cipher seals the code, and the nonce store makes it single-use for 60 seconds, so the database schema is unchanged. Each address needs a private-use scheme that contains a period. The tenant console has an **Android return addresses** field.
  Validation: HTTP tests cover the shared user ID, cancellation, provider failure, account state, address and PKCE binding, replay, expiry, foreign callbacks, and storage failure. `make test-go`, `make lint`, `make test-js`, `make verify-js`, `make test-deployment-config-renderer`, and `make test-console-browser` passed. Sign-in on an Android emulator or device with Apple's production service was not tested.
  Changed files include `internal/authkit/android_apple_login.go`, `internal/authkit/routes.go`, `internal/authkit/apple_oauth.go`, `internal/tenants/config.go`, `internal/controlplane/providers.go`, `web/app/provider-payloads.js`, `docs/openapi.yaml`, and `docs/usage.md`.

- [x] [F030] Add Google web sign-in through a browser redirect.
  Let a tenant enable Google authorization code sign-in through the providers resource. Bind each request to its browser, tenant, Google web client, and approved HTTPS callback. Issue the normal session after identity verification. Give the application a fixed error code on Google and Apple sign-in failures when TAuth can verify its frontend origin.
  The `google_web` provider draft takes the current web client ID and a write-only secret. TAuth derives the callback from the HTTPS customer API origin. An ID change clears the old credential. Google web sign-in uses a single-use transaction, S256 PKCE, and a nonce. Google and Apple verify the browser and current return origin before redirecting.
  Focused checks reproduced the missing provider field and Apple's HTTP 400 or 401 response on cancellation or invalid state. After the change, `make test-authkit`, `make lint`, and focused `make test-go` checks with the race detector passed. HTTPS tests covered activation, policy changes, callback changes, secret handling, browser binding, replay, identity claims, allowlists, recovery, and credential redaction.
  Review tests reproduced foreign Apple callbacks clearing a pending sign-in, a start on the wrong host, and valid return URLs producing oversized state. Apple now checks the configured authorization origin before using the browser credential and requires the HTTPS callback host at start. Both callback methods accept the signed state for a 3,200-byte return URL. TAuth checks the 8,192-byte state limit before redirecting. The console owner sign-in browser test passed.
  Implementation and tests are in `cmd/server/`, `internal/authkit/`, `internal/controlplane/`, and `internal/tenants/`. The contract is in `docs/openapi.yaml`, `docs/usage.md`, `docs/tenant-console-operations.md`, `docs/service-configuration.md`, `docs/authentication-limits.md`, `ARCHITECTURE.md`, and `README.md`.

- [x] [F027] Set up invitations in one place
  Move invitation delivery setup from Configuration into the Invitations section. Replace the documentation link with a form for the invitation setup URL, the Pingwin server address, the write-only API key, and both timeouts. Save complete values automatically through the providers resource.
  Resolution: Invitations starts with **Delivery setup**. The form validates the setup URL against the tenant's frontend origins, requires a key for a new or changed server address, and saves a complete set after a committed edit as a provider draft. The API key field is write-only and clears after the save, on tenant change, on sign-out, and on page close. Invitation prerequisites link to the delivery fields, and a pending draft shows one activation prompt. Configuration saves, provider saves, and activation share one serialized write queue that reads the latest revision before each write. Activation applies a newer revision only when this page's provider save created it. Leaving a tenant saves pending provider edits; an incomplete edit holds the tenant once and is discarded on the second attempt.
  Validation: `make test-js` covered the delivery payload rules, the write queue, and the Apple payload rules. `make test-console-browser` saved delivery on a new tenant, recovered from a stale-ETag 412 and a 429, activated a revision whose save was still in progress, made invitations available, held and then discarded an incomplete edit on tenant change, and confirmed the key never appeared in the page, provider responses, or console output.
  Changed files include `web/app/provider-settings.js`, `web/app/provider-payloads.js`, `web/app/write-queue.js`, `web/app/client.js`, `web/app/workspace.js`, `web/app/invitations-view.js`, `web/app/index.html`, `web/app/workspace.css`, `docs/tenant-console-operations.md`, `tests/console-provider-forms.test.js`, and `tests/console-workspace.browser.cjs`.

- [x] [F028] Configure Apple credentials in the tenant console
  Replace the Apple setup documentation link with a form for the Services ID, Team ID, Key ID, redirect URI, native App IDs, and the write-only private key. Save complete values automatically through the providers resource.
  Resolution: **Apple credentials** sits outside the locked Configuration fields, so it stays editable while a provider draft is pending. The private key comes from a `.p8` file read in the browser, checked as a PKCS #8 key under 8 KiB, and held only until TAuth stores it. The first save enables the Apple provider with every credential. The form is read-only for never-activated tenants, unrelated drafts, and deployment-bound tenants.
  Validation: `make test-console-browser` rejected a non-key file, filled the Key ID from `AuthKey_<KEYID>.p8`, saved the first set with `enabled`, activated it, confirmed Apple sign-in became available, kept the owner's Apple override through later provider activations, kept an unsaved edit through a refresh, and showed both 409 read-only states. `make test-js` covered the local-development URL rules and key file reading.
  Changed files are listed under F027.

- [x] [F025] Manage tenant sign-in availability and invitation setup.
  Owners can allow Apple, Google, and email/password sign-in per tenant. Availability changes keep credentials and accounts in place. The console exposes Apple setup details, explains invitation prerequisites, and directs owners to email sign-in, delivery setup, or explicit draft activation. Owner policy persists through provisioning.
  Validation: Focused HTTP tests covered provider gating, retained credentials and sessions, revision conflicts, provisioning, and Pingwin invitations. Chromium verified concurrent provider edits, stale activation review, and retained edits across activation and resume. Independent design and implementation reviews passed.
  Changed files: `internal/tenants/`, `internal/authkit/`, `internal/controlplane/`, `cmd/server/console_browser_test.go`, `cmd/server/sign_in_policy_test.go`, `web/app/`, `docs/openapi.yaml`, `docs/service-configuration.md`, `docs/tenant-console-operations.md`, and the console browser and invitation tests.

- [x] [F024] (P1) {F020,F022} Prepare an isolated password invitation for consumer acceptance tests.
  Extend the test fixture command with an optional synthetic recipient and loopback setup path. Store a pending invitation through the existing TAuth store and export the setup URL in a dedicated fixture file.
  Public CLI checks verified rejected inputs, repeatable preview, single-use acceptance, and password login. PoodleScanner F017 verified the same path through Chromium and the ordinary TAuth service.
  The fixture can also prepare password recovery for a synthetic account with a loopback notification endpoint. The CLI tests verify the tenant configuration and input validation. PoodleScanner F017 verified password reset from a notification captured through the Pingwin gRPC contract. The fixture keeps public sign-up disabled.

- [x] [F023] (P1) Configure an optional tenant password policy.
  Goal:
  Accept exact nonempty passwords by default and let tenant owners set a minimum length or require a character mix.

  Requirements:
  - Save or clear policy in the existing tenant Configuration workflow and retain it when provisioning changes other settings.
  - Apply tenant requirements only when a user chooses a new password.
  - Store new credentials as Argon2id hashes, authenticate existing bcrypt credentials, and bound hashing capacity.

  Validation:
  - Verify invitation acceptance and authentication with short, whitespace, Unicode, and long passwords.
  - Verify policy enforcement, isolated tenant configuration, clearing, and recovery of existing credentials.
  - Exercise the owner Configuration form and provisioning renderer.

  Result:
  Focused HTTP, OAuth, hash, fixture restart, native account restart, tenant configuration, provisioning, and console browser checks passed.
  Independent review verified the credential paths and the corrections for incomplete numeric input and explicit null policy data.
  Final `make ci` passed.
  Changed files include `internal/passwordhash/hash.go`, `internal/authkit/password_policy.go`, `internal/tenants/config.go`, `internal/tenants/password_policy_json.go`, `internal/deploymentconfig/render.go`, `internal/controlplane/management.go`, `internal/controlplane/resources.go`, `web/app/workspace.js`, and their tests and documentation.

- [x] [F026] Let tenant console owners sign in with email or Apple
  Goal: Let owners access the reserved console through Google, Apple, or email and password according to the operator's configuration.
  Requirements: Show one compact MPR UI header icon per enabled provider and expand the form from the email icon. Offer explicit sign-in method linking for existing owners. Preserve verified Google directory authorization and require a fresh linked method before session-key export.
  Resolution: The console uses the MPR UI header for the Google, Apple, and email icons and the shared email/password form. Existing owners link methods through the avatar menu. Explicit provider bootstrap updates keep retained sessions and owner bindings. Key export accepts a fresh linked proof bound to the current owner, tenant, and active revision.
  Validation: Controlled Apple and Pingwin fixtures, Chromium owner and workspace journeys, the Pages artifact, retained SQLite migration and credential checks, and independent review passed. Final `make ci` passed.
  Changed files include the reserved provider, proof, attestation, management and CLI code, the `web/app` sign-in components and challenge pages, the owner browser tests, and the configuration and API documentation.

- [ ] [F029] {P003} Send tenant email through the operator's Pingwin service
  Implementation of the P003 decision. The service configuration owns the Pingwin endpoint and deadlines in `email_delivery` (`server_address`, `connection_timeout_seconds`, `operation_timeout_seconds`, and an optional HTTPS `key_setup_url`). Tenants store only the Pingwin API key and the challenge URLs.
  Resolution in this repository: Service startup requires the block. The deployment renderer reads `TAUTH_PINGWIN_ADDRESS` and `TAUTH_PINGWIN_KEY_SETUP_URL`. The providers resource reports `key_configured` and `key_setup_url`. The console Delivery setup asks only for the invitation URL and the API key and links to the key setup page. The one-off bridge that M408 removes rewrites stored configurations.
  Requirements still open:
  - Deploy order: set `TAUTH_PINGWIN_ADDRESS` in the deployment environment before the release, because startup fails without it. After the bridge rewrites stored configurations, the previous release cannot start, so a rollback needs a database restore.
  - Before the deploy, run a read-only production inventory of stored tenant Pingwin addresses that differ from the operator endpoint, stored Apple redirect URIs that differ from `<customer API origin>/auth/apple/callback`, and configuration revisions that the current schema rejects. Tell the owners of redirected tenants to register their SMTP relay in the operator's Pingwin service and replace their API key.
  - Other repositories still send the removed tenant fields and lack the service `email_delivery` block: NameSignal `configs/tauth-console.yaml`, loopaware `tests/configs/tauth-console.yml`, Kamu `integration/fixtures/tauth-render-request.yml`, and mpr-ui `demo/tauth-config.yaml`. Update them in their own repositories.
  Validation: Production startup succeeds with the operator endpoint, the bridge log lists the expected tenants, and an invitation sent from a hosted tenant reaches Pingwin through the operator endpoint.

## Planning

- [x] [P002] (P1) Plan a tenant console from the Ledger and LLM Proxy workflows.
  Goal:
  Define a functional UI for owner login, tenant creation, later configuration, and browser and backend integration.
  This issue records the completed analysis. F008 owns implementation of the resulting scope.
  Deliverables:
  - Compare the current Ledger, LLM Proxy, and TAuth source contracts.
  - Define the screens, owner boundary, management API, persistent configuration, and runtime activation.
  - Plan the initial UI integration with `tauth.js` and `sessionvalidator`.
  - Keep OAuth console configuration as optional future scope.
  - Record migration requirements, Gateway dependencies, acceptance criteria, and open product decisions.
  Result:
  The September 26, 2026 source review and proposed delivery sequence are in `.mprlab/TENANT-CONSOLE.md`.
  The proposal uses the Ledger workspace structure and selected LLM Proxy configuration patterns.
  Tenant persistence and runtime activation are required backend work.
  External-domain cookie integration requires a customer-domain auth endpoint.
  Accepted direction:
  Accounts own tenants. Each tenant has one owner, and an account can own multiple tenants.
  Migrate current environment-backed tenant configuration into the database before the tenant management UI.
  Assign all existing application tenants to the account enrolled through verified Google login as `vtyemirov@gmail.com`.
  Bind subsequent ownership checks to the stable account ID and console subject.
  Use the same schema for imported tenants and tenants created later.
  The plan defines the ownership tables, bounded import, database cutover, and migration acceptance criteria.
  Resolution:
  Prepared F008 with six sequential implementation issues: F009, I212, F010, F011, F012, and F013.
  Recorded implementation defaults and acceptance criteria in `.mprlab/TENANT-CONSOLE.md`.
  Google login, customer API proxy routes, and protected session key export define the first delivery.
  P001 remains the separate assessment of shared identity across applications.
  Validation:
  Verified the issue identifiers, dependency sequence, changed prose, and whitespace.
  The Governor check retains six existing managed-file differences. Production implementation and migration remain pending under F008.

- [ ] [P001] Assess customer value and options for a platform account across applications.
  Goal:
  Determine whether shared identity or single sign-on solves a demonstrated customer problem across MPR Lab applications.
  This issue authorizes analysis and a decision only. Implementation requires a separate approved feature issue.
  Current contract:
  TAuth scopes persisted accounts, provider identities, password credentials, and sessions to a tenant.
  Applications can accept the same Google account while retaining separate TAuth accounts and sessions.
  Registration with email and password in one tenant does not create an account in another tenant.
  TAuth has account management and an OAuth authorization server. Their existence does not establish single sign-on across tenants.
  Source references: `ARCHITECTURE.md`, `internal/authkit/database_user_store.go`, and `internal/oauthserver/server.go`.
  Customer hypotheses:
  A platform account could reduce repeated registration, password recovery, and profile entry for users of multiple applications.
  Single sign-on could reduce the time needed to enter another application.
  These hypotheses require customer research. Current cross-application demand and measurable customer value remain unknown.
  Requirements:
  - Identify customers who use, or need to use, at least two applications for a concrete task.
  - Identify where repeated registration, login, identity confusion, or account recovery prevents completion of that task.
  - Compare Google users, email/password users, and users who prefer separate identities across applications.
  - Measure current login completion, time to first useful action, repeat use, and related support requests where data permits.
  - State each measurement period, population, denominator, and data limitation.
  - Keep customer outcomes separate from internal convenience and increased visits to other products.
  - Compare the current system, improvements to individual application login, shared identity, and shared identity with single sign-on.
  - Assess whether customers understand and trust an MPR Lab account across the selected applications.
  - Record customer expectations for profile sharing, separate identities, account recovery, and account deletion.
  - Assess separate application domains, browser restrictions, and native clients for the selected customer tasks.
  - Estimate engineering effort, operating cost, support cost, and dependencies for each option.
  - Assess existing account migration, verified identity linking, application permissions, subscriptions, and product data ownership.
  - Assess central service failure, account compromise, application logout, and platform logout.
  - Require ownership verification when connecting existing accounts. Treat matching email addresses as insufficient proof.
  - Select one canonical account contract if implementation is recommended. Define any required bounded data migration.
  Open Decisions:
  The participating applications, shared profile fields, account membership rules, and logout semantics remain undecided.
  A central login page, protocol choice, and database design remain options for analysis.
  Deliverables:
  - Produce a customer problem statement with research results, source references, and explicit assumptions.
  - Produce an option comparison with expected customer outcomes, costs, risks, and uncertainty.
  - Define a small evaluation with two applications selected from demonstrated customer demand.
  - Set measurable success thresholds and stop conditions before an evaluation starts.
  - Recommend proceed, defer, or decline. Record the decision owner and the reasons for the recommendation.
  - If implementation is recommended, propose the smallest feature scope and its acceptance criteria for user approval.
  Validation:
  - Trace each customer benefit to an observed problem or an explicitly untested hypothesis.
  - Show why the recommended option is sufficient compared with improvements to individual application login.
  - State whether the available research supports a decision or requires further investigation.
  - Close P001 after the user accepts the analysis and decision, including a decision to defer or decline.

- [x] [P003] Decide how owners configure email delivery on the hosted service
  Goal:
  The tenant console asks owners for a Pingwin server address, a Pingwin API key, and two timeouts. Pingwin is the only TAuth email transport, and Pingwin sends through the SMTP server of each Pingwin tenant. Owners of hosted application tenants expect to enter SMTP relay settings or to use delivery that the service supplies.
  Deliverables:
  - Compare service-supplied delivery through the operator's Pingwin, owner SMTP relay settings registered with Pingwin, and a direct SMTP sender in TAuth.
  - For each option, specify the owner-facing fields, credential storage, transport security, and the effect on B161 and I232.
  - Recommend one option for user approval.
  Validation:
  - Close P003 after the user accepts a decision. Record the approved implementation scope as a Feature.
  Decision (December 9, 2026): TAuth sends through the operator's Pingwin service. Each owner brings any SMTP relay, such as Gmail, SES, or Postmark, through their own Pingwin tenant and enters only that tenant's Pingwin API key and the invitation URL in the console. The operator configures the Pingwin endpoint and deadlines once in the service configuration and can publish a Pingwin key setup page. A direct SMTP sender in TAuth was declined because it would store relay passwords and duplicate Pingwin. Implementation scope: F029.

- [x] [P004] Decide the replacements for SQL that GORM cannot express
  Goal: B162 converted every statement that GORM structured APIs can express. The statements below need a schema change, a changed check, or a policy decision. Each item needs a decision before implementation.
  Deliverables:
  1. Refresh-token families in `internal/authkit/database_refresh_store.go`: two `WITH RECURSIVE` updates that lock and revoke a family, and the family cleanup delete. Proposal: add an indexed `root_token_id` column, backfill it once in the refresh schema migration, and raise the refresh schema version. Lock a family with an update of its root token by primary key as the first statement of the transaction, revoke by `root_token_id`, and delete families whose `root_token_id` is not in a subquery of unexpired tokens. The backfill is a bounded data migration and needs an independent architect review and a rehearsal on a copy of the production database.
  2. Control-plane schema in `internal/controlplane/schema.go`: `CREATE TABLE` statements with composite foreign keys, a deferrable active-revision foreign key, `CHECK` constraints, and a PostgreSQL `DO $$` block; and `gorm:"check:state = 'active'"` on `controlplane.Owner`. Proposal: ORM models with relationship and constraint tags and `AutoMigrate`. GORM has no tag for a deferrable foreign key, and a `check` tag holds SQL text. Options: enforce those rules in the store and drop the constraints, or record a policy exception in `.mprlab/POLICY.REPOSITORY.md`. A policy exception needs the user's approval. Compare the migrated schema with a copy of the production database before adoption.
  3. SQLite journal mode in `internal/authkit/database_helpers.go`: writable stores run `PRAGMA journal_mode=WAL` and reject a database that does not report `wal`. Proposal: set `_pragma=journal_mode(WAL)` in the DSN of writable stores only. The DSN setting removes the startup check that B141 added, so a database that cannot enter WAL mode would start without an error.
  4. Retention audit schema capture in `internal/controlplane/retention_audit.go`: `sqlite_master` text and `PRAGMA table_info`. Proposal: describe tables with `Migrator().GetTables`, `ColumnTypes`, and `GetIndexes`, skip `sqlite_` tables, and raise `retentionFrameSchema`. The structured description does not include constraint text, so the audit stops detecting changed constraints, and frames captured before the change do not compare with later frames.
  Test fixtures still write SQL text to create broken or obsolete rows. `.mprlab/POLICY.md` names application code and scripts, so B162 leaves test fixtures unchanged.
  Validation:
  - Close P004 after the user accepts a decision for each item. Record approved implementation as BugFix or Maintenance entries.
  Decision (December 9, 2026, relayed from a side session): 1. Store the first token ID of each rotation chain on every refresh token; no backfill. 2. Convert the control-plane schema to GORM models without backward compatibility or PostgreSQL-only statements; production and local databases are replaced with empty ones, and migration bridges and old-schema checks are removed. 3. Set `_pragma=journal_mode(WAL)` in the connection string of writable SQLite stores and test the connection string. 4. Delete the retention audit feature. Implementation scope: B162 and M408.
  Revision (December 9, 2026): For the production database only, I233 replaced the empty database of item 2 with a one-time conversion of the retained v2.2.37 data, and derived the family root of each existing refresh token, which item 1 excluded. Local databases still start empty. The service code has no backfill or migration bridge.
