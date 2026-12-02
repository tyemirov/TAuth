# ISSUES

Completed implementation entries are in the [archive](ISSUES-ARCHIVE.md).
Planning and recurring entries stay in this tracker with unresolved work.

## BugFixes

- [x] [B148] (P1) Use the current Gateway deployment coordinator.
  Goal:
  Run the complete production pipeline through one make deploy command.
  Evidence:
  The installed Gateway v9.2.1 rejected the Make wrapper's app-deploy command.
  The public CLI exposes deploy. Internal manifest phase policy names remain unchanged.
  Requirements:
  - Expose only make deploy as the production Make command.
  - Delegate to the installed Gateway deploy coordinator with the selected Git root.
  - Give the terminal policy a complete pipeline budget.
  - Preserve resources, private inputs, keys, retained data, and the shared Caddy policy.
  - Align current policy and documentation with the single command.
  Validation:
  - Reproduce the incorrect CLI call through the real Make entry point with a controlled external runtime.
  - Verify PATH and explicit runtime selection, paths with spaces, inherited inputs, missing tools, and native failures.
  - Verify that removed release and publish targets cannot invoke Gateway.
  - Verify the selected manifest, run make ci, and obtain independent review.
  Resolution:
  The only production Make target is deploy.
  It calls the installed Gateway deploy coordinator with the selected Git root.
  The manifest keeps the internal phase policy identifiers and gives app-deploy a 5h10m completion budget.
  The shared Caddy policy, resource identities, private input references, and retained volume are unchanged.
  Current documentation and repository policy use the single command.
  Dated qualification records identify their former procedure as historical.

  Validation:
  The real Make regression failed with app-deploy before the correction.
  The manifest regression failed because the old 20m coordinator budget did not cover its phases.
  Both focused targets passed after the correction.
  Full make ci passed on November 11, 2026.

  The installed Gateway v9.2.1 exposes deploy with app-root and lifecycle contract 4.
  Independent source review found no implementation regression.
  Changed prose has no new mechanical language findings.

  Governor reports existing guide differences and dynamic local target inspection limits.
  Its production delegation errors are cleared.
  Contract inspection and local tests do not constitute a production rollout.
  Production execution remains an operator action from clean, synchronized default-branch source.

  Changed files:
  - `Makefile`, `.mprlab/deploy/resources.yml`, `.mprlab/POLICY.md`, `.mprlab/POLICY.REPOSITORY.md`, and `.mprlab/ISSUES.md`.
  - `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `docs/deployment.md`, `docs/usage.md`, and `docs/tenant-console-operations.md`.
  - `docs/automatic-deployment-qualification-2026-09-30.md` and `docs/production-release-qualification-2026-09-30.md`.
  - `tests/installed-gateway.sh` and `tests/repository_neutrality_contract_test.go`.

- [x] [B147] (P1) Update the host Compose plugin for Caddy configuration.
  Goal: Run the required native Caddy configuration command on tutosh.
  Evidence: Compose 2.20.1 rejected `--no-env-resolution` during service configuration.
  Requirements:
  - Verify the official plugin checksum before activation.
  - Verify the candidate with the existing Docker Engine.
  - Preserve the existing Docker entrypoint and application data.
  - Complete the same sealed deployment after the plugin update.

  Resolution: The existing plugin entrypoint now uses official Docker Compose 2.40.3.
  Docker Engine remains version 24.0.2.
  The original plugin is retained at `/volume1/docker/mprlab-runtime/tooling-backups/docker-compose-before-tauth-20261106`.

  Validation: The downloaded SHA-256 matched the official release asset digest.
  Candidate and active plugin config checks accepted every required flag.
  Read-only Compose inspection succeeded against the existing Engine.
  The v2.2.30 deployment completed with status `0` after the update.

  Changed files: `.mprlab/ISSUES.md` and server `/usr/local/lib/docker/cli-plugins/docker-compose` on tutosh.

- [x] [B146] (P0) Declare the shared Caddy configuration policy.
  Goal: Deploy TAuth with the current shared Caddy provider.
  Evidence: Deployment rejected `tauth/public-api` with `deployment_graph.configuration_policy_conflict`.
  The deployed Caddy provider uses a different execution policy from the original TAuth route.
  Requirements:
  - Declare the provider policy on the `public-api` route.
  - Preserve execution policies for other TAuth targets.
  - Preserve the deployed Caddy provider and retained application data.

  Resolution: The route declares the deployed provider policy through one `app-deploy` operation.
  The exact Gateway v8.1.9 policy API accepts the manifest.
  The route policy digest equals the deployed Caddy provider digest.
  The TAuth runtime policy digest is unchanged.

  Validation: Release CI passed for v2.2.30.
  After B147, `make deploy` completed with status `0` for the same sealed release.
  Gateway recorded generation 34 at revision 673 with every resource outcome verified.
  Public health and the website version check passed.
  Independent source review found no blocking issue.
  Governor reports existing guide differences and local up/down inspection limits.

  Changed files: `.mprlab/deploy/resources.yml` and `.mprlab/ISSUES.md`.

- [x] [B145] (P0) Use the current reverse proxy hostname.
  Goal: Permit Google sign-in through the production HTTPS proxy.
  Evidence: The HTTPS nonce endpoint returned `400` with `https_required`.
  TAuth could not resolve `mprlab-caddy`. The shared network supplies the proxy alias `caddy`.
  Requirements:
  - Select `caddy` as the trusted proxy hostname.
  - Use the selected manifest value in the real proxy integration test.
  - Preserve peer verification and rejection of forged HTTPS headers.
  - Deploy the correction and verify Google sign-in in iRoom.

  Resolution: The manifest selects `caddy`.
  The real proxy test reads the selected hostname and uses the actual proxy alias.
  Deployment documentation and the YAML contract test use the current hostname.

  Validation: The HTTP regression returned `https_required` before the correction and passed after it.
  Focused proxy tests, full `make ci`, hosted PR checks, and independent source review passed.
  Changed prose has no mechanical findings. Governor reports existing guide differences and local up/down inspection limits.

  Production: Release, publication, and deployment completed for v2.2.30 on 2026-11-06 after B146 and B147.
  Both API nonce endpoints returned `200` with the correct CORS origin.
  Google sign-in opened the authenticated Candidates workspace in Chrome.
  The server recorded `POST /auth/google` with status `200`.
  The existing `mprlab-nginx-gateway_tauth-data` volume remains attached.

  Changed files: `.mprlab/deploy/resources.yml`, `tests/managed-proxy-trust.sh`, and `cmd/server/service_renderer_test.go`.
  Documentation: `README.md`, `docs/tenant-console-operations.md`, and `.mprlab/ISSUES.md`.

- [x] [B144] (P1) Enable the required lifecycle CI command.
  Goal: Run the declared CI command before release preparation.
  Evidence: Baseline `make ci` failed because the manifest disables lifecycle CI.
  Requirements:
  - Enable the existing `make ci` command in the selected manifest.
  - Preserve the command and execution policy.
  Resolution: The selected manifest enables the existing `make ci` command.
  Validation: The repository contract test and full `make ci` passed.
  Governor reports existing guide differences and local up/down inspection limits.
  Changed files: `.mprlab/deploy/resources.yml` and `.mprlab/ISSUES.md`.

- [x] [B143] (P0) Remove completed deployment cutover inputs.
  Goal: Deploy the current declaration and retain the existing database.
  Evidence: The production database records completion of all three timestamped cutovers.
  Requirements:
  - Remove the completed cutover plans, runner, executable, and deployment readers.
  - Call the installed Gateway directly from `make deploy`.
  - Preserve database records, tenant keys, and the server encryption key.
  - Keep the current service schema migrations and isolated test fixture.
  Resolution: `make deploy` calls the installed Gateway directly.
  Completed cutover plans, the separate executable, rollout playbooks, and their readers are removed.
  Current schema migrations and the isolated fixture remain available.
  Validation: The direct-deployment regression failed before the correction and passed after it.
  The database fixture passed. The source-built container preserved the active account and sessions across restart.
  Full CI is not selected for this operation. Changed-prose checks passed.
  Governor reported only the existing local up/down inspection limits.
  Production: `make release && make publish && make deploy` completed for v2.2.27 with Gateway v8.1.2.
  Public API health and website version checks returned HTTP 200.
  The retained volume still contains 53 accounts, 53 account identities, 21 tenants, 22 configurations, and 22 tenant secrets.
  OAuth refresh-token count remained 339. Refresh-token count increased from 1,631 to 1,632.
  The current encryption key matched all retired copies before their removal.
  Nine obsolete server input files in two unmounted directories were physically removed without database writes.
  Changed files: Makefile, Dockerfile, completed migration files, deployment runner and playbooks, deployment tests, manifest, policy, README, and console operations documentation.

- [x] [B142] (P0) Select the current published image for automatic deployment.
  Goal: Start the sealed migrations with the image from the selected release.
  Evidence: Release and publication of v2.2.25 passed. Deployment then failed with `cutover.image_absent` before remote operations.
  Cause: The rollout reader still required obsolete resource artifacts and publication keys.
  Requirements:
  - Use the current declaration metadata and sealed GHCR publication envelope.
  - Require agreement with the published image and selected release version.
  - Reject absent, ambiguous, or conflicting selections before Docker and host operations.
  - Preserve migration order, credentials, retained storage, and existing data.
  Resolution: A separate receipt reader joins the prepared artifact, publication envelope, and provider result.
  The reader accepts only the current contract.
  Validation: The public rollout CLI reproduced the current-receipt failure before the correction.
  Current receipts pass. Incorrect identities, envelopes, declarations, duplicate images, and obsolete metadata fail before Docker operations.
  `CI=1 make ci </dev/null` passed, including native Ansible migrations, retained sessions, and managed proxy checks.
  Production retry remains separate.

- [x] [B141] (P1) Permit GitHub login during concurrent SQLite reads.
  Goal: Complete GitHub login while other service connections read the shared database.
  Evidence: Production nonce operations report `SQLITE_BUSY`.
  Production uses the `delete` journal mode.
  The GitHub callback returns `store_failure` after five seconds without the underlying error.
  A public HTTP regression reproduces this response with a concurrent database reader.
  The production lock owner remains unknown.
  Requirements:
  - Use WAL when writable SQLite stores initialize.
  - Keep diagnostic reads and connectivity checks unchanged.
  - Preserve callback consumption, replay rejection, and concurrent login behavior.
  - Record the storage stage and underlying error without credentials.
  - Keep bounded failures when another connection holds the writer lock.
  - Preserve SQLite URI options and enforce `mode=ro` for migration status reads.
  - Permit SQLite sidecar writes for WAL status reads without database writes.
  Validation:
  Verify shared-reader login, writer contention, recovery, and safe diagnostics through HTTP.
  Run the GitHub tests, database diagnostics, migration checks, and full CI.
  Resolution: Writable stores initialize WAL and reject conflicting journal options.
  SQLite file URIs preserve `mode=ro`. Migration status reads permit WAL sidecars while SQL remains read-only.
  GitHub failure logs retain the storage stage, original error, and hashed correlation identifier.
  The deployment fixture checkpoints committed WAL data before export.
  Validation: The held-reader HTTP regression reproduced the failure before the fix and passed after it.
  Writer contention, recovery, safe diagnostics, SQL read-only enforcement, and database diagnostic checks passed.
  Final GitHub HTTP tests with race detection and GitHub OAuth tests passed.
  Full `CI=1 make ci` passed after authorized local Docker and storage recovery.
  Independent source review found no remaining critical defects.
  Production status: TAuth publication and deployment remain pending.
  Fresh IssuesMD authorization succeeded against the existing production version.
  The production lock owner remains unknown.

- [x] [B140] (P0) Preserve the captured existing key throughout production rollout.
  Goal: Use one validated existing encryption key for migrations and final deployment.
  Evidence: Rollout reads implicit private files and can generate inputs after the manifest requires an existing key.
  Nested Gateway phases can read a changed key after the original capture.
  Requirements:
  - Require the existing key through the selected manifest before release validation, image extraction, or remote operations.
  - Preserve remote key-conflict checks, client credentials, migration data, backups, and completion receipts.
  - Supply the same captured key to every child phase and keep private input files unchanged.
  Resolution: The deployment wrapper selects inputs through Gateway capture.
  Rollout validates the existing key and supplies it to all seven child Gateway commands.
  The obsolete operator-input generator and private-file writer are removed.
  The policy records the operator's explicit existing-key decision.
  Validation:
  Public rollout CLI regressions cover missing, invalid, conflicting, and captured keys.
  Native wrapper checks preserve the captured key after a selected-file change.
  Real container and native Ansible checks preserve migration data, credentials, receipts, and writer checks.
  Full `CI=1 make ci </dev/null` passed in 183.424 seconds.
  Independent source review found no remaining blocker.
  This change awaits publication and deployment.

- [x] [B139] (P0) Declare private deployment inputs in the manifest.
  Goal: Supply application values and host credentials through the resolved Gateway manifest.
  Evidence: The manifest binds private outputs but declares no private inputs or host credential references.
  The current Gateway contract requires these declarations before lifecycle operations.
  Requirements:
  - Select the existing application environment file with an explicit path.
  - Declare the application keys and selected host credential as private inputs.
  - Keep existing private values and deployed application data.
  - Bind the selected host authentication to its declared input key.
  - Run migration playbooks through the installed Gateway capture.
  Validation:
  Run the application checks and verify the manifest through the installed Gateway.
  Verify capture with native local Ansible and preserve rollout phase order and failures.
  Resolution: The manifest selects the application environment file and declares private inputs and host references.
  All four migration phases use the installed Gateway capture.
  The public CLI tests verify phase order and native failures.
  Native local Ansible tests verify host isolation and private diagnostic output.
  Full `CI=1 make ci </dev/null` passed with installed Gateway v7.0.0.
  Independent review found no actionable defects.
  Deployment operation: Production activation remains pending in the current delivery task.
  Verify its selected version and public health through the native lifecycle receipts and live endpoints.

- [x] [B138] (P1) Select the published image for deployment file extraction.
  Goal: Read the deployment files from the current published service image.
  Evidence: Deployment of v2.2.20 selected a local OCI archive reference that GHCR could not resolve.
  The current publication receipt names the versioned image `ghcr.io/tyemirov/tauth:2.2.20`.
  Requirements:
  - Select the service image from the current publication record.
  - Reject unpublished releases, version conflicts, and invalid service image records before Docker or remote operations.
  - Keep migration order, completion receipts, private inputs, and retained data unchanged.
  Resolution: Deployment selects the unique published service image for the current sealed release.
  It verifies the resource, image identifier, repository, tag, and publication version before extraction.
  Validation:
  The public CLI regression reproduced the archive-reference error before the code change.
  Invalid publication records fail before Docker extraction or remote work.
  The existing file extraction, cleanup, and migration-order checks pass.
  `CI=1 make test-deployment-migration </dev/null` and final `CI=1 make ci </dev/null` passed.
  Independent review found no actionable issues.
  The real release receipt and retained data did not change.
  Production deployment remains pending.
  Files: `deployment/rollout/main.go`, `deployment/rollout/main_test.go`, `docs/tenant-console-operations.md`, and `.mprlab/ISSUES.md`.

- [x] [B137] (P1) Read deployment plans from the published service image.
  Goal: Deploy current release artifacts without the retired release inputs directory.
  Evidence: Deployment of v2.2.19 failed before remote operations because its migration plan was absent from that directory.
  Requirements:
  - Package the three JSON plans and four rollout playbooks in the service image.
  - Copy only these files from the exact selected image digest before private input preparation or remote operations.
  - Reject a file set with missing files and remove temporary files after success or failure.
  - Keep migration order, completion receipts, credentials, and encryption keys.
  Validation:
  The public CLI regression reproduced the absent migration plan before the production change.
  Focused CLI tests passed without a release inputs directory.
  The real CLI consumed all seven files from a fresh Docker image through a controlled Docker boundary.
  Byte comparisons verified the image files against source.
  The CLI rejected missing files, duplicate files, and unexpected paths before remote work.
  Temporary files were absent after success and failure.
  `CI=1 make test-deployment-migration </dev/null` and `CI=1 make test-automatic-deployment </dev/null` passed.
  `CI=1 make ci </dev/null` passed. Independent review found no blocking issues.
  Files: `Dockerfile`, `deployment/rollout/main.go`, `deployment/rollout/main_test.go`, `tests/automatic-deployment.sh`, and `docs/tenant-console-operations.md`.

- [x] [B136] (P2) Reject fixture output paths with URL delimiters.
  Goal: Fixture preparation cannot change a database outside its new output directory.
  Evidence: A path with `#`, `?`, or `%` can select a different database during URL conversion.
  Requirements:
  - Reject these characters in the absolute output path before database access.
  - Keep an existing database unchanged when the output path is rejected.
  - Add public CLI tests for delimiters in the output directory name and its parent path.
  Validation:
  The public CLI regression failed before the code change.
  The CLI now rejects literal and encoded delimiters before directory creation or database access.
  The regression verifies rejection in the output directory name and its existing parent path.
  Rejected paths leave no output directory and keep the neighboring database unchanged.
  `CI=1 make test-test-fixture-cli </dev/null` and final `CI=1 make ci </dev/null` passed.
  Independent review found no remaining defects.
  Files: `cmd/testfixture/main.go`, `tests/testfixture/fixture_test.go`, and `docs/test-fixture.md`.

- [x] [B135] (P1) Preserve the console color palette after header updates.
  Goal: Header updates keep the current palette and all four palette selections.
  Evidence: A header label change reset the shared catalog to `dark` and `light`.
  Requirements:
  - Use the explicit quadrant control with four named selections.
  - Use `tauth.console.palette` as the single palette storage key.
  - Keep automatic synchronization after storage, focus, visibility, and page restoration events.
  - If a write fails, keep the active palette and show the storage error.
  Validation:
  The Chromium regression reproduced the catalog reset before production changes.
  The current MPR UI candidate passed the header regression with the actual TAuth palette initializer before the asset copy.
  Automated Chromium passed pointer selection, keyboard selection, reload, header updates, page synchronization, and storage failure recovery.
  The test verifies one canonical write per selection and no write during synchronization.
  Additional Chromium regressions reproduced a failed synchronization retry and an update after palette cleanup.
  The corrections keep the cache unchanged after a failed update and stop delayed updates after cleanup.
  Final `CI=1 make ci </dev/null` passed after both corrections.
  Independent review found no remaining defects.
  Publication and production deployment remain pending.
  Files: `web/app/palette.js`, `web/app/index.html`, `web/app/vendor/`, and `tests/console-workspace.browser.cjs`.

- [x] [B134] (P1) Preserve Apple login during deployment.
  Goal: Keep Apple login enabled for both tenant resource kinds.
  Resolution: Apple server events use one optional advanced setting.
  Normal deployment does not require this feature.
  An absent or empty value disables event processing before external effects.
  The endpoint returns `404` when no tenant enables the feature.
  Explicit account deletion and outbound Apple token revocation remain independent.
  Validation: Public CLI and HTTP regressions cover omitted, empty, explicit, malformed, disabled, and mixed tenant configurations.
  The HTTP and CLI regressions failed before the code changes.
  Gateway artifact acceptance passed through the real renderer, service validator, and tenant projection.
  Final `CI=1 make ci </dev/null` and whitespace checks passed.
  Production publication and deployment remain separate operations.

- [x] [B133] (P1) Show session key export without a customer API origin.
  Goal: Owners can export the session key for each active tenant.
  Evidence: Production does not show the export control when an imported tenant has no customer API origin.
  Requirements:
  - Keep key export separate from browser example requirements.
  - Use the active revision and current owner for reauthentication.
  - Remove the displayed key after dismissal, expiry, tenant changes, and logout.
  Validation: Run `make test-console-browser` and `make ci`.
  Deliverables:
  The Integration tab shows key export for active tenants without a customer API origin.
  Key export uses the active revision and keeps fresh Google authentication.
  The browser test reproduced the missing control before the change.
  Automated Chromium verified key export, dismissal, configured tenants, and suspended tenants.
  `make ci` passed. Independent review found no remaining defects.
  Production publication and deployment remain pending.
  Changed files: `web/app/client.js`, `web/app/integration.js`, `web/app/index.html`, `tests/console-workspace.browser.cjs`, `docs/tenant-console-operations.md`, and `.mprlab/ISSUES.md`.

- [x] [B132] (P2) Synchronize the color palette across console pages.
  Goal: Each open console page shows the current stored color palette.
  Evidence: A palette change in one page leaves another open page with its previous palette.
  Requirements:
  - Update the palette automatically after a storage change.
  - Read the current palette when the user returns to the page.
  - Remove event subscriptions when the page closes.
  Validation: Run `make test-console-browser` and `make ci`.
  Deliverables:
  Storage changes update open pages without another storage write.
  Focus, visibility changes, and browser Back restore the current stored palette.
  Page closure removes all palette event subscriptions.
  Browser tests reproduced the missing update and unwanted storage write before their corrections.
  `make ci` passed. `make test-console-browser` passed again after the final browser fixture change.
  Changed files: `web/app/palette.js`, `tests/console-workspace.browser.cjs`, and `.mprlab/ISSUES.md`.

- [x] [B131] (P2) Apply all four console color palettes.
  Goal: Each palette quadrant selects its specified color palette.
  Evidence: The console configured two modes for four palette quadrants. The last two palette quadrants selected dark.
  Requirements:
  - Configure light, sunrise, dark, and forest in the displayed sequence.
  - Apply each palette to the workspace, header, and footer.
  - Store the selection automatically and keep it when the page opens again.
  Validation: Verify pointer selection, keyboard selection, rendered colors, and reload through `make test-console-browser`. Run `make ci`.
  Deliverables:
  The footer selects light, sunrise, dark, and forest.
  Each selection changes the workspace, header, and footer colors.
  The browser stores each selection automatically and keeps it after reload and browser Back.
  The browser shows an error when storage fails.
  Browser tests reproduced the mode mismatch and lost persistence before their corrections.
  The completed browser test and `make ci` passed in automated Chromium and local container fixtures.
  Independent review found no remaining defects after the browser Back correction.
  Changed files: `web/app/palette.js`, `web/app/workspace.js`, `web/app/workspace.css`, `web/app/index.html`, `tests/console-workspace.browser.cjs`, and `.mprlab/TERMINOLOGY.md`.

Review 2026-10-08: All nine open bugs still have remaining work at source `a822f34`.
Full `make ci` passed, including local browser, container, and automatic migration checks.
The review used controlled provider protocols and automated browsers.
The issue notes below distinguish existing repairs, test results, and remaining work.

- [x] [B130] (P2) Run the local frontend on the native Docker platform.
  Goal:
  Use the native container architecture for the local ghttp frontend.
  Evidence:
  The local lifecycle started an AMD64 frontend on an ARM64 Docker daemon and showed a platform mismatch warning.
  The published ghttp image includes both architectures, but the local Compose service did not select a platform.
  Requirements:
  - Select the frontend platform from the Docker daemon.
  - Keep the local stack usable on ARM64 and AMD64 hosts.
  Validation:
  - Verify the actual frontend architecture through the local lifecycle command.
  - Run `make test-local-lifecycle` and `make ci`.
  Deliverables:
  The local launcher supplies the Docker daemon platform to the frontend Compose service.
  The lifecycle test compares the selected container manifest with the Docker daemon platform.
  A controlled AMD64 container reproduced the mismatch and verified rejection by the corrected architecture assertion.
  The focused lifecycle test and final CI verified `linux/arm64` without a platform warning.
  Final `make ci` passed all 13 declared targets. Independent review found no further defects.
  Changed files: `local/compose.yml`, `local/stack.sh`, `tests/local-lifecycle.sh`.

- [x] [B129] (P1) Include the application-subject plan in release inputs.
  Goal:
  Supply each necessary migration plan from source control to the release.
  Evidence:
  Deployment of v2.2.13 stopped because its `inputs` directory did not contain `20261006-application-subjects.json`.
  The local plan existed, but the `*.json` ignore rule did not include it in source control.
  Requirements:
  - Include the public application-subject plan in source control.
  - Validate the necessary plans before database changes.
  Validation:
  - Verify the real rollout CLI with repository inputs selected through Git.
  - Verify that the test rejects the release before the ignore exception is added.
  - Run `make test-deployment-migration` and `make ci`.
  Deliverables:
  The exact ignore exception includes the public migration plan in source control.
  The rollout CLI test consumes repository plans selected through a separate Git index.
  The test reproduced the missing plan error before the fix and passed after the fix.
  Final `make ci` passed all 13 declared targets. Independent review found no further defects.
  Release, publication, and production deployment remain operator actions.
  Changed files: `.gitignore`, `deployment/migrations/20261006-application-subjects.json`, `deployment/rollout/main_test.go`.

- [x] [B126] (P2) Keep account IDs when configured password users are added again.
  Goal:
  Keep the public user ID when an operator removes a configured password user and adds that user again.
  Requirements:
  - Use the existing password provider identity before creation of another account.
  - Reject conflicting identity relations and writes to accounts that are not active.
  Validation:
  - Verify removal and addition through password login with database and memory stores.
  - Verify the same public user ID and rejection of accounts that are not active.
  - Run `make ci` after all three review fixes.
  Evidence:
  The next credential write produced `account.exists` after removal and prevented server startup.
  Deliverables:
  The credential writer uses the retained password identity and keeps both account IDs.
  Public HTTP tests verify database and memory stores, removed credentials, and accounts that are not active.
  Final `make ci` passed all 13 declared targets. Independent review found no further defects.
  Changed files: `internal/authkit/database_user_store.go`, `internal/authkit/password_credentials.go`, `internal/authkit/password_seed_http_test.go`, `docs/application-subjects.md`.

- [x] [B127] (P2) Write configured password profile changes to the account.
  Goal:
  Keep the current configured display name and avatar in the account after a password profile change.
  Requirements:
  - Write the configured profile to the canonical account during the password credential write.
  - Keep explicit display overrides, roles, account state, and public user IDs.
  Validation:
  - Verify changed profile fields through password login and session restoration.
  - Verify explicit display overrides with database and memory stores.
  - Run `make ci` after all three review fixes.
  Evidence:
  Password login supplied the previous display name and avatar after a config update.
  Deliverables:
  The credential writer writes configured profile fields to the account and keeps explicit display overrides.
  Public HTTP tests verify login and current session profiles with database and memory stores.
  Final `make ci` passed all 13 declared targets. Independent review found no further defects.
  Changed files: `internal/authkit/database_user_store.go`, `internal/authkit/password_credentials.go`, `internal/authkit/password_seed_http_test.go`, `docs/application-subjects.md`.

- [x] [B128] (P2) Use an explicit account store for provider routes.
  Goal:
  Complete provider login with the same account store and user store.
  Requirements:
  - Require an explicit account store when routes have no password store.
  - Keep database account records and public user IDs after restart.
  Validation:
  - Verify provider login, refresh, and session restoration through database-backed routes.
  - Run `make ci` after all three review fixes.
  Evidence:
  `MountAuthRoutes` created a separate memory account store and database Google login returned HTTP 500.
  Deliverables:
  `MountAuthRoutes` uses an explicit account store. Repository callers use the current signature.
  Account erasure uses the same account store without a password dependency.
  Public HTTP tests verify login, refresh, database restart, and erasure.
  Final `make ci` passed all 13 declared targets. Independent review found no further defects.
  Changed files: `internal/authkit/routes.go`, `internal/authkit/account_erasure.go`, `internal/authkit/mounted_database_http_test.go`, `internal/authkit/routes_http_test.go`, `internal/authkit/routes_integration_test.go`, `internal/authkit/body_security_http_test.go`, `internal/authkit/github_http_test.go`, `ARCHITECTURE.md`, `docs/application-subjects.md`.

- [x] [B125] (P1) Preserve application user IDs across account-management changes.
  Goal:
  Keep each application's user ID unchanged when account management is enabled or disabled.
  Evidence:
  Before B125, provider login returned `provider:<subject>` with account management disabled.
  The same login returned a separate opaque account ID with account management enabled.
  Kamu derives its RevenueCat customer key from this application user ID.
  The initial source inspection found no public transition that preserved these customer keys.
  Requirements:
  - Store one immutable public user ID for each tenant account.
  - Keep the internal account ID opaque and separate from the public user ID.
  - Allocate persistent identity independently of account-management capabilities.
  - Preserve existing public user IDs through an automatic timestamped deployment migration.
  - Resolve each session subject through one exact tenant-scoped stored relation.
  - Reject conflicting identity mappings before migration commits.
  - Keep email addresses separate from identity association.
  - Preserve account disablement, erasure, provider associations, roles, and refresh ownership.
  - Keep account-management operations subject to their configured capability policy.
  Validation:
  - Reproduce the identity change through public HTTP and a persistent database.
  - Verify unchanged public IDs across feature changes, restart, refresh, and provider entry paths.
  - Verify strict internal account IDs, tenant isolation, conflicting mappings, and migration repeat.
  - Verify that disabled or erasing accounts cannot regain access through a feature change.
  - Run focused public tests and final `make ci`.
  - Obtain independent review of the implementation, migration, and remaining limits.
  Deliverables:
  The canonical public subject remains fixed across account-management changes.
  The automatic `20261006-application-subjects` migration preserves existing subjects and rejects conflicting ownership before publication.
  Runtime conversion and obsolete provider-prefix allocation paths are removed.
  Final public authentication, OAuth, and migration regressions pass.
  Final `make ci` passes all 13 targets. The separate deployment migration target also passes.
  Independent final review accepts the source repair and local validation without blocking findings.
  The final command removes its owned temporary caches and disposable Docker builder.
  Evidence is retained in Kamu under `.local/i013-evidence/tauth-continuity-fix/`.
  The source contract and deployment limits are in `docs/application-subjects.md`.
  Scope:
  Preserve the stable application key. Grant no new billing entitlement and introduce no application fallback.
  Production activation remains an operator action.

- [x] [B118] (P2) Use the request context for account database operations.
  Goal: Account database operations use the HTTP request context and retain request cancellation.
  Evidence: The race detector found Gin context reuse while `database/sql.Rows.awaitDone` read that context.
  The password login handler passes its Gin context to `EnsurePasswordAccount` in `internal/authkit/routes.go`.
  Requirements: Pass the HTTP request context to database operations. Keep request cancellation.
  Validation: Run the erasure HTTP tests with the race detector and run `make ci`.
  Review 2026-10-08:
  `routes.go` still passes `contextGin` to `EnsurePasswordAccount`, `CompletePasswordReset`, provider account writes, and other storage operations.
  `middleware.go` also passes the Gin context to account lookup.
  `make test-go GO_TEST_FLAGS='-race -run Erasure -count=1'` passed without reproduction of the historical race.
  This result does not verify the required context replacement.
  Next actions:
  - Pass `contextGin.Request.Context()` at each storage boundary, including shared helpers and middleware.
  - Verify request cancellation and run the database-backed HTTP race tests again.
  Implementation 2026-10-08:
  Storage calls and active-account middleware now use the HTTP request context.
  New HTTP tests reproduced lost context values and cancellation before the repair.
  Request-context and erasure tests passed with the race detector after the repair.
  Final `make ci` passed on 2026-10-08.


- [ ] [B078] (P1) Preserve the OAuth request when consent completion fails.
  Goal:
  A failed consent operation must not permanently prevent completion of an unexpired login transaction.
  Observed behavior (2026-09-09, UTC):
  - The user started `codex mcp login llm-proxy` in normal Chrome after local MCP logout.
  - Google login completed. `POST /oauth/login` returned 200 at 19:36:32.619.
  - `GET /oauth/consent` returned 200 at 19:36:32.637.
  - The first consent POST returned 500 at 19:36:39.080 after 2.070 seconds.
  - Two further consent POSTs returned 400 at 19:36:39.147 and 19:36:39.160.
  - Chrome displayed `{"error":"invalid_request"}`. Codex received no callback and eventually reported a timeout.
  - The request was less than one minute old. The configured request lifetime was five minutes.
  - A later authorization reused the existing session and consent, and the MCP token exchange succeeded.
  - That later result did not verify a fresh login or selection of another account.
  Cause and evidence limits:
  `handleConsent` removes the request before it saves consent and issues an authorization code.
  These database operations have separate transactions. A later failure cannot restore the request.
  The same ordering affects authorization with existing consent.
  The live access logs contain HTTP status and duration, but no underlying error for the first 500.
  The reason for the repeated submissions is not established.
  Requirements:
  - Complete request removal, new consent storage, and code storage in one atomic operation.
  - If completion fails, preserve the unexpired request and remove partial writes.
  - Validate required provider identities before the storage operation.
  - Preserve request binding, expiry, PKCE, and successful-request replay rejection.
  - Apply the same storage contract to authorization with existing consent.
  Validation:
  - Inject a code storage failure through the real HTTP consent endpoint and SQLite adapter.
  - Verify the initial 500, the unchanged consent page, and successful completion after the failure ends.
  - Verify that the failed attempt leaves no consent or code.
  - Verify that a completed request cannot issue a second code.
  - Run the focused OAuth tests and `make ci`.
  - After deployment, verify fresh login in normal Chrome and receipt of the Codex callback.
  Scope:
  Account selection remains a separate acceptance requirement. Existing-session success does not establish that behavior.
  Implementation (2026-09-09):
  `CompleteAuthorizationRequest` groups request removal, new consent, and code storage in one operation.
  SQLite uses one database transaction. The memory adapter uses one lock.
  The new HTTP tests first reproduced a 400 response after an injected storage failure.
  The corrected implementation passed the focused consent, login, and GitHub OAuth targets.
  Local `make ci` passed formatting, lint, Go tests, JavaScript tests, browser tests, and renderer tests.
  The container check stopped at `test-empty-tenant-bootstrap-runtime` because Docker reported `meta.db: read-only file system`.
  Full CI and deployed browser acceptance remain unverified.
  Review 2026-10-08:
  The database transaction and memory lock still group request removal, consent storage, and code storage.
  `make test-oauth-consent test-oauth-login` passed, including both browser callback scenarios.
  SQLite failure tests verify rollback, request preservation, successful retry, and completed-request rejection.
  The final combined `make ci` passed on 2026-10-08. Browser, container, and local deployment contract checks passed.
  Next actions:
  - Verify a deployed fresh Google login in normal Chrome and receipt of the Codex callback.
  - Record account selection evidence separately from existing-session success.


- [x] [B057] (P1) {B059} Reject replayed native Google ID tokens.
  Goal:
  One native Google authorization can create one TAuth credential set.
  The native handler compares two client-supplied nonce values and does not consume server nonce state.
  Codex Security assigns medium severity, high confidence, and CWE-294.
  This issue tracks finding `csf_d6e4bf7dad4f4c56abec9f2f`.
  The source fingerprint is `codex-security/v1:sha256:c407b035b40e30b85d52bacd193e45b56717c4fe4887a9a6eadb97d1f3e33b2c`.
  The root control is `internal/authkit/routes.go:1165-1312`.
  Requirements:
  - Issue one tenant nonce before native Google authorization.
  - Require the Google ID token nonce claim to match the issued nonce.
  - Consume the nonce atomically before account or credential changes.
  - Reject unknown, expired, cross-tenant, and used nonces.
  - Remove the client-only nonce contract.
  Deliverables:
  - One server nonce contract for native Google login.
  - Memory and database nonce integration.
  - Public replay tests for the native Google route.
  Validation:
  - Complete one native Google login with an issued nonce.
  - Replay the same token and nonce.
  - Verify that the replay returns `invalid_nonce`.
  - Run `make ci`.
  Review 2026-10-08:
  The native route still compares the token claim with `nonce_token` and does not call `NonceStore.Consume`.
  Existing native tests passed with a client-supplied nonce that the server never issued.
  A temporary Go test overlay repeated the public native login with the same token and nonce.
  The required replay rejection failed because the second response returned HTTP 200.
  Next actions:
  - Bind native login to a server-issued tenant nonce and consume it before credential writes.
  - Verify replay, unknown, expired, cross-tenant, and concurrent nonce rejection with both stores.
  Implementation 2026-10-08:
  Native Google login now consumes the server-issued tenant nonce before account or session writes.
  Native metadata requires a nonce. Client examples obtain the nonce from `/auth/nonce` before Google authorization.
  HTTP tests reproduced replay before the repair and passed afterward with the race detector.
  Both stores rejected replay, unknown tokens, exact expiry, tenant mismatch, and claim mismatch.
  Eight concurrent requests issued one session. Storage failure issued no credentials.
  Independent candidate review found no concrete bypass or regression. Final `make ci` passed on 2026-10-08.


- [x] [B059] (P1) Consume persistent one-time tokens atomically.
  Goal:
  One persistent nonce or account challenge can complete one credential operation.
  The database consumers read unused state before a separate mutation that does not verify one changed row.
  Codex Security assigns medium severity, high confidence, and CWE-362.
  This issue tracks finding `csf_ebd0e75221eb3a92fe3bbf67`.
  The source fingerprint is `codex-security/v1:sha256:d4c129002353347b3d2fa6decb780837539be11c170c110250ae53fa8ba990c9`.
  The root controls are `internal/authkit/database_nonce_store.go:92-134` and `internal/authkit/database_user_store.go:1042-1061`.
  Requirements:
  - Use one conditional delete or update for each token consumption.
  - Include tenant, token, token type, unused state, and expiry in the condition.
  - Require exactly one changed row.
  - Keep password changes and token consumption in one database transaction.
  - Reject each concurrent loser before credential issuance.
  Deliverables:
  - Atomic nonce consumption in the database nonce store.
  - Atomic account challenge consumption in the database user store.
  - Concurrent provider, reset, and verification tests.
  Validation:
  - Race one database nonce through provider login.
  - Race one password reset challenge.
  - Race one email verification challenge.
  - Verify that one request succeeds in each test.
  - Run `make ci`.
  Review 2026-10-08:
  `DatabaseNonceStore.Consume` still reads a record before deletion and does not require one changed row.
  `consumeDatabaseChallenge` still updates after a read without an unused-state, kind, or expiry condition on the update.
  Password reset already places credential changes and challenge consumption in one transaction.
  Existing database nonce tests passed with the race detector. They do not verify concurrent single-use consumption.
  Next actions:
  - Use conditional mutations and require one changed row before credential operations continue.
  - Keep the reset transaction and verify concurrent provider, reset, and email verification requests.
  Implementation 2026-10-08:
  Database consumers now use conditional mutations and require one changed row before credential operations continue.
  The nonce store accepts only issued opaque tokens. Tokens expire at their recorded expiry time.
  Memory password-link verification checks the account before token consumption.
  HTTP race tests passed for provider login, reset, and email verification.
  Isolation, exact expiry, and transaction rollback tests also passed with the race detector.
  Independent candidate review found no concrete bypass or regression. Final `make ci` passed on 2026-10-08.


- [x] [B060] (P1) Limit password guesses and reject weak passwords.
  Goal:
  Password authentication resists repeated online guesses and trivial user passwords.
  The original login path had no attempt limit. The current password policy still accepts one-byte passwords.
  Codex Security assigns medium severity, high confidence, CWE-307, and CWE-521.
  This issue tracks finding `csf_04c887ceb1ca32c26b210d36`.
  The source fingerprint is `codex-security/v1:sha256:edb749db4592eb8e71fc6009e8fd0350079544e5394bdb94c2b9d446864b4952`.
  The root control is `internal/authkit/password_credentials.go:223-230`.
  Requirements:
  - Limit attempts by tenant, account, request, and source before bcrypt work.
  - Add a progressive time delay after repeated failures.
  - Keep one uniform invalid credential response.
  - Define one current minimum password length.
  - Enforce the minimum on signup, reset, change, and link operations.
  Deliverables:
  - One shared password attempt limiter.
  - One password strength contract at each password creation boundary.
  - Public route tests for attempt limits and password length.
  Validation:
  - Verify that repeated failures activate the limit before bcrypt work.
  - Verify that each password creation path rejects a one-byte password.
  - Verify that valid passwords continue to work.
  - Run `make ci`.
  Progress 2026-09-29:
  Memory and database stores enforce shared account, source, and global password request budgets before bcrypt work.
  JSON and OAuth login share the budget. Tests verify HTTP 429 across both interfaces.
  Database migration preserves existing users and adds persistent budgets.
  Remaining: Define the minimum password length and progressive failure delay required by B060.
  The selected audit finding concerns unlimited guesses. Its fixed one-minute request budget is implemented.
  Validation: Focused checks and final `make ci` passed for the completed audit scope.
  Review 2026-10-08:
  `TestSecurityPasswordAbuse` passed with the race detector for memory and database stores.
  The existing request budgets stay active before bcrypt work.
  `validatePlainPassword` rejects empty passwords and passwords above the maximum byte length, but has no minimum length.
  The one-minute request budget has no progressive delay after failed attempts.
  Next actions:
  - Define the current minimum length and apply it to signup, reset, change, and link boundaries.
  - Add progressive failure delay shared by JSON and OAuth login, with controlled-clock public tests.
  Implementation 2026-10-08:
  New passwords require valid UTF-8, at least 15 Unicode code points, and at most 72 bytes.
  Signup, reset, change, and link use the shared creation boundary. Login still verifies current stored hashes.
  JSON and OAuth share delays from one second to a 60-second cap, with 15-minute inactivity expiry.
  Atomic admission occurs before bcrypt. Unique attempt tickets prevent an old success from clearing a newer failure.
  The independent request budgets stay active. Delay records have a global capacity of 10,000.
  HTTP password boundary tests and delay tests passed with the race detector for both stores.
  Separate database connections, expiry, cancellation, capacity, and stale-success races also passed.
  Independent candidate review found no concrete bypass or regression. Final `make ci` passed on 2026-10-08.


- [x] [B062] (P1) Bound transient state storage.
  Goal:
  Public authorization and account flows cannot increase transient state without a limit.
  The memory and database stores have no complete capacity or expiry cleanup contract.
  Codex Security assigns medium severity, high confidence, and CWE-400.
  This issue tracks finding `csf_0fa410caf8792c8c0cfebc8f`.
  The source fingerprint is `codex-security/v1:sha256:0004926fcf44f441ed4afede3b70435e83c228e1725883d958b2826d662e8141`.
  The root controls include `internal/oauthserver/memory_store.go:63-99` and `internal/oauthserver/database_store.go:114-140`.
  Requirements:
  - Enforce atomic tenant and global capacity limits before state creation.
  - Limit public authorization, signup, and reset initiation requests.
  - Remove expired records during creation and access.
  - Add scheduled cleanup for persistent records.
  - Remove consumed challenges when replay evidence does not require retention.
  Deliverables:
  - Capacity limits for the memory and database stores.
  - One physical retention and cleanup contract.
  - Sustained request tests for public state creation.
  Validation:
  - Send requests beyond each configured state limit.
  - Verify that memory and database record counts stay bounded.
  - Advance time and verify physical removal of expired records.
  - Run `make ci`.
  Progress 2026-09-29:
  Pending OAuth requests now have atomic tenant and global capacity limits in memory and database stores.
  Creation removes expired requests. Tests verify capacity rejection, expiry cleanup, and preservation of requests during migration.
  B109 adds reset cooldowns and bounded reset state.
  Remaining: Complete signup limits, access-time cleanup, and scheduled cleanup for the other transient records required by B062.
  Validation: Focused checks and final `make ci` passed for the completed audit scope.
  Review 2026-10-08:
  `TestSecurityAuthorizationCapacity` passed with the race detector for memory and SQLite stores.
  Pending OAuth request creation has tenant and global limits. Reset initiation has cooldowns and a global challenge limit.
  Password signup still creates pending accounts and challenges without capacity admission.
  Database authorization request access rejects expiry without deletion. Consumed account challenges remain stored.
  The reviewed stores have no scheduled cleanup for these expired and consumed records.
  Next actions:
  - Bound signup admission, pending signup retention, and other transient records before creation.
  - Add access-time removal and scheduled persistent cleanup, then verify physical record counts with a controlled clock.
  Implementation 2026-10-08:
  Memory and database stores enforce atomic tenant and global limits for signups, challenges, nonces, GitHub transactions, codes, and refresh rows.
  Signup budgets apply before hashing. Capacity rejection preserves valid requests, codes, and active refresh tokens.
  OAuth capacity responses use HTTP 429 with `temporarily_unavailable` and `Retry-After`.
  Creation, access, and scheduled sweeps physically remove expired state. Complete application refresh families retain replay evidence until all members expire.
  Startup runs cleanup before traffic. The service repeats cleanup every 30 seconds and cancels and joins the worker during shutdown.
  HTTP capacity, cleanup, rollback, replay, and concurrent database admission tests passed with the race detector.
  A persistent lifecycle test verified physical deletion and successful active-account login after a scheduled sweep.
  Account cleanup uses batches of at most 250 accounts and bulk deletion. Race tests preserve protected accounts and credentials during cleanup.
  Independent review found no current-contract capacity bypass or loss of replay evidence.
  Validation covers the current schema. Final `make ci` passed on 2026-10-08.


- [x] [B063] (P2) Synchronize the in-memory user store.
  Goal:
  Concurrent HTTP requests cannot cause a fatal map access in the in-memory user store.
  The original store read and wrote shared nested maps without a lock.
  Codex Security assigns low severity, high confidence, and CWE-362.
  This issue tracks finding `csf_3273d1b7b5bef5965ae694dc`.
  The source fingerprint is `codex-security/v1:sha256:9222bcfa4a1aa6594100016196cb4a8cc68e626962d59dcf88b8a48a3110dc25`.
  The root control is `internal/web/users.go:28-97`.
  Requirements:
  - Protect each map read and write with one `RWMutex`.
  - Copy mutable role slices on input and output.
  - Keep the current in-memory store contract for local and demo use.
  Deliverables:
  - Synchronized in-memory user storage.
  - Concurrent read and write coverage.
  Validation:
  - Run concurrent user updates and profile reads with the race detector.
  - Run parallel login requests with the in-memory store.
  - Run `make ci`.
  Review 2026-10-08:
  `InMemoryUsers` now protects map reads and writes with `sync.RWMutex`.
  Both `upsertUserProfile` and `GetUserProfile` still return the stored `record.Roles` slice.
  The existing store test passed with the race detector.
  A temporary public store test changed the returned role slice and observed the changed role in the next profile read.
  Next actions:
  - Make a copy of each mutable role slice that crosses the store boundary.
  - Verify returned-slice isolation, concurrent profile reads and writes, and parallel HTTP login.
  Implementation 2026-10-08:
  Both public profile methods return copies of role slices. The existing mutex still protects all map reads and writes.
  Public store tests reproduced caller mutation of stored roles before the repair.
  Slice isolation, concurrent profile updates, and parallel TLS login tests passed with the race detector.
  Independent candidate review found no remaining alias or concurrency defect. Final `make ci` passed on 2026-10-08.


- [x] [B064] (P2) Hide account identity in password reset responses.
  Goal:
  Password reset initiation returns the same public response for known and unknown accounts.
  The original response returned a stable account ID only for a known account.
  Codex Security assigns low severity, high confidence, and CWE-203.
  This issue tracks finding `csf_b66d799ea14c915e50b0f677`.
  The source fingerprint is `codex-security/v1:sha256:da724e9d301ce1fe04387f3dac5fac36649844b49edf7b7e30ee8a5cd2853b04`.
  The root control is `internal/authkit/routes.go:1943-1960`.
  Requirements:
  - Return one constant public reset initiation response.
  - Remove account identity fields from this response.
  - Deliver the actual challenge only through the trusted recovery channel.
  - Keep status and timing behavior uniform.
  Deliverables:
  - One identity-neutral password reset response.
  - Public response comparison tests.
  Validation:
  - Compare responses for known and unknown accounts.
  - Verify that all public fields are equal.
  - Verify that the trusted recovery channel still receives the challenge.
  - Run `make ci`.
  Progress 2026-09-29:
  Reset initiation now returns exactly `{"status":"accepted"}` for known, unknown, throttled, and failed-delivery requests.
  Public responses contain no account identity, expiry, or recovery secret.
  HTTP tests compare known, unknown, and throttled responses. Email-based recovery still works.
  Remaining: Email delivery is synchronous. The uniform timing requirement remains open.
  Validation: Focused checks and final `make ci` passed for the completed audit scope.
  Review 2026-10-08:
  Public reset responses contain exactly `{"status":"accepted"}` for the reviewed known, unknown, and throttled cases.
  The public recovery test passed with the race detector and verified challenge delivery through the trusted channel.
  `SendEmailChallenge` still completes inside the HTTP handler only for known accounts.
  Slow or failed delivery can thus change the response time without a response-body difference.
  Next actions:
  - Remove email delivery latency from the public response path and define one uniform response-time contract.
  - Compare known, unknown, throttled, slow-delivery, and failed-delivery requests through HTTP.
  Implementation 2026-10-08:
  Reset initiation returns one constant accepted response without waiting for account lookup, challenge creation, or delivery.
  Each runtime snapshot owns a bounded recovery queue. Source, tenant, and global admission limits also apply to outstanding work.
  Queue rejection, account limits, storage capacity, and internal failures retain the same public response.
  Jobs use the service context, independent of the request. Retirement cancels and joins work before the notification client closes.
  Failed delivery cancels its challenge through a separate bounded cleanup context.
  HTTP timing, recovery, capacity, cancellation, and shutdown tests passed with the race detector.
  The full authentication race suite passed. Publisher tests preserve new traffic and wait for retired cleanup.
  Independent candidate review found no remaining account response leak or lifecycle defect. Final `make ci` passed on 2026-10-08.
  Recovery jobs can be rejected at capacity or canceled during retirement. The accepted response does not guarantee email delivery.


- [x] [B065] (P2) Use trusted HTTPS signals for credential routes.
  Goal:
  Only TLS or a trusted proxy can satisfy the HTTPS-only tenant contract.
  The current guard trusts client headers and `Host`, and password reset completion has no guard.
  Codex Security assigns low severity, high confidence, CWE-345, and CWE-319.
  This issue tracks finding `csf_7c671ee325b061a85a04440b`.
  The source fingerprint is `codex-security/v1:sha256:cf5365bb25c8a8c6948052b40370eb8dfdaf60cda7e2309c1ab181cbf8faa6b2`.
  The root control is `internal/authkit/routes.go:2493-2509`.
  Requirements:
  - Define the trusted proxy peers in the server contract.
  - Accept forwarded scheme data only from these peers.
  - Parse each forwarded scheme value strictly.
  - Remove the `Host` localhost exception.
  - Apply one transport guard to every credential route.
  Deliverables:
  - One trusted proxy and transport classification contract.
  - Complete credential route coverage.
  Validation:
  - Send forged forwarding headers from an untrusted peer and verify rejection.
  - Send a forged localhost `Host` value and verify rejection.
  - Verify that password reset completion rejects direct plaintext.
  - Run `make ci`.
  Review 2026-10-08:
  `isHTTPS` still accepts forwarding headers without trusted-peer validation and accepts `Host: localhost:<port>`.
  `TestAuthGoogleRequiresHTTPS` passed with the race detector because it expects these forged signals to permit login.
  Password reset completion, password change, and password link routes still lack the shared transport guard.
  Next actions:
  - Define trusted proxy peers and strictly classify forwarded schemes from those peers.
  - Apply one guard to every credential route and replace tests that permit client-forged HTTPS signals.
  Implementation 2026-10-08:
  One immutable transport policy now validates direct TLS or configured proxy peers with one exact HTTPS header.
  The policy ignores `Host` and `Forwarded`. Invalid peer addresses, duplicate headers, and scheme lists fail the check.
  Application and OAuth credential guards run before request parsing, storage changes, cookie changes, and recovery queue admission.
  Native config and public discovery remain public. The explicit tenant HTTP setting retains its current behavior.
  Runtime and renderer inputs now include validated proxy CIDRs. Operators supply the actual proxy peer ranges.
  HTTP tests cover all credential routes, direct TLS, trusted proxies, forged signals, and reset token preservation.
  Runtime tests also verify that `/api/me` rejects forged HTTPS before session checks.
  Focused race tests and renderer tests passed. Final `make ci` passed on 2026-10-08.
  Independent review found no forwarding or host bypass for HTTPS-only tenants.

## Improvements

- [x] [I224] (P1) Rewrite the README and organize detailed integration guides.
  Goal:
  Give application teams a concise introduction and current setup instructions.
  Requirements:
  - State the product value, capabilities, integration paths, operating limits, and license.
  - Move detailed configuration, deployment, request limits, and account operations into task guides.
  - Preserve current provider rules, numeric limits, identity boundaries, and revocation qualifications.
  - Correct obsolete cutover procedures and linked application setup instructions.
  - Preserve existing working changes.
  Validation:
  - Verify moved claims against the complete candidate document set.
  - Verify local links, anchors, command names, and changed prose.
  - Obtain independent semantic and architecture reviews.
  Resolution:
  Rewrote the README around product value, capabilities, architecture, local startup, integration, operating limits, documentation, and licensing.
  Moved detailed configuration, deployment, request limits, and account operations into four task guides.
  Corrected the linked setup procedures, cookie conditions, native Apple payload, identity examples, and license.
  Removed obsolete cutover commands and kept durable historical results.
  Validation:
  Local links, anchors, documented command names, numeric limits, and retained YAML examples passed inspection.
  New and changed prose passed the mechanical language check against the verified official reference.

  Unchanged supporting prose retains 71 existing mechanical findings.
  Independent semantic and architecture review passed for 125 source units.
  The mechanical revision check and document release gate passed.

  Documentation-only acceptance used document checks.
  Application CI was outside this change.
  Governor reported existing guide differences and Makefile inspection limits.
  Existing application source edits remained unchanged.
  Changed files:
  `README.md`, `docs/service-configuration.md`, `docs/deployment.md`, `docs/authentication-limits.md`, `docs/account-lifecycle.md`,
  `docs/usage.md`, `docs/tenant-console-operations.md`, `examples/tenant-app/README.md`, `.mprlab/TERMINOLOGY.md`, and `.mprlab/ISSUES.md`.

- [x] [I223] (P1) Establish managed proxy trust without private container addresses.
  Goal:
  Let deployment establish reverse proxy trust without operator-managed IP addresses.
  Evidence:
  Gateway deployment rejected the missing `TAUTH_TRUSTED_PROXY_CIDRS` private input.
  The temporary container address can change when Caddy is replaced.
  Requirements:
  - Use the stable reverse proxy hostname in the managed deployment.
  - Remove the private CIDR input and the temporary address.
  - Verify the proxy addresses in each DNS response.
  - Reject untrusted peers, invalid headers, and DNS failures.
  - Keep direct TLS and explicit standalone CIDR configuration.
  Validation:
  - Verify credential and OAuth routes through HTTP.
  - Verify proxy replacement and failure recovery without an application restart.
  - Verify the renderer CLI and real Docker DNS.
  - Run `make ci` and the applicable document checks.
  Deliverables:
  Deployment supplies the stable Caddy hostname and a one-second lookup timeout as public service inputs.
  TAuth resolves the hostname for each forwarded HTTPS request and accepts only a matching connection peer.
  DNS errors and empty responses reject these requests and produce diagnostics.
  The private CIDR binding and the temporary address are removed.
  Direct TLS and explicit standalone CIDR configuration remain available.
  Validation:
  The initial renderer and HTTP tests reproduced the absent hostname contract.
  `make test-proxy-trust` and final `make ci` passed on 2026-10-09.
  Real Docker DNS and Caddy verified credential and OAuth routes, proxy replacement, and old address reassignment.
  Proxy replacement succeeded without a TAuth restart.
  Injected HTTP scenarios verified DNS errors, empty responses, timeout, and recovery.
  The installed Gateway lookup verified both private bindings without a proxy CIDR input.
  Independent architecture and implementation reviews found no blocking issues.
  Changed prose has no new mechanical language findings. Existing document findings remain outside this change.
  Governor reports existing differences in `.gitignore`, `.mprlab/AGENTS.DOCKER.md`, `.mprlab/AGENTS.GO.md`, `.mprlab/PLANNING.md`, `.mprlab/POLICY.md`, and `.mprlab/issues-md-format.md`.
  These six files are unchanged.
  Production release, publication, and deployment did not run.
  Changed files: `.mprlab/deploy/resources.yml`, `.mprlab/deploy/.env`, `.mprlab/TERMINOLOGY.md`, `.mprlab/ISSUES.md`, `Makefile`, `README.md`, `docs/tenant-console-operations.md`, `internal/appconfig/config.go`, `internal/appconfig/proxy_host_http_test.go`, `internal/deploymentconfig/render.go`, `internal/transportsecurity/policy.go`, `internal/transportsecurity/policy_test.go`, `internal/transportsecurity/hostname_test.go`, `internal/authkit/transport_security_http_test.go`, `internal/authkit/proxy_host_http_test.go`, `cmd/server/service_renderer_test.go`, `tests/managed-proxy-trust.sh`.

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

  Last run 2026-10-05: Archived 196 completed implementation entries with their existing IDs and all evidence.
  Kept 20 entries, including P002 and all eight recurring tasks, in the active tracker.
  Verified entry preservation, unique IDs, and declared dependencies across both files.
  Existing issue IDs stay unchanged, including unresolved TA-434.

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

  Last run 2026-10-05: Reviewed the completed issues against current product, architecture, integration, and deployment documentation.
  Updated `ARCHITECTURE.md` for App ownership, automatic persistence, and account disablement.
  Corrected the issuer instructions in `pkg/sessionvalidator/README.md`.
  Marked `.mprlab/TENANT-CONSOLE.md` as the initial proposal and linked the operations guide.

### Other work

- [ ] [TA-434] (P1) Add `tauth doctor` to proactively diagnose auth misconfiguration.
  Provide a CLI command that reads `config.yaml` and prints a focused, actionable report (and stable error codes) for common “can’t authenticate” issues: origin not configured/unknown, ambiguous origins requiring tenant override, CORS allowlist missing the frontend origin, cookie scope collisions, cookie_domain/localhost pitfalls, missing/incorrect `enable_tenant_header_override` for shared-origin clients, and JWT validation parameters to sync with downstream services (issuer, session cookie name, tenant signing key fingerprints). Include a dedicated check/hint for issuer mismatch with common downstream validators (e.g. expecting `mprlab-auth` vs TAuth issuer `tauth`).

## Features

[-] [F022] (P1) Issue application tenant password invitations
  Goal:
  Let a tenant owner invite a recipient by email and let the recipient select a password and sign in.
  Requirements:
  - Select the email sender with the active tenant's Pingwin profile.
  - Persist an expiring invitation, record delivery, and grant a session after single-use acceptance.
  - Enforce owner and tenant scope and preserve existing application accounts.
  Validation:
  Verify owner routes, controlled Pingwin dispatch, retries, expiry, replay, password sign-in, and browser setup.
  Focused HTTP, storage, race, erasure, and console browser checks passed. The independent review accepted the corrections.

- [x] [F021] (P0) Verify retained authentication data during an ownership handoff.
  Goal: Supply a service-owned read-only audit for a bounded authority transfer.
  Requirements:
  - Capture consistent private evidence for existing tenants, accounts, keys, configuration, and sessions.
  - Bind each capture to its handoff, acquisition, service, storage, and audit artifact.
  - Permit new records and qualified session expiry or rotation.
  - Reject unexplained data loss, key changes, and incomplete session lineage.
  - Keep the existing service image, credentials, and database unchanged.
  Validation: Verify the public CLI, concurrent writes, rejected inputs, retained sessions, and database preservation.
  Implementation: The standalone tool supplies private capture, verification, and native binding resolution.
  The public CLI tests cover active and disabled accounts, retained data, expiry, rotation, revocation, and rejected bindings.
  Source contract: The selected manifest uses the current Gateway catalogs and explicit identity lists.
  Existing runtime declarations and the production image remain unchanged by the audit operation.
  Repository and rollout tests use the current manifest and explicit provider capture scope.
  Validation: The public CLI passed 18 scenarios with retained data and native capture digests.
  The complete native CI passed after the source contract tests were updated.
  Native cleanup reported zero retained test resources.
  Independent source review found no audit publication blocker.
  Publication and production use remain separate operations.

- [x] [F020] (P1) Export an isolated application fixture for integration tests.
  Goal: Consumer tests can run the current database-backed TAuth service without production enrollment.
  Requirements:
  - Build a separate test-only executable with an explicit build tag.
  - Accept a strict fixture declaration with loopback origins and explicit provider settings.
  - Create a fresh encrypted store with a synthetic owner, App, and active application tenant.
  - Export service-only configuration and the independent validator configuration.
  - Reject an existing output directory before database access.
  - Keep the tool outside the production service and image.
  Validation: Verify the public CLI, rejected inputs, authorization, source-built service startup, restart, and final `make ci`.
  Result:
  The public CLI regression failed because the fixture command did not exist.
  Tagged lint and CLI acceptance passed after implementation.
  The tests verify strict input rejection, encrypted secrets, validator authorization, and existing-data preservation.
  The source-built production image accepted the actual application tenant before and after restart.
  Final `CI=1 make ci </dev/null` passed with exit status 0.
  The independent source review found no actionable runtime or isolation defect.
  The independent evidence review accepted the TAuth CI, immutable executable, and current-image consumer smoke test.
  The immutable host artifact and its SHA-256 were supplied explicitly to Prompts.
  Artifact SHA-256: `b49b7ccba90cfecd40ae449b6fd522fadacbcfcc62467ae535bd1e2cb3d9ba4a`.
  Build identity: Go 1.27.1, `darwin/arm64`, `CGO_ENABLED=0`, source `51dca75b93da` with local changes.
  Publication remains pending. Hosted `@latest` acquisition requires publication of F020 first.
  Files: `cmd/testfixture/main.go`, `tests/testfixture/fixture_test.go`, `tests/test-fixture-runtime.sh`, `Makefile`, `docs/test-fixture.md`, `README.md`, and `.mprlab/TERMINOLOGY.md`.


- [x] [F019] (P1) {F002,B125} Remove Apple access during account erasure.
  Goal:
  Report account removal separately from each provider revocation.
  Requirements:
  - Exchange the native Apple authorization code before TAuth issues a session.
  - Keep reusable Apple and GitHub provider grants encrypted in TAuth.
  - Store the required revocation context before account removal.
  - Keep account removal independent of provider response failures.
  - Report pending, manual, and completed provider revocations truthfully.
  - Accept signed Apple notifications for an explicit tenant notification audience.
  - Bind each accepted event to the exact provider subject, audience, and grant generation.
  - Preserve completed revocations during concurrent erasure and notification requests.
  - Migrate existing erasure records once into the current database contract.
  Deliverables:
  Native and browser Apple flows retain the provider grant after a verified code exchange.
  The erasure response includes the account state and each provider revocation.
  Apple notification events can complete a matching pending or manual revocation.
  The API documentation and architecture describe the current contract.
  Validation:
  Public HTTP tests cover code exchange, encrypted grants, provider failures, notifications, restart, concurrency, and database migration.
  Final `make ci`, focused race tests, and whitespace checks pass.
  Independent review accepts all 23 source bindings and the 13 validation log bindings.
  Operational status:
  This result qualifies local source and controlled provider protocols.
  Apple notification registration, actual provider acceptance, release, and production activation remain separate operations.
  GitHub revocation can remain pending. Complete erasure requires every provider result to complete.
  Files:
  `cmd/server/`, `internal/authkit/`, `internal/controlplane/`, `internal/tenants/config.go`, `README.md`, `ARCHITECTURE.md`, `docs/openapi.yaml`, and `.mprlab/TERMINOLOGY.md`.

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
