# ISSUES

Completed implementation entries are in the [archive](ISSUES-ARCHIVE.md).
Planning and recurring entries stay in this tracker with unresolved work.

## BugFixes

- [ ] [B160] Rerun `make up` against existing local data
  `make up` stopped with `management.bootstrap_conflict` from `console-bootstrap` when `.cache/tauth-local` already held a bootstrapped console. The services then started only after running the compose step without bootstrap.
  Validation: A second `make up` on an existing local runtime must start the stack and keep its data.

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

## Improvements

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

### Other work

- [ ] [TA-434] (P1) Add `tauth doctor` to proactively diagnose auth misconfiguration.
  Provide a CLI command that reads `config.yaml` and prints a focused, actionable report (and stable error codes) for common “can’t authenticate” issues: origin not configured/unknown, ambiguous origins requiring tenant override, CORS allowlist missing the frontend origin, cookie scope collisions, cookie_domain/localhost pitfalls, missing/incorrect `enable_tenant_header_override` for shared-origin clients, and JWT validation parameters to sync with downstream services (issuer, session cookie name, tenant signing key fingerprints). Include a dedicated check/hint for issuer mismatch with common downstream validators (e.g. expecting `mprlab-auth` vs TAuth issuer `tauth`).

## Features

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
