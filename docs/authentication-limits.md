# Authentication limits

This reference defines HTTP limits, password policy, recovery queues, and refresh coordination.
See the [usage guide](usage.md) for request bodies and client procedures.

Authentication bodies have a 32 KiB limit. OAuth forms retain their 16 KiB limit.
The HTTP server uses a 15-second read limit, a 30-second write limit, and a
60-second idle limit.

Password login permits five attempts per tenant and email address per minute.
It also permits 30 attempts per connection source and 1,000 attempts across the
service per minute. JSON login and OAuth login share these limits. A rejected
login returns HTTP 429. Request budget rejection uses `Retry-After: 60`. Budgets include successful attempts.

The default tenant password policy accepts any nonempty password exactly as entered.
Owners set a tenant's policy in the [TAuth console Configuration form](tenant-console-operations.md#password-policy).
They can set a minimum of up to 1024 Unicode code points and require a mix of uppercase letters, lowercase letters, decimal digits, and punctuation or symbols.
Password requests accept only their documented fields. A supplied policy field returns HTTP 400.
The active tenant policy applies when a user chooses a new password during signup, invitation acceptance, reset, change, or linking.
A policy rejection returns HTTP 422 with `error: "password_policy_violation"`, a user-facing message, and the policy settings.
Login verifies the stored password, so changes to the policy apply to passwords chosen after activation.

TAuth stores new password credentials as salted Argon2id hashes. It also verifies stored bcrypt credentials.
The credential store admits at most four concurrent password hashing or verification operations across tenants and configuration revisions.
Requests that exceed this capacity receive HTTP 429.

Each failed login delays the next attempt for 1, 2, 4, 8, 16, 32, then 60 seconds.
The delay remains at 60 seconds for later failures and expires after 15 minutes without an admitted attempt.
Parallel valid login requests can receive HTTP 429 while one password verification remains pending.

A successful active-account login clears its own delay reservation. Concurrent requests cannot remove a newer reservation.
JSON and OAuth share this state by tenant and normalized email. `Retry-After` reports the remaining delay, rounded up.

Each store permits at most 10,000 delay records. Request budgets apply before delay admission and password verification.

Source identity comes from the connection peer. Deployments behind a proxy share
the proxy source budget. PostgreSQL and SQLite deployments share budgets through
the database. Memory deployments share them within one process.

An [application invitation](application-invitations.md) uses the same admission limits as an owner invitation. Each new registration, renewal and release consumes one attempt. Each tenant and issuer pair has 60 attempts per minute. The service has 1,000 attempts per minute. A replay of a current registration or recorded release uses the existing result.

Invitation preview permits 60 attempts per tenant, 30 per connection source,
and 1,000 across the service per minute. Valid and invalid tokens use this budget.
Preview and acceptance use separate request budgets. Preview rejection returns
HTTP 429 with `Retry-After: 60`.

Password reset permits one request per tenant and email address per minute,
10 per connection source, and 1,000 across the service per minute. Each admitted
recovery job replaces the previous reset challenge for that account. Reset initiation
always returns `202` with `{"status":"accepted"}` after valid input, including
unknown accounts, throttled requests, full queues, storage failures, and delivery errors.

Account lookup, challenge creation, and email delivery run independently of the public response.
Each runtime snapshot permits 256 outstanding recovery jobs, with limits of 8 per source and 64 per tenant.
Repeated pending requests for the same tenant and email share one job. Full or closed queues retain the same public response.

Jobs have a 30-second execution limit. Failed delivery cancels its challenge through a separate cleanup context with a five-second limit.
Retirement and shutdown cancel and join recovery work before the notification client closes.

Rate-limit records expire after one minute and are removed at the next admission.
Their global capacity is 10,000 records. Reset challenges have a global capacity
of 10,000 records. Expired reset challenges are removed during creation.

Pending OAuth authorization requests have a capacity of 1,000 per tenant and
10,000 globally. Creation removes expired requests and returns HTTP 429 when
capacity is full.

Google web redirects and GitHub sign-in share a separate limit of 1,000 browser
transactions per tenant and 4,096 globally. Each transaction expires after five
minutes. A start request returns HTTP 429 when that store is full.

Owner credential creation and revocation share the console limit of 60 mutations
per owner per minute. Idempotent replays do not use that budget. Each owner can
retain 1,000 credentials, including revoked credentials, with at most 20 active.

Creation removes credentials revoked more than 30 days ago and their receipts.

Refresh-token rotation consumes a parent and inserts its successor atomically.
For 10 seconds after a rotation, TAuth still accepts the immediately previous refresh token, without a limit on repeated use.
Each such response sets a new session cookie. It sets no refresh cookie and keeps the family active.
This overlap applies to `GET /auth/session` and `POST /auth/refresh`. It lets two tabs send the same refresh token without a sign-out.

The overlap requires that the successor is active and has not rotated.
Any other reuse revokes the refresh-token family: reuse after 10 seconds, or use of an older ancestor.
Logout, password change, unlinking, account disablement, tenant suspension, and family revocation end the overlap immediately.

A stolen refresh token also works during the overlap. It can get session cookies that last for the tenant session lifetime, and that use does not revoke the family.
Clients should still serialize refresh requests, because a request that arrives after the overlap ends the session.
OAuth refresh tokens have no overlap. Reuse of a rotated OAuth refresh token revokes its family and consent grant.

The bundled client uses Web Locks to coordinate tabs
from the same origin. It requires a secure browser context with Web Locks.
Session reads, refreshes, sign-in requests, account actions that replace or end the session, and logout share one lock.
A late refresh response in one tab therefore cannot undo a logout or replace a new session from another tab.
The lock does not cover tabs on other origins, redirect sign-in through GitHub or Apple, or requests that do not use the bundled client.

Apple browser login uses a separate host-only, secure
cookie for each transaction. The callback requires this cookie with the signed
state and clears it after validation.

An Android Apple sign-in returns a one-time code that expires after 60 seconds.
A shorter tenant `nonce_ttl` ends the code sooner. Each code uses one nonce record.
An unused record remains until `nonce_ttl` ends, which is 5 minutes by default.
Nonces have a limit of 1,000 per tenant and 10,000 globally. Without space, the sign-in returns `sign_in_failed`.
