# Stable Application User IDs

B125 separates the public user ID from the internal account ID.
The public user ID identifies an account to an application and its external records.
The internal account ID identifies TAuth account resources.
Both identifiers remain fixed after allocation.

## Identity Contract

- Store one public user ID for each tenant account.
- Resolve an authenticated public user ID through its exact tenant-scoped stored relation.
- Keep the internal account ID as an opaque 128-bit base64url value.
- Give each new account an opaque public user ID in either account-management state.
- Preserve each existing public user ID across restarts and upgrades.
- Keep provider subjects separate from public user IDs and internal account IDs.
- Use verified provider bindings for account association. Do not associate accounts by email.
- Keep the public user ID unchanged after an email change, profile correction, feature change, or service restart.
- Use the same public user ID for login responses, session claims, refresh ownership, and OAuth ownership.
- Keep account disablement and erasure effective in either account-management state.

`account_management.enabled` controls account-management capabilities.
It does not select the identity format or allocate a different identity.
Account routes resolve the session subject to the internal opaque account ID before the account operation.
Runtime identity resolution uses one stored relation. It does not parse provider prefixes or try alternative identifiers.

`MountAuthRoutes` requires an explicit account store for provider routes without password credentials.
Use the same database store for account records and user profiles.
If an operator adds a removed password credential again, use its existing provider identity and keep both identifiers.
Write configured profile changes during the credential write. Keep explicit display overrides.

An application can continue to use its existing user ID as an external record key.
For example, Kamu uses `tauth:<user-id>` as its RevenueCat customer key.
The completed conversion preserved that key. The application controls its billing and permissions.

## Completed Database Migration

The one-time `20261006-application-subjects` conversion preserved the public IDs present at conversion, internal account IDs, provider bindings, roles, profile overrides, account states, signing keys, and refresh ownership. It rejected conflicting associations before it published the database candidate and its completion receipt together. B125 records the conversion and B143 records the retirement of the cutover tools.

Current deployments retain the database and its encryption key. Service startup applies current schema migrations and checks the stored identity bindings. An unmapped profile, a credential and account ID mismatch, a dangling provider link, or an inconsistent pending erasure stops startup. Password login reads the stored account. See [the current production lifecycle](deployment.md#production-lifecycle).

## Validation

- Compare the public user ID before and after account-management changes through public HTTP endpoints.
- Verify the same subject after refresh, session restoration, and service restart.
- Verify account operations through the mapped internal account ID.
- Verify Google, Apple, GitHub, and password entry paths.
- Verify that different provider subjects with the same email remain separate.
- Verify tenant isolation and disabled-account rejection.
- Verify that erasure removes the mapped account and revokes credentials for the preserved public subject.

## October 6, 2026 Local Validation

The public HTTP regression first reproduced the account-management user ID change.
The repaired authentication suite passed with persistent SQLite and controlled provider responses.
It covered Google browser and native entry points, Apple, GitHub, password, refresh, restart, account operations, and tenant isolation.
The migration suite at the time verified exact existing subjects, conflict rejection, failed candidate rollback, and repeat behavior.

Final `make ci` passed all 13 targets at the time. Validation used automated Chromium, SQLite, Docker, and Ansible. Independent review accepted the source repair and local validation. These results cover local software behavior. Production provider qualification for Kamu account rights is a separate operation.
