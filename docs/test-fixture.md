# Isolated test fixtures

F020 supplies a separate executable for consumer integration tests.
The executable creates an isolated encrypted store through TAuth-owned APIs.
It creates a synthetic owner, App, and active application tenant.
It also creates a separate reserved console tenant.
An optional `accounts` mapping creates synthetic active or disabled application accounts.
An optional `password_users` mapping prepares verified, active password accounts for real service login tests.
An optional `password_invitation` prepares one pending invitation for a browser acceptance test.
An optional `password_recovery` enables recovery email through a local notification recorder.
The production service and image do not contain this executable or a fixture command.

## Build and delivery

Use the repository toolchain and lockfiles.

```sh
CI=1 make build-test-fixture </dev/null
```

The output is `.cache/tauth-test-fixture`.
The package is `github.com/tyemirov/tauth/cmd/testfixture`.
The required build tag is `tauth_testfixture`.
Use `TEST_FIXTURE_OUTPUT` to select an explicit output file.

Supply the reviewed executable through the consumer's declared `TAUTH_TEST_FIXTURE_BIN` input.
Use an absolute path to an immutable candidate artifact.
Record its SHA-256 and build identity before consumer validation.
Do not infer a sibling checkout or search `PATH` for another executable.

The selected manifest declares separate test fixture binaries for `linux/amd64` and `darwin/arm64`.
The GitHub Release assets are `tauth-test-fixture-linux-amd64.tar.gz` and `tauth-test-fixture-darwin-arm64.tar.gz`.
Each archive must contain exactly one `tauth-test-fixture` entry.
Host metadata must be absent.
Inspect raw tar entries before consumer acceptance.
Preserve immutable published assets. Publish archive corrections under a new version.
The production image remains separate from these test artifacts.

Acquire the artifact from an explicit published TAuth version before consumer CI.
Verify the candidate fixture against the selected ordinary service image.
Keep local candidate validation and published artifact acceptance as separate results.
The consumer must not read a sibling source checkout or select another executable automatically.

Use the declared GitHub Release artifact.
Publication remains a separate lifecycle operation.

## Fixture declaration

Put generated declarations and secret-bearing outputs in the project's ignored test directory.
Supply all fields from the declared smoke profile.
The following JSON shows the complete closed schema.
Its signing key is synthetic test data.

```json
{
  "schema": "tauth.test-fixture.v1",
  "test_only": true,
  "app_id": "prompt-bubbles-smoke",
  "server": { "listen_addr": ":8081" },
  "tenant": {
    "id": "prompt-bubbles-smoke",
    "display_name": "Prompt Bubbles Smoke",
    "origin": "http://localhost:32123",
    "google_web_client_id": "fixture-web.apps.googleusercontent.com",
    "google_native_client_id": "fixture-native.apps.googleusercontent.com",
    "jwt_signing_key": "synthetic-test-signing-key",
    "session_cookie_name": "prompts_session",
    "refresh_cookie_name": "prompts_refresh",
    "session_ttl": "30m",
    "refresh_ttl": "720h",
    "nonce_ttl": "10m"
  }
}
```

The displayed fields are required.
The optional `accounts` mapping uses this additional shape:

```json
"accounts": {
  "writer": {
    "subject": "fixture-writer",
    "email": "writer@example.com",
    "display_name": "Writer",
    "avatar_url": "https://example.com/avatar.png",
    "state": "active"
  }
}
```

The optional `password_users` mapping has this shape:

```json
"password_users": {
  "owner": {
    "email": "owner@test-fixture.invalid",
    "display_name": "Fixture owner",
    "password": "synthetic-fixture-password"
  }
}
```

All three password-user fields are required.
Supply a nonempty password. The tool preserves the supplied value when it creates the credential.
Without recovery, the tool stores Argon2id hashes in the encrypted tenant password configuration. With recovery, it creates verified password accounts through current store APIs and keeps their hashes out of the startup configuration.
The plaintext passwords and hashes never appear in the receipt or service YAML.
Each password-user alias appears in the existing receipt `accounts` mapping with its canonical public user ID.
Omitting `password_users` creates no seeded password accounts.
Application signup and full account management stay disabled, including when `password_recovery` is supplied.
This fixture preparation is separate from development or production owner enrollment.

The optional `password_invitation` object has this shape:

```json
"password_invitation": {
  "email": "invitee@example.com",
  "setup_path": "/app/?auth=invitation"
}
```

Both fields are required. The recipient must use `example.com` or an `.invalid` domain and differ from every configured account and password user after lowercase normalization.
The setup path starts with one slash, can include a fixed query, and stays on the declared loopback origin. It excludes fragments and backslashes.
The tool enables password authentication and the invitation URL, then creates a pending invitation through the existing TAuth store API.
It writes the generated setup link to `invitation.json` and leaves the recipient account and credential pending until the ordinary service accepts the invitation.
Invitation-only preparation selects the synthetic notification target `127.0.0.1:1` and writes the setup link locally.
The generated link supports real invitation preview, acceptance, session issuance, logout, and subsequent password login through the ordinary service.

Recovery setup uses this optional object.

```json
"password_recovery": {
  "reset_path": "/app/?auth=reset",
  "notification_address": "127.0.0.1:50051"
}
```

Both fields are required. The reset path follows the same origin and path rules as invitation setup.
The notification address uses exact `localhost` or a literal loopback IP address and a numeric port from 1 through 65535.
The ordinary service sends recovery email to that address with the fixed synthetic bearer key `test-only`.
Run a Pingwin-compatible recorder in the same network namespace and retain captured messages in ignored test output.
Recovery enables password authentication and independent password recovery. The tenant retains any configured invitation URL.
With recovery enabled, the tool creates `password_users` as verified accounts outside the tenant's startup password seeds. A completed reset therefore keeps the new password across service restarts.
The fixture leaves the email verification and password link URLs empty.
The recovery message carries the actual reset token. Read its setup link from the notification recorder for browser acceptance.
The ordinary reset-start response returns `202` with `{"status":"accepted"}` for both eligible and unknown accounts.
Successful reset consumes the challenge, changes the password, revokes earlier refresh credentials, and issues fresh cookies. Existing signed session cookies retain their expiry.

Each account field is required.
Account aliases use lowercase letters, digits, and hyphens.
Each provider subject must be unique and start with `fixture-`.
Email addresses must use `example.com` or `.invalid` domains.
Avatar URLs must use HTTPS and the same reserved domains.
The state must be `active` or `disabled`.
The tool uses the canonical provider account and disable operations.
The receipt maps each alias to its public user ID, profile, roles, and state.
Aliases must be distinct across both mappings. Email addresses must be unique after lowercase normalization.
Unknown fields, duplicate JSON property names, null values, multiple JSON documents, empty profile values, and outer profile whitespace cause an error before output creation.
The application and tenant IDs must differ from `tauth-console`.
The origin must use HTTP or HTTPS with `localhost` or a literal loopback IP address.
Paths, credentials, query strings, and fragments are prohibited in the origin.
The listener requires an explicit port and supports the container's declared network interface.
The tool validates provider settings, cookie names, and positive lifetimes through the current tenant contract.

The fixture uses an empty cookie domain. Its loopback origin can use HTTP or HTTPS.
Cookies always use `Secure`. Safari does not keep them over HTTP, so put an HTTPS proxy in front of the service for tests in Safari.
After a TAuth upgrade, make a new output directory. TAuth rejects the `service.yaml` of v2.2.53 and earlier, because it contains removed settings.
The service enables CORS and tenant header selection.
The tool does not accept a database URL, an overwrite option, or production import arguments.

## Output and runtime

Run the executable with closed standard input.
The output parent directory must exist.
The output directory must not exist.
The absolute output path must not contain `#`, `?`, or `%`.
This restriction prevents URL conversion from selecting a different database.

```sh
CI=1 /absolute/path/tauth-test-fixture \
  --input .cache/smoke/fixture.json \
  --output-dir .cache/smoke/prepared </dev/null
```

An existing output directory causes an error before database access.
A prohibited output path causes an error before directory creation or database access.
A rejected declaration creates no output directory.
A failed preparation removes its incomplete output.
The tool generates fresh encryption material for each successful preparation.
Equivalent declarations produce equivalent logical state, not identical encrypted bytes.

| File | Contract |
| --- | --- |
| `tauth.db` | The isolated owner, App, tenant, and encrypted configuration store. |
| `service.yaml` | Service settings with the generated encryption key and `sqlite:///tauth-fixture/tauth.db`. |
| `validator.yaml` | The existing independent validator schema shown below. |
| `receipt.json` | The schema, input SHA-256, build identity, App ID, tenant ID, and mount path. |
| `invitation.json` | Present when `password_invitation` is supplied. Contains only `email` and `url`, including the single-use token in the URL fragment. |

The service configuration does not contain a `tenants` field.
The receipt does not contain signing keys or encryption material.
The invitation token appears only in the dedicated invitation output. Keep that output in the consumer's ignored test directory with the other fixture material.
The validator export contains only this shape:

```yaml
tenants:
  - id: prompt-bubbles-smoke
    jwt_signing_key: synthetic-test-signing-key
    session_cookie_name: prompts_session
```

Mount the complete prepared directory at `/tauth-fixture` with database write access.
Start the ordinary service with `--config /tauth-fixture/service.yaml`.
Use the listener port declared in the fixture input.
Mount `validator.yaml` separately at the consumer's declared validator path.
Keep this prepared store for service restarts.
Do not run preparation again to restart the service.
Keep normal development startup and hosted deployment separate from this test setup.

## Validation and limits

```sh
CI=1 make test-test-fixture </dev/null
CI=1 make ci </dev/null
```

The CLI acceptance verifies rejected inputs, existing-data preservation, encrypted secrets, and backend validator authorization.
Invitation CLI acceptance verifies a persisted pending invitation, repeatable preview, single-use acceptance, chosen-password authentication, rejected declarations, and token exclusion from the receipt, configuration, and database bytes.
Recovery CLI acceptance verifies the active account settings, preserved invitation configuration, localhost and IPv4/IPv6 loopback destinations, and rejected external addresses and invalid paths.
The container acceptance builds the current production service image from source.
It verifies the actual application tenant's nonce and an existing-store restart.
Password coverage includes wrong-password rejection, login cookies, session restoration, logout, and a public subject matching the receipt before and after restart.
The consumer must separately verify compatibility with its selected service image and record that image's digest.

The fixture tool does not enroll a production owner or issue browser sessions.
The consumer can sign synthetic sessions with the declared key and the receipt public user ID.
The real service accepts an active account and rejects disabled or unknown accounts.
A nonce response proves active tenant configuration, not Google authentication.
The backend authorization test uses synthetic signed claims.
These checks do not prove live provider connectivity or a completed Google login.
The generated invitation link provides browser setup input. Email transport and inbox receipt require their own selected checks.
