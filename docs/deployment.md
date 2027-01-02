# Deployment

This guide owns service startup, local orchestration, proxy trust, database retention, and the database schema.
The [configuration reference](service-configuration.md) owns service and tenant fields.
The [console runbook](tenant-console-operations.md) owns bootstrap, enrollment, tenant administration, and key replacement.

## Production lifecycle

The complete MPR Lab application procedure is:

```sh
make deploy
```

`make deploy` is the only production Make target.
It calls the installed `fwd deploy --app-root` coordinator with the selected application Git root.
FWD completes missing preparation, publication, deployment, and verification for one selected version.
Verified preparation and publication are reused for unchanged inputs.
After a failure, run the same command again.

The checkout must be clean and synchronized with its remote default branch.
The coordinator keeps the selected version and runtime package fixed through the operation.
Publication uses the sealed artifacts without a rebuild.

The manifest retains `app-release`, `app-publish`, and `app-deploy` as internal phase policy identifiers.
These identifiers are not CLI commands.
The manifest limits only individual requests. CI, preparation, publication, and deployment have no completion budget.
The public API route retains its shared Caddy execution policy.

The selected `resources.yml` supplies the deployment specification.
The retained database volume contains tenant settings, users, keys, and sessions.

FWD resolves manifest variables only from `.mprlab/deploy/.env`. Process environment values do not supply or replace them.
Keep the existing server encryption key in that file.
Production deployment does not run a separate tenant-import or App-assignment executable.

At startup, the service applies the pending [schema migrations](#database-schema) before it opens its stores.

TAuth reads service settings from YAML and tenant configuration from its persistent owner database.
The operator owns service secrets, routing, and deployment orchestration. This repository ships the generic service, configuration schema,
neutral examples, and validation commands. For the MPR Lab deployment, the
tracked `.mprlab/deploy/resources.yml` declares only desired resources and
secret identities. The installed `fwd` runtime owns Ansible orchestration, release receipts, publication, and convergence.

The operator keeps inventory and private config under `FWD_OPERATOR_ROOT`.
The default operator root is `$HOME/.config/fwd`.
The operator's `tauth.native-config` secret supplies the service configuration file.

Run one service instance with the control database.
Multiple instances require a separate revision-distribution design.

For a standalone installation, bootstrap the console with the [operator procedure](tenant-console-operations.md#bootstrap-order).
Start the service with its selected YAML and retained database:

```sh
tauth --config service.yaml
```

Validate the service settings without database access:

```sh
tauth validate-service-config service.yaml
```

The production target requires an installed `fwd` on `PATH`.
The manifest was checked against FWD v9.3.43, lifecycle contract 4.
`FWD_EXECUTABLE` can select an explicit installed command.
A release, publication, deployment, and live-provider qualification each require their own evidence.

## HTTPS and proxy trust

The deployment manifest supplies reverse proxy trust through the stable `caddy` Docker DNS name.
The managed service receives `TAUTH_TRUSTED_PROXY_HOSTS=caddy` and `TAUTH_TRUSTED_PROXY_LOOKUP_TIMEOUT=1s` from the manifest.
Private proxy inputs and container IP addresses are not necessary.

## Pingwin email delivery

The managed service configuration reads the Pingwin endpoint from `TAUTH_PINGWIN_ADDRESS` and the owner key page from `TAUTH_PINGWIN_KEY_SETUP_URL`.
The manifest supplies the address from the `pingwin.grpc` capability and the page as a literal URL.
The service does not start without a Pingwin address.
Every tenant sends through this endpoint with its own Pingwin API key. Tenants cannot name another Pingwin address.

TAuth compares the connection peer with the DNS response for each forwarded HTTPS request.
A TAuth restart is not necessary after proxy replacement.
DNS failures reject forwarded HTTPS requests and produce diagnostics.

FWD and Docker administrators control the proxy alias and DNS configuration.
TAuth does not trust an adjacent container without that alias.

For a standalone proxy that terminates TLS at fixed addresses, set `TAUTH_TRUSTED_PROXY_CIDRS` to its actual peer ranges, separated by commas.
For a standalone proxy with a stable DNS name, configure `server.trusted_proxy_hosts` and a positive `server.trusted_proxy_lookup_timeout` duration.

The managed deployment supplies hostname trust through the manifest and does not use the CIDR input.
An unset or empty value trusts no forwarding peer. Invalid nonempty CIDRs stop configuration loading.

TAuth accepts direct TLS, or one exact `X-Forwarded-Proto: https` value from a configured connection peer.
Duplicate or comma-separated scheme values fail transport classification. `Forwarded` and `Host` supply no transport evidence.

The proxy must overwrite `X-Forwarded-Proto` from its actual client connection scheme.
For Nginx, use its [proxy header directive](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header):

```nginx
proxy_set_header X-Forwarded-Proto $scheme;
```

Credential routes require this transport contract before they read credentials or change state.
No setting disables this contract. Local stacks also terminate HTTPS in front of TAuth.
A registered native OAuth client can still receive its callback on `http://localhost` or a loopback address ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)). That callback goes to the application, not to TAuth.

For a standalone service with fixed proxy addresses, use this configuration fragment:

```yaml
server:
  trusted_proxy_cidrs: ["${TAUTH_TRUSTED_PROXY_CIDRS}"]
```

For a standalone proxy with a stable DNS name, use `trusted_proxy_hosts` and a positive lookup timeout.
The [service example](service-configuration.md#service-settings) shows those fields.

## Database and encryption key

The database URL and base64 encryption key are required. The decoded key must contain 32 bytes.
Writable SQLite stores add `_pragma=journal_mode(WAL)` to their connection string and use write-ahead logging (WAL).

This mode permits authentication writes while other service connections read the same database.
Database diagnostics keep the selected journal mode unchanged.
Conflicting `journal_mode` URL options stop writable store initialization.

SQLite URLs preserve `mode=ro` through the driver URI.
Migration status checks use this read-only connection and permit SQLite sidecar writes on the database volume.
Use a SQLite backup operation that produces a consistent snapshot.

For a file copy, stop writers and successfully checkpoint the database first.
The service rejects missing console bootstrap data and incorrect encryption keys.
The database can contain the console tenant with no application tenants.

Set `database_url` to a persistent SQLite or PostgreSQL DSN.
The database stores tenant configuration, ownership, accounts, provider bindings, nonces, sessions, and OAuth grants.
Structured zap logs report login, refresh, and logout operations.

## Database schema

### Database inventory

TAuth has one database. `server.database_url` in the service configuration selects it.
In the MPR Lab deployment, the `tauth.native-config` asset holds the service configuration.
The production database is the SQLite file `/data/tauth.db` in the Docker volume `mprlab-nginx-gateway_tauth-data`.

The service opens the database as six stores: `control_store`, `refresh_store`, `user_store`, `nonce_store`, `oauth_store`, and `github_login_store`.
All six stores use one sequence of schema migrations.

### Schema migrations

A schema migration is a versioned change to the database schema.
TAuth applies its schema migrations with [gormigrate](https://github.com/go-gormigrate/gormigrate).
`internal/databaseschema` holds the sequence. The `schema_migrations` table records the ID of each applied schema migration.

The schema check compares the database with the current GORM models.
It compares the tables, columns, column types, nullability, primary keys, indexes, index columns, and index uniqueness. It confirms each declared foreign key by name.
It does not compare column defaults or foreign key actions.
The PostgreSQL driver lists index columns in table order, so on PostgreSQL the check compares index columns without their order.

| Command | Schema operation |
| --- | --- |
| `tauth` (`tauth-api`) | Applies the pending schema migrations and the schema check in one transaction at startup. |
| `console-bootstrap --tenant-file` | On a new database, which has no tables, applies the schema migrations and the schema check in one transaction. On any other database, compares as the next row does. |
| `console-bootstrap --provider-file`, `console-google-client-replace`, `tenant-key-replace`, `doctor`, and `preflight` | Compare the migration history with the schema migrations and run the schema check. They change no schema. |

If a schema migration or the schema check fails, the transaction rolls back and the command stops.
Each command also stops with `unknown schema migrations` when the history records a schema migration that its sequence does not contain.
The error starts with `database_schema.` and names the operation, the driver, and the cause, for example `database_schema.migrate.sqlite: ... schema mismatch: ...`.
A command that compares the history stops with `pending schema migrations` on a database that the service has not migrated. Start the service, then run the command again.

The first schema migration, `202612110000_baseline_v2_2_38`, holds frozen copies of the production schema of v2.2.38.
On a new database, it makes that schema. On the production database, it runs the schema check against that schema.
Before the first schema migration, the service drops the per-store schema versions that v2.2.38 kept in a `schema_migrations` table.
The second schema migration removes the orphaned `deployment_migrations` table.
The third schema migration, `202612190000_refresh_rotation`, adds `refresh_tokens.rotated_at_unix`. It keeps existing sessions and changes no row.
The fourth schema migration, `202612200000_application_invitations`, adds issuer grants and delivery attempts. It adds the current delivery attempt ID and release time to `password_invitations`. Existing invitation links keep their tokens and expiration times. Every tenant starts with application invitations off. The owner can [authorize a backend](application-invitations.md#authorize-the-backend) after deployment.
The fifth schema migration, `202701020000_require_https`, changes no table. It decrypts each stored tenant configuration and removes the `allow_insecure_http` setting.
For a tenant that had the setting on, it also changes that tenant's `http://` URLs to `https://`. Other tenants keep their URLs.
After this change, the service loads each active tenant before it commits. If a tenant is not valid, the transaction rolls back and the error names the tenant.
A tenant with an Apple callback on `localhost` is an example. Before the upgrade, run the release against a copy of the database.
A database from v2.2.38 that does not have the production schema fails the baseline check. A local database is an example.

To change the schema, add a schema migration at the end of the sequence:

1. Give it an ID in the format `YYYYMMDDHHMM_description`.
2. Use frozen local copies of the models that it changes. Change the schema with GORM `Migrator` methods.
3. Update the current models in the same change. The unit tests make a new database only through the schema migrations and run the schema check.
   The check does not detect a changed column default or foreign key action, so review those changes against the schema migration.

Do not change, move, or remove a released schema migration. TAuth has no down migrations.
An earlier release does not start on a migrated database. For example, v2.2.38 stops with `control_store.schema.sqlite`.
Fold schema migrations into a new baseline only after each database in the inventory has recorded them.

## Local development

Run `make up` from the repository root. Docker Compose builds the current source and starts the service, the browser frontend, and a Caddy edge that terminates HTTPS.
The launcher selects the frontend image platform from the Docker daemon.
Open `https://localhost:8081/app/` for the tenant console. The API address is `https://localhost:8082`.

Both ports bind to `127.0.0.1`.
Run `make down` to stop the containers. This command keeps the database volume and local keys for the next start.

### Local certificate

The certificate covers `localhost`, `127.0.0.1`, and `::1`. It is valid for 820 days, and `make up` replaces it in its last 7 days.
Each certificate has its own local authority. `make up` deletes the authority key, so the authority cannot issue another certificate.
Trust `.cache/tauth-local/tls/local-ca.pem` in the browser or the operating system. On macOS, this command trusts it for your user:

```sh
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db .cache/tauth-local/tls/local-ca.pem
```

For a command-line client, pass the file as its certificate authority, for example with `curl --cacert`.

### Local keys and database

The first start creates random keys in `.cache/tauth-local/runtime.env` and initializes the reserved console tenant.
Later starts, including starts after a source update, use the same keys and database. Keep the key file with the database.
A database that an earlier release started over HTTP changes to the HTTPS addresses at the next `make up`.
A local database from v2.2.38 or earlier stops `make up` with `pending schema migrations` or a `schema mismatch`. Remove that database with `docker compose --file local/compose.yml down --volumes`, then run `make up`.

The local stack uses the same public Google client ID as the Ledger demo.
For another Google client, set `TAUTH_LOCAL_GOOGLE_CLIENT_ID` before the first `make up`.
After the first start, use the [console client replacement procedure](tenant-console-operations.md#console-google-client-replacement).

The database retains the console client ID. A later environment override does not change that ID.
Authorize `https://localhost:8081` in that client's Google configuration before login.

Every verified Google user can enroll, regardless of login order.
The local `admin.emails` configuration controls access to the account directory.
The local stack starts with Google sign-in. Apple and email/password require a console provider profile, and email flows require a running Pingwin service. [Console owner sign-in setup](tenant-console-operations.md#console-owner-sign-in)

Run `make test-local-lifecycle` to verify startup, browser initialization, restart, data retention, and shutdown.
This test uses a separate Compose project, temporary keys, and ports 18082 and 18083.
It removes its containers and volume after the test.

The browser test injects the Google script. It does not verify live Google login.
The console accepts HTTP API origins only for `localhost`, `127.0.0.1`, and `[::1]`. Other API origins require HTTPS.

For current-source development, use this root stack instead of the historical import-based Compose examples.
