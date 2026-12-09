# Deployment

This guide owns service startup, local orchestration, proxy trust, database retention, and the deployment renderer.
The [configuration reference](service-configuration.md) owns service and tenant fields.
The [console runbook](tenant-console-operations.md) owns bootstrap, enrollment, tenant administration, and key replacement.

## Production lifecycle

The complete MPR Lab application procedure is:

```sh
make deploy
```

`make deploy` is the only production Make target.
It calls the installed `mprlab-gateway deploy --app-root` coordinator with the selected application Git root.
Gateway completes missing preparation, publication, deployment, and verification for one selected version.
Verified preparation and publication are reused for unchanged inputs.
After a failure, run the same command again.

The checkout must be clean and synchronized with its remote default branch.
The coordinator keeps the selected version and runtime package fixed through the operation.
Publication uses the sealed artifacts without a rebuild.

The manifest retains `app-release`, `app-publish`, and `app-deploy` as internal phase policy identifiers.
These identifiers are not CLI commands.
The root `app-deploy` completion budget is `5h10m` for the complete pipeline.
The public API route retains its shared Caddy execution policy.

The selected `resources.yml` supplies the deployment specification.
The retained database volume contains tenant settings, users, keys, and sessions.

Keep the existing server encryption key in the declared private input source.
Production deployment does not run a separate tenant-import or App-assignment executable.

The service creates and updates its database schema from its ORM models at startup.

TAuth reads service settings from YAML and tenant configuration from its persistent owner database.
The operator owns service secrets, routing, and deployment orchestration. This repository ships the generic service, configuration schema,
neutral examples, and validation commands. For the MPR Lab deployment, the
tracked `.mprlab/deploy/resources.yml` declares only desired resources and
secret identities. The installed `mprlab-gateway` runtime owns Ansible orchestration, release receipts, publication, and convergence.

The operator keeps inventory and private config under `MPRLAB_GATEWAY_OPERATOR_ROOT`.
The default operator root is `$HOME/.config/mprlab-gateway`.
The TAuth artifact converts the declared TAuth resources to its native config.



Run one service instance with the control database.
Multiple instances require a separate revision-distribution design.

For a standalone installation, bootstrap the console with the [operator procedure](tenant-console-operations.md#bootstrap-order).
Start the service with its selected YAML and retained database:

```sh
tauth --config service.yaml
```

The production target requires an installed Gateway with the `deploy` coordinator on `PATH`.
The CLI contract was checked against Gateway v9.2.1, lifecycle contract 4.
`MPRLAB_GATEWAY_EXECUTABLE` can select an explicit installed command.
A release, publication, deployment, and live-provider qualification each require their own evidence.

### Retaining a v2.2.37 SQLite database

TAuth v2.2.38 requires control schema 2 and refresh schema 3. Its startup migrator stops at the old `apps` table with `control_store.migrate.sqlite`. I233 supplies the data-preserving cutover for the retained production database.

1. Keep the existing server encryption key. Take a SQLite online backup so the snapshot includes committed WAL transactions.
2. On a copy, create the current control and refresh tables with the released ORM models. Preserve the console, tenant and account IDs, credential hashes, provider links, and provisioning credentials. Derive each refresh token's family root from its predecessor chain within the same tenant and user. Keep the tenant's Pingwin API key and challenge URLs when removing the retired transport settings.
3. Compare the rows and schema, check foreign keys and revision references, and decrypt the retained configuration with the existing key. Boot the release on a disposable copy with outbound traffic isolated. Verify `/health` and compare the identities and credentials after startup.
4. Stop the sole database writer. Preserve the original files and a final SQLite backup together with the private recovery record. Repeat the conversion and verification against this final snapshot. Restore the sealed candidate into the existing database with the SQLite backup API. Compare a fresh snapshot of the installed database with the candidate before starting the service.
5. Start the installed release and verify the public health endpoint. Preserve the pre-cutover snapshot and its matching release for recovery. Once the service accepts writes, account for those writes before restoring an earlier snapshot.

The converted database already contains the reserved console tenant. A fresh installation uses the [console bootstrap procedure](tenant-console-operations.md#bootstrap-order).

The production cutover completed on December 9, 2026. The private I233 recovery archive contains the conversion source, the original and converted snapshots, and the time production resumed accepting writes. The original snapshot also retains the two retired tenant timestamp columns. Both snapshots require the existing server encryption key.

## Deployment renderer contract

The `render-deployment-config` command reads one strict schema-v1 JSON request
from standard input. The request contains complete TAuth resource contributions
and their resolved output envelopes. The command validates contributions and writes service YAML to standard output.

Tenant configuration goes through the authenticated management API. Unknown request fields, unsupported resource
kinds, missing outputs, and invalid native config cause a nonzero exit.

```bash
tauth render-deployment-config < deployment-request.json > service.yaml
tauth validate-service-config service.yaml
```

The render request has this envelope schema:

| Path | Type | Requirement |
| --- | --- | --- |
| `schema_version` | integer | Required. The value is `1`. |
| `contributions` | array | Required. The array contains complete contributions. |
| `contributions[].owner` | string | Required application owner. |
| `contributions[].id` | string | Required resource ID. |
| `contributions[].kind` | string | Required `tauth_authorization_server`, `tauth_tenant`, or `tauth_github_tenant`. |
| `contributions[].desired` | object | Required normalized resource from the gateway schema. |
| `contributions[].outputs` | object | Required map with output names as keys. |
| `contributions[].outputs.*.value` | string | Required resolved output value. |
| `contributions[].outputs.*.digest` | string | Optional output digest. |
| `contributions[].outputs.*.visibility` | string | Optional output visibility. |

The decoder rejects unknown fields in the envelope and nested resource data.
The gateway owns the `resources.yml` resource schema and canonical defaults.
This document does not define a second resource schema. TAuth owns the mapping
from each accepted normalized resource to its native config.

The `tauth_github_tenant` kind requires enabled GitHub login and does not require Google configuration.
Its envelope kind must match the desired resource kind.
It uses the same native tenant validation, private outputs, and OAuth disclosure policy as `tauth_tenant`.

The existing `tauth_tenant` contribution contract remains current.

The gateway treats the request and response as private values. It does not
interpret TAuth fields or write secret values to normal logs.

## HTTPS and proxy trust

Gateway supplies reverse proxy trust automatically through the stable `caddy` Docker DNS name.
The managed service receives `TAUTH_TRUSTED_PROXY_HOSTS=caddy` and `TAUTH_TRUSTED_PROXY_LOOKUP_TIMEOUT=1s` from the manifest.
Private proxy inputs and container IP addresses are not necessary.

## Pingwin email delivery

The rendered service configuration reads the Pingwin endpoint from `TAUTH_PINGWIN_ADDRESS` and the owner key page from `TAUTH_PINGWIN_KEY_SETUP_URL`.
The manifest supplies the address from the `pingwin.grpc` capability and the page as a literal URL.
The service does not start without a Pingwin address.
Every tenant sends through this endpoint with its own Pingwin API key. Tenants cannot name another Pingwin address.

TAuth compares the connection peer with the DNS response for each forwarded HTTPS request.
A TAuth restart is not necessary after proxy replacement.
DNS failures reject forwarded HTTPS requests and produce diagnostics.

Gateway and Docker administrators control the proxy alias and DNS configuration.
TAuth does not trust an adjacent container without that alias.

For a standalone proxy that terminates TLS at fixed addresses, set `TAUTH_TRUSTED_PROXY_CIDRS` to its actual peer ranges, separated by commas.
For a standalone proxy with a stable DNS name, configure `server.trusted_proxy_hosts` and a positive `server.trusted_proxy_lookup_timeout` duration.

The managed Gateway deployment supplies hostname trust automatically and does not use the CIDR input.
An unset or empty value trusts no forwarding peer. Invalid nonempty CIDRs stop configuration loading.

TAuth accepts direct TLS, or one exact `X-Forwarded-Proto: https` value from a configured connection peer.
Duplicate or comma-separated scheme values fail transport classification. `Forwarded` and `Host` supply no transport evidence.

The proxy must overwrite `X-Forwarded-Proto` from its actual client connection scheme.
For Nginx, use its [proxy header directive](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header):

```nginx
proxy_set_header X-Forwarded-Proto $scheme;
```

Credential routes require this transport contract before they read credentials or change state.
The explicit tenant `allow_insecure_http` setting disables the tenant HTTPS requirement. Use this setting for development. OAuth local HTTP requires its loopback issuer and a loopback connection peer.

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

## Local development

Run `make up` from the repository root. Docker Compose builds the current source and starts the service and browser frontend.
The launcher selects the frontend image platform from the Docker daemon.
Open `http://localhost:8081/app/` for the tenant console. The API address is `http://localhost:8082`.

Both ports bind to `127.0.0.1`.
Run `make down` to stop the containers. This command keeps the database volume and local keys for the next start.

The first start creates random keys in `.cache/tauth-local/runtime.env` and initializes the reserved console tenant.
Later starts, including starts after a source update, use the same keys and database. Keep the key file with the database.
To retain a local v2.2.37 database, use the [SQLite cutover procedure](#retaining-a-v2237-sqlite-database) before starting v2.2.38.

The local stack uses the same public Google client ID as the Ledger demo.
For another Google client, set `TAUTH_LOCAL_GOOGLE_CLIENT_ID` before the first `make up`.
After the first start, use the [console client replacement procedure](tenant-console-operations.md#console-google-client-replacement).

The database retains the console client ID. A later environment override does not change that ID.
Authorize `http://localhost:8081` in that client's Google configuration before login.

Every verified Google user can enroll, regardless of login order.
The local `admin.emails` configuration controls access to the account directory.
The local stack starts with Google sign-in. Apple and email/password require a console provider profile, and email flows require a running Pingwin service. [Console owner sign-in setup](tenant-console-operations.md#console-owner-sign-in)

Run `make test-local-lifecycle` to verify startup, browser initialization, restart, data retention, and shutdown.
This test uses a separate Compose project, temporary keys, and ports 18082 and 18083.
It removes its containers and volume after the test.

The browser test injects the Google script. It does not verify live Google login.
The console accepts HTTP API origins only for `localhost`, `127.0.0.1`, and `[::1]`. Other API origins require HTTPS.

For current-source development, use this root stack instead of the historical import-based Compose examples.
