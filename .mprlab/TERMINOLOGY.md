# Repository Terminology

This file contains the approved technical nouns and technical verbs for repository documentation.

Use this file with `.mprlab/AGENTS.DOCS.md`. Apply the ASD-STE100 dictionary only within explicitly selected formal STE scope.

Keep this glossary focused on technical terms. For formal STE scope, use the ASD-STE100 dictionary for general words.

Give each term one meaning. Use the same term for the same concept in all documents.

## MPR Lab Technical Nouns

- `SQLite`: The embedded SQL database used by persistent service stores.
- `journal mode`: The SQLite method for transaction commits and recovery.
- `WAL`: SQLite write-ahead logging, which records committed changes before the database file changes.
- `checkpoint`: Copy committed SQLite changes from the WAL file to the database file.

- `emulator`: Software that reproduces a device runtime for application tests.
- `physical device`: Hardware used to run an application or do a device test.
- `simulator`: Software that models a device environment for application tests.

- `acceptance criteria`: Conditions that show that a change has the necessary behavior.
- `active issue tracker`: The canonical file that contains current work.
- `ADR`: An architecture decision record.
- `adapter`: A code unit that connects a core module to an external system.
- `agent guide`: A file that gives binding instructions to an agent.
- `API`: A repository-owned application programming interface.
- `API contract`: The canonical schema and behavior of an API.
- `ASD-STE100`: The Simplified Technical English standard for technical documentation.
- `architecture`: The structure, boundaries, and ownership of a software system.
- `App Store Connect`: The Apple service that receives and manages iOS store artifacts.
- `artifact`: A file or image that a build, release, or generator creates.
- `backlog`: The set of unresolved issues in the active issue tracker.
- `backend client`: A code unit that sends requests to a backend.
- `browser frontend`: A user interface that operates in a web browser.
- `build`: A process or output that converts source code into an artifact.
- `changelog`: A file that records completed changes for releases.
- `CI`: The repository continuous-integration system.
- `CLI`: A command-line interface.
- `code path`: A sequence of operations in source code.
- `config`: Source-controlled configuration data.
- `container`: An isolated runtime package with an application and its dependencies.
- `contract`: A binding definition of behavior, data, or ownership.
- `documentation`: Technical information in repository documents.
- `coverage`: Evidence that tests exercise specified behavior.
- `dependency`: An external or internal component that a system requires.
- `deployment`: An operation that changes a runtime environment.
- `domain type`: A type that represents validated domain data.
- `EAS`: Expo Application Services for hosted build, submission, and update operations.
- `endpoint`: One HTTP API address and its operation.
- `end user`: The person who requests or receives the agent work.
- `Expo`: A framework and source config system for React Native mobile clients.
- `Expo CLI`: The Expo command-line tool for local development and native project generation.
- `Google Play`: The Google service that receives and manages Android store artifacts.
- `issue`: One tracked unit of work.
- `issue tracker`: A file or system that contains issues.
- `language checker`: A tool that finds specified language errors.
- `language review`: An agent-owned examination of text against language rules and terminology.
- `manifest`: A source-controlled file that declares resources or configuration.
- `mobile client`: An application for a mobile platform.
- `mobile store artifact`: A signed `.ipa` or `.aab` file for store publication.
- `native toolchain`: The platform tools that build and sign a mobile store artifact.
- `payload`: Structured data that crosses a system boundary.
- `Pingwin`: The MPR Lab notification service that queues email and SMS delivery.
- `PDF`: A file that uses the Portable Document Format.
- `PRD`: A product requirement document.
- `producing agent`: The agent that creates or changes technical prose.
- `pull request`: A proposed Git change for review and merge.
- `repository`: A source-controlled project and its files.
- `reference cache`: A private local directory that stores a verified official reference.
- `route`: An API or user-interface address and its handler.
- `runbook`: A technical procedure for an operator or agent.
- `runtime`: An operating instance of a service or application.
- `schema`: A machine-readable definition of structured data.
- `SHA-256`: A cryptographic digest that identifies the verified official reference.
- `source code`: Human-readable instructions that define software behavior.
- `source blocker`: A failure that prevents access to a necessary official source.
- `stack guide`: An agent guide for one language, framework, or runtime.
- `STE reference`: The verified official ASD-STE100 PDF that controls a language review.
- `store publisher`: A repository-owned tool that submits a mobile store artifact directly to its store.
- `technical document`: A repository document that contains technical information or instructions.
- `technical noun`: A subject-field noun that the repository approves.
- `technical prose`: English technical text outside code and source-controlled literals.
- `technical verb`: A subject-field verb that the repository approves.
- `validation`: Evidence that a change obeys its current contract.
- `worktree`: A Git checkout that has its own working directory.

- `characterization test`: A test that records current observable behavior before a refactor.
- `file permission mode`: A number or symbol that gives filesystem access bits.
- `GitHub Pages`: The GitHub service that hosts a static website from a repository branch.
- `integration test`: A test of a contract between real components through the relevant entry point, with other dependencies controlled when necessary.
- `production code`: Source code that implements repository behavior outside the test suite.
- `public entry point`: An interface through which a user or caller uses repository behavior.
- `static website`: A browser frontend that uses generated files without a website server runtime.
- `test-driven development`: A coding sequence that uses tests of expected behavior to guide implementation.
- `unit test`: An in-process test of a unit's observable behavior with controlled dependencies.
- `website hostname`: The hostname that identifies a public static website.

- `dependency injection`: A design that supplies a component's dependencies from outside that component.

- `automatic persistence`: Storage of valid user edits without a manual save action.
- `data synchronization`: An update that brings a view into agreement with current stored data.
- `modal`: A dialog that holds input focus until the user closes it.
- `modal editor`: A modal that creates or changes application data.
- `interface style`: The visual and navigation approach of an application or screen: `native` or `artistic`.
- `navigation chrome`: The bars, toolbars, and controls that surround screen content and let the user move between screens.
- `MPR Lab governance block`: The root `AGENTS.md` text between the `<!-- BEGIN MPRLAB-GOVERNANCE -->` and `<!-- END MPRLAB-GOVERNANCE -->` markers. The normalizer replaces this text.
- `migration snapshot`: A fixed collection of effective configuration values for a bounded data migration.

- `end-to-end test`: A test of a complete user or caller workflow through the application entry point.
- `test double`: A substitute for a dependency during a test.
- `test pyramid`: A strategy with many fast unit tests, fewer integration tests, and a small number of end-to-end tests.
- `test shim`: A test-scoped patch or wrapper that redirects a dependency call.

## Repository Technical Nouns

- `TAuth`: The authentication service and resource authorization server in this repository.
- `identity provider`: An external service that verifies a user's identity.
- `provider subject`: The account identifier that an identity provider issues.
- `session cookie`: The HttpOnly cookie that contains a signed tenant session credential.
- `refresh cookie`: The HttpOnly cookie that contains an opaque credential for session renewal.
- `HttpOnly`: The cookie attribute that prevents JavaScript access to a cookie value.
- `SameSite`: The cookie attribute that controls transmission with requests from another cookie site.
- `Secure`: The cookie attribute that requires HTTPS for transmission outside permitted local browser behavior.
- `PKCS8`: The private-key format accepted for the configured signing keys.
- `PKIX`: The public-key format accepted for OAuth verification keys.
- `ES256`: The ECDSA P-256 and SHA-256 algorithm used for OAuth access-token signatures.
- `PostgreSQL`: The external SQL database that TAuth can use for persistent stores.
- `DSN`: The connection string that selects a database and its connection settings.
- `OpenSSL`: The command-line tool that generates local keys for the development stack.
- `curl`: The command-line HTTP client used for local startup checks.

- `audit frame`: A private sealed observation of database schema, opaque record identities, and record fingerprints.
- `native binding`: The identities that connect an audit frame to one handoff, service, artifact, and storage location.
- `session lineage`: The stored relationships between tokens in a refresh-token family.
- `HMAC`: A keyed message authentication code.
- `record fingerprint`: A keyed cryptographic digest of one stored record.

- `test fixture`: Isolated synthetic data used to verify a public software interface.
- `fixture declaration`: The versioned JSON input for the TAuth test fixture tool.
- `validator export`: The independent tenant, signing key, and cookie configuration used by a backend validator.
- `build identity`: The Go module and source revision information recorded in one executable.

- `proxy trust`: A rule that permits a reverse proxy to supply the HTTPS scheme of a client request.

- `public user ID`: The fixed tenant-scoped account identifier that TAuth supplies to applications and uses in session claims.
- `internal account ID`: The opaque identifier that TAuth uses for its account resources.
- `application subject`: The public user ID in a signed TAuth session or OAuth credential.

- `schema migration`: A versioned change to the TAuth database schema in the gormigrate sequence.
- `schema check`: The comparison of the database schema with the current GORM models.
- `migration history`: The `schema_migrations` table, which records the ID of each applied schema migration.
- `timestamped migration`: A fixed deployment data change with a timestamp identifier and a durable completion receipt.
- `one-off migration`: A timestamped migration that runs automatically once within `make deploy`.
- `server encryption key`: The private TAuth key that protects stored tenant and console configuration.
- `cutover`: The bounded transfer from the previous persisted configuration to the current database contract.

- `Web Locks`: The browser API that serializes operations across pages with the same origin.
- `request budget`: The maximum number of requests permitted within one time window.
- `cooldown`: The time that must pass before another request is permitted.
- `bcrypt`: The password hash algorithm used by TAuth.

- `App`: An account-owned resource that contains related application tenants.

- `tenant console`: The TAuth browser frontend through which an owner configures application tenants.
- `color palette`: A set of interface colors selected by one footer control.
- `palette quadrant`: One of four areas in the square palette control.
- `owner account`: A console account that owns Apps through a verified TAuth subject.
- `application tenant`: An isolated TAuth configuration and its application users, credentials, and sessions.
- `console tenant`: The reserved TAuth tenant that authenticates tenant console owners.
- `control plane`: The API and storage that manage tenant ownership and configuration.
- `runtime snapshot`: One immutable set of active tenant settings used for a request.
- `activation revision`: The persisted configuration revision that the runtime currently uses.
- `origin proof`: Evidence that an owner controls a specified production hostname.
- `setup check`: A recorded integration test result for one tenant configuration revision.
- `reauthentication`: A fresh identity verification for one protected owner operation.
- `cookie site`: The scheme and registrable domain used by browser SameSite cookie rules.
- `address pinning`: Use of one resolved network address for a bounded destination check.
- `DNS rebinding`: A change in DNS answers that redirects a later connection to another network address.
- `base64`: A text encoding for byte values.
- `session key`: The tenant-specific HS256 secret used to sign and validate session cookies.
- `secret export`: An authorized response that contains a secret for backend installation.
- `ETag`: An HTTP representation identifier used to detect concurrent changes.
- `idempotency key`: A request identifier that prevents duplicate resource creation during retries.
- `DNS TXT record`: A DNS text record used to prove hostname control.
- `reverse proxy`: A server that forwards a request to another server and returns its response.
- `CORS`: The browser protocol that controls access to responses from another origin.
- `HS256`: The HMAC SHA-256 algorithm used for TAuth session signatures.

- `customer value`: The measurable benefit that a product change gives its users.
- `platform account`: One account that a person can use across participating MPR Lab applications.
- `shared identity`: A stable person identifier and approved profile data available to participating applications.
- `single sign-on`: Authentication in another participating application through an existing central login session.
- `GitHub identity`: The provider identity whose subject is the immutable numeric GitHub user ID.
- `provider identity`: A verified provider name and subject associated with one tenant account.
- `identity claim`: A signed OAuth claim that discloses a verified provider identity to an authorized resource.
- `login transaction`: A single-use record that binds browser authentication to its tenant, provider, and approved destination.
- `MCP`: Model Context Protocol, through which an agent discovers and calls application tools.
- `popup`: A separate browser window that completes an authentication transaction for its initiating page.
- `CSRF`: Cross-site request forgery, an attack that induces an unauthorized request through another user's browser.
- `access token`: A short-lived signed token that permits an exact client grant at one protected resource.
- `authorization code`: A short-lived one-time value that a client exchanges for tokens with PKCE.
- `authorization server`: The TAuth component that gets user consent and issues resource-bound tokens.
- `deployment config renderer`: The TAuth CLI command that converts normalized
  resource contributions into one validated native config.
- `Client ID Metadata Document`: An HTTPS JSON document that describes one public OAuth client.
- `consent grant`: A time-bounded user approval for one client, resource, scope set, and disclosure policy.
- `disclosure policy`: The mapping from requested resource scopes to identity providers presented for user consent.
- `disclosure policy digest`: The SHA-256 digest that identifies one disclosure policy.
- `JWKS`: A JSON Web Key Set that contains the public OAuth verification keys.
- `OAuth`: The authorization protocol that TAuth uses to issue first-party resource tokens.
- `PKCE`: The Proof Key for Code Exchange binding between an authorization request and a token request.
- `protected resource`: A service that accepts a resource-bound TAuth access token.
- `render request`: The schema-v1 JSON document that contains normalized TAuth
  resource contributions and resolved output envelopes.
- `refresh-token family`: The sequence of opaque rotating refresh tokens for one application session or OAuth consent grant.
- `resource indicator`: The exact protected-resource identifier that becomes the access-token audience.

## MPR Lab Technical Verbs

- `archive`: Move completed history from the active issue tracker to durable storage.
- `authenticate`: Confirm the identity of a client or user.
- `authorize`: Confirm that an identity can do an operation on a resource.
- `build`: Convert source code into an executable or generated artifact.
- `cache`: Store a verified reference outside a target repository for repeated use.
- `commit`: Record a Git change in repository history.
- `configure`: Set source-controlled values that control system behavior.
- `deploy`: Change a runtime environment to use a specified artifact and configuration.
- `file`: Add an issue to the active issue tracker.
- `generate`: Create an artifact from its canonical source.
- `lint`: Use static rules to find source or document errors.
- `merge`: Add the changes from a pull request to its target branch.
- `normalize`: Change a file to obey one canonical format or contract.
- `parse`: Convert input data into a typed internal value.
- `publish`: Make an artifact available outside the source repository.
- `refactor`: Change code structure without a change to public behavior.
- `regenerate`: Create a generated artifact again from its canonical source.
- `redistribute`: Provide a third-party reference outside its approved distribution method.
- `render`: Convert source data into a visible or machine-readable output.
- `retrieve`: Get an official reference from its approved source.
- `review`: Examine an artifact against its requirements and record the result.
- `scan`: Use an automated process to find specified source patterns.
- `serialize`: Convert a typed value into a transport or storage representation.
- `validate`: Confirm that an input or artifact obeys its contract.
- `verify`: Confirm a result at its public or runtime boundary.

- `persist`: Store application data durably.
- `refresh`: Retrieve current application data for a view.
- `save`: Write edited application data to its durable store.
- `synchronize`: Bring displayed application data into agreement with its current source.

Use the simple present, simple past, simple future, imperative, or infinitive form of these verbs.

- `provider grant`: A reusable credential that permits access to an external identity provider.
- `provider revocation`: The removal of access that a provider grant permits.
- `revocation context`: The minimum encrypted provider data that an erasure operation needs after account removal.
- `Apple notification`: A signed Apple event that reports an account or consent change.

## Repository Technical Verbs

- `issue`: Create a credential or token and give it to its authorized recipient.
- `rotate`: Replace a refresh credential with its successor during an accepted exchange.
- `revoke`: Remove the authorization that a credential or grant provides.
- `sign`: Produce a cryptographic signature for a token.
- `enroll`: Create an owner account from a verified console identity.
- `bootstrap`: Store the initial reserved console configuration.
- `provision`: Create or configure tenant resources through the authenticated management contract.

- `resolve`: Get the network addresses of a configured hostname from its DNS response.
- `trust`: Accept the HTTPS scheme from a configured reverse proxy after connection peer verification.

Add repository-specific technical verbs below this line.

```text
- `term`: Definition with one meaning and the approved verb forms.
```
