# OAuth operational verification

## MCP resource activation

Status as of 2027-01-01: active. Production revision 2 of the `llm-proxy` tenant registers
`https://llm-proxy-api.mprlab.com/mcp` as its OAuth resource with the scope `llm-proxy:use`.
The change used TAuth v2.2.50 and the provisioning credential in LLM Proxy's private deployment inputs.
Claude Code and Codex authorization requests reach the login page. Sign-in, consent, and
tenant discovery in a live client have no recorded result.

The tenant record in the TAuth database holds the resource. A deployment of TAuth or LLM Proxy
does not change it. Use this procedure when an MCP endpoint changes, and activate the tenant
in the same operation as the deployment. Otherwise each new connection fails with `invalid_target`.

1. Use the tenant owner's [provisioning client](tenant-console-operations.md#tenant-provisioning)
   with `read`, `configure`, and `activate` access. Read
   `GET /api/management/tenants/llm-proxy/configuration`. Check the revision,
   ETag, and provisioning binding against the owner's complete private contribution.
   The response alone lacks the private outputs and OAuth settings.
2. Preserve the contribution owner and ID, signing key, cookie settings, providers,
   and unrelated resources. Replace the bare origin in the matching
   `desired.tenant.oauth.resources[].identifier` and any matching
   `desired.tenant.oauth.clients[].grants[].resource` with the full endpoint.
   Keep `allow_client_metadata_documents` enabled.
3. Send the complete contribution with the next generation in `provisioning` to
   `PUT /api/management/tenants/llm-proxy/configuration` with the current `If-Match`.
   Keep the returned revision and ETag. Resolve a conflict with the owner before
   retrying. The draft leaves the current resource active.
4. Coordinate activation with the LLM Proxy update. Send the draft `revision`
   to `POST /api/management/tenants/llm-proxy/activations` with the draft ETag
   in `If-Match` and a new `Idempotency-Key`. Verify HTTP `201`, state
   `succeeded`, and the requested revision. FWD retains the stored tenant.
5. Follow the Bearer challenge from an unauthenticated `POST /mcp` to
   `/.well-known/oauth-protected-resource/mcp` on the proxy. Verify the exact
   endpoint, issuer, and scope. `make test-live-mcp-oauth` makes these checks and verifies that
   Claude Code and Codex reach the login page. Set `MCP_ENDPOINTS` for other endpoints.
   Run it after each deployment of either service. Start a fresh Claude Code connection, approve
   consent, and verify tenant discovery before and after refresh. A grant for
   the bare origin cannot authorize the new endpoint.

## Apple sign-in on the OAuth login page

A tenant with Apple sign-in needs no new TAuth field. Check these conditions for each
tenant that authorizes MCP clients.

1. Compare the origin of the tenant's `apple_oauth.redirect_uri` with the OAuth issuer.
   Production uses `https://tauth-api.mprlab.com`, so the Apple return URL must be
   `https://tauth-api.mprlab.com/auth/apple/callback`.
2. If the origins match, verify that the tenant's Services ID at Apple has this return URL.
   Website sign-in already uses it, so it needs no change.
3. If the tenant uses a customer API origin for the return URL, the OAuth login page shows
   no Apple control. A change of that origin also moves website sign-in.
   Get the tenant owner's decision before a change.
4. After deployment, start a fresh connection from an MCP client in a browser without a
   TAuth session. Select **Continue with Apple** and approve consent. Verify that the client
   gets the same account as the tenant website.

Status as of 2027-01-01: pending. No production check has run.

## Fresh Google login and Codex callback

Status as of 2026-12-02: pending; a qualifying live result has not been recorded.

B078's implementation and code validation are complete. This operational check is separate from its closure.

For the deployed `llm-proxy` integration, verify a fresh Google login in normal Chrome and receipt of the Codex callback. Record the deployed version, time, browser profile, intended account identifier, and observed result without credentials or token values.

Record account selection evidence separately from existing-session success. Reusing an existing session does not establish fresh-login or account-selection behavior.
