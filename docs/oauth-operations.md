# OAuth operational verification

## MCP resource activation

The LLM Proxy production change is pending. The `llm-proxy` tenant needs
`https://llm-proxy-api.mprlab.com/mcp` as its OAuth resource. Its scope remains
`llm-proxy:use`. Deploy the TAuth version that supports variable native
`localhost` callback ports before the coordinated resource change.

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
   endpoint, issuer, and scope. Start a fresh Claude Code connection, approve
   consent, and verify tenant discovery before and after refresh. A grant for
   the bare origin cannot authorize the new endpoint.

## Fresh Google login and Codex callback

Status as of 2026-12-02: pending; a qualifying live result has not been recorded.

B078's implementation and code validation are complete. This operational check is separate from its closure.

For the deployed `llm-proxy` integration, verify a fresh Google login in normal Chrome and receipt of the Codex callback. Record the deployed version, time, browser profile, intended account identifier, and observed result without credentials or token values.

Record account selection evidence separately from existing-session success. Reusing an existing session does not establish fresh-login or account-selection behavior.
