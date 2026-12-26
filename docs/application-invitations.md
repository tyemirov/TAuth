# Application invitations

An application backend can reserve a mailbox, complete its own approval or funding work, then release one invitation for delivery. TAuth sends the setup link through Pingwin. The recipient proves mailbox access and chooses a first password. For an existing account, use its current sign-in method or [password recovery](tenant-console-operations.md#password-recovery-for-invited-users).

## Authorize the backend

1. As the tenant owner, open **Invitations** and complete [account invitation setup](tenant-console-operations.md#account-invitations). Check the active email sign-in policy, setup page and Pingwin key.
2. Expand **Application invitations**. Turn on **Allow application invitations**. The default is off. Changes apply immediately and remain separate from provider configuration revisions.
3. Select **Issue credential**. Store the credential in the backend secret store and select **Clear credential**. TAuth displays each issued credential once. Rotate the credential if the first response is lost.
4. Configure the backend with the trusted TAuth API origin, App ID and tenant ID. Authorize administrators in the application before admitting a request. Keep service credentials and recipient history private.

The credential belongs to one issuer in one App and tenant. Disabling application invitations pauses registration and release. A valid credential retains access to that issuer's status records. Revoking the credential denies all calls with it. Rotation invalidates the old credential and lets its replacement resume work for the same issuer. Previously released links still follow their own expiry and the tenant's current sign-in policy.

## Use the Go client

Import [`github.com/tyemirov/tauth/pkg/invitationclient`](../pkg/invitationclient/client.go) and construct one client for the tenant.

```go
client, err := invitationclient.New(invitationclient.Options{
    BaseURL:    config.TAuthOrigin,
    AppID:      config.AppID,
    TenantID:   config.TenantID,
    Credential: config.InvitationCredential,
})
if err != nil {
    return err
}
```

Use an HTTPS origin without a path, query or fragment. The client also accepts a loopback HTTP origin for local tests. The service enforces its own HTTPS policy. The default request timeout is 30 seconds. Supply `HTTPClient` to select a transport and timeout. The client uses no cookie jar, refuses redirects and leaves retries to the application. Supply a context with a deadline for each call.

| Step | Call | Result to persist |
| --- | --- | --- |
| Register | `client.Register(ctx, requestID, email)` | Store the returned `ID` and normalized `Email` with the original request. Registration lasts 24 hours. It sends no email and creates no account or session. |
| Check | `client.Status(ctx, id)` | Check `Enabled`, `Expired`, `DeliveryStatus` and `AcceptedAt` before proceeding. Confirm the mailbox matches the intended recipient. |
| Release | `client.Release(ctx, id, attemptID)` | Store the result under the saved attempt ID. TAuth selects the original mailbox, tenant setup page and delivery profile. Each new link lasts 48 hours from release. |

Persist the application request ID before registration. Use the same ID and mailbox to recover a missing response. TAuth trims the address, lowercases it and keeps plus tags. For a funded invitation, reconcile the grant against that exact mailbox before release. Record the delivery attempt ID before sending. Registration, renewal and release replace an owner's manual invitation to the same address if it failed before it reached Pingwin. Any other pending invitation to that address returns `409`. Each key accepts 1 to 128 letters, digits, underscores or hyphens. Use opaque IDs without recipient details.

## Handle delivery and retries

| State | Backend action |
| --- | --- |
| `registered` | Complete any application approval or grant. If registration expires, reconcile existing work and register the same mailbox with the same request ID to renew it under current policy. |
| `sending` or `uncertain` | Read status with the original invitation ID. TAuth checks known notification IDs with Pingwin. A repeated release with the original attempt ID retrieves that attempt. Keep uncertain delivery visible. |
| `queued` or `sent` | Record the transport outcome. Only `AcceptedAt` confirms that the recipient completed setup. |
| Confirmed `failed` delivery or an expired setup link | For an authorized replacement, keep the invitation ID and any posted grant. Release with a fresh attempt ID. This invalidates the old setup link. |

Pingwin can retry a notification in the `ERRORED` state. TAuth reports that delivery as `uncertain`. Continue to check the original invitation. A cancellation confirms failure. A lookup timeout leaves the delivery uncertain.

The Go client returns `*invitationclient.APIError` for a TAuth management error. Use `errors.As` to inspect `StatusCode` and `Code`. A transport failure or malformed response can leave the outcome unknown. Recover using the same keys.

| HTTP status | Code | Action |
| --- | --- | --- |
| 401 | `management.invitation_credential_invalid` | Verify the App, tenant and credential. Check for rotation or revocation. |
| 403 | `management.invitation_recipient_not_allowed` | Check the tenant's recipient policy before funding. |
| 409 | `management.application_invitations_disabled` | Pause writes and have the owner check the tenant and invitation settings. |
| 409 | `management.invitation_conflict` | Reconcile the original operation. Check for an existing account, a conflicting invitation or a changed request. |
| 429 | `management.invitation_rate_exceeded` | Defer work and retain the original request and attempt IDs. |

The [OpenAPI contract](openapi.yaml) describes the owner and backend resources. Backend calls use the dedicated bearer credential without browser cookies, `Origin` or `Sec-Fetch-Site`. TAuth returns invitation metadata to the backend and sends the single-use token only through the tenant's email channel.
