# Device authorization grant

symbolon implements the device authorization grant of [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628).
A command-line tool, an agent or any other device without a browser uses it to obtain a token
that a person approved on another screen. symbolon provides the grant's state machine and its
storage. The host provides the HTTP endpoints, the login and the approval page.

## Flow

1. The device asks the host for a code. The host calls `StartDevice` with the client id, the
   scopes, an optional name hint and the device's address. It returns:
   - `DeviceCode`, a `Secret` the device keeps
   - `UserCode` (`XXXX-XXXX`), which the person types or scans
   - `ExpiresAt` and `Interval`
2. The device polls the host's token endpoint. The host calls `PollDevice` with the device code and
   the client id the device sent.
   Until someone decides, it gets `ErrAuthorizationPending`.
3. The person opens the host's approval page and signs in. The host calls `LookupUserCode` and
   shows the request: client, name hint, address, age and scopes. Call it only for signed-in
   people, because the result names the device's address.
4. The person approves or denies. The host calls `ApproveDevice` (the subject, the token name,
   scopes that are a subset of those requested, the token expiry) or `DenyDevice`. Both take the
   user code **and** the `GrantID` the page showed. A code that now belongs to another grant
   (the shown one expired and the code was drawn again) is refused as `ErrNotFound`, so a person
   never approves a request they did not see.
5. The device's next poll after an approval returns the token, a `KindAgent` token owned by the
   approving subject. It is minted at that moment and returned once. After a denial the poll
   gets `ErrAccessDenied`.

## Configuration

| Field                        | Default    | Bounds         | Meaning                                         |
|------------------------------|------------|----------------|-------------------------------------------------|
| `Config.Kinds[KindDevice]`   | none       | required       | the prefix of device codes, e.g. `askur_dvc`    |
| `Config.Kinds[KindAgent]`    | none       | required       | the prefix of the issued token, e.g. `askur_agt` |
| `Config.KindLifetimes[KindAgent]` | `MaxLifetime` | > 0     | the longest expiry an approval may set          |
| `Device.CodeLifetime`        | 10 minutes | 1 min to 1 h   | how long both codes stay usable                 |
| `Device.Interval`            | 5 s        | 1 s to 60 s, whole seconds | the minimum time between polls      |
| `Device.MaxPending`          | 1000       | ≥ 1            | pending grants across the service               |
| `Device.MaxPendingPerIP`     | 10         | ≥ 1            | pending grants of one source (below)            |
| `Device.Scopes`              | all of `Config.Scopes` | a subset of `Config.Scopes` | the scopes a device may request |

- **A source** is an IPv4 address or an IPv6 /64, because one host or site usually holds a whole
  /64. Grants started without an address share one source, so a host that fails to resolve
  addresses is capped rather than unlimited. Clients behind one NAT share a budget; raise the
  cap for such hosts.
- **`Device.Scopes`** is opt-in: empty means every configured scope. An unauthenticated client
  picks what it requests, so list only what devices need and keep administrative scopes out.
- **`KindLifetimes[KindDevice]`** is refused: a device code lives `CodeLifetime`.

The `Store` must implement `DeviceStore` (and its transactions `DeviceStoreTx`), as
`*sqlstore.Store` does. Without either of the two formats or a device-capable store, every device
call returns `ErrInvalidConfig`.

## Codes

- **The device code** uses the token format of [tokens.md](tokens.md), with the `KindDevice` prefix:
  - a 12-character id, which is the grant id (shown as `dvc_…`)
  - about 190 bits of secret and a checksum
  - stored as SHA-256 and compared in constant time
  - `Issue` refuses the device kind, and `Verify` never finds a device code: it lives in its own
    table, so it can't be used as a bearer token even if a host lists the kind
- **The user code** has 8 letters from `BCDFGHJKLMNPQRSTVWXZ`. That alphabet has no vowels, so no
  words appear, and no letter is easily mistaken for another. The code carries about 34.6 bits.
  - It is drawn by rejection sampling.
  - It is stored as a domain-separated SHA-256. At that entropy, the hash protects nothing
    against an offline guess. It keeps live codes out of the table's backups and logs, and the
    code is worthless minutes later anyway.
  - `NormaliseUserCode` ignores case, hyphens and spaces, and refuses anything else.
  - A partial unique index allows at most one pending grant per user code. When `StartDevice`
    draws a code that is already pending, it draws again, so an approval can never match two
    devices.

**Hosts must rate-limit** `LookupUserCode`, `ApproveDevice` and `DenyDevice` per person and per
address. The user code is built for typing, not for withstanding unlimited guesses.

## Polling

`PollDevice` runs in one write transaction and answers as follows:

| Condition, checked in this order                     | Returns                   | RFC 8628 error          |
|------------------------------------------------------|---------------------------|-------------------------|
| malformed, unknown or wrong device code              | `ErrInvalidGrant`         | `invalid_grant`         |
| code issued to another client                        | `ErrInvalidGrant`         | `invalid_grant`         |
| already exchanged                                    | `ErrInvalidGrant`         | `invalid_grant`         |
| grant expired (approved or not)                      | `ErrExpiredToken`         | `expired_token`         |
| denied                                               | `ErrAccessDenied`         | `access_denied`         |
| polled before the interval passed                    | `ErrSlowDown`             | `slow_down`             |
| pending                                              | `ErrAuthorizationPending` | `authorization_pending` |
| approved, but the approved token expiry has passed   | `ErrExpiredToken`         | `expired_token`         |
| approved                                             | the token                 | (success)               |

- **The interval** is enforced by a guarded UPDATE of `last_poll_at`. Of two concurrent polls,
  the second sees the first's timestamp and gets `slow_down`.
- **Each `slow_down`** adds 5 s to the stored interval, up to 60 s, and records the poll. A
  client that keeps polling too early keeps getting `slow_down`.
- **A wrong device code** is refused on the read path, before any write transaction, so guessing
  never takes the write lock. Each guess still costs one read, so hosts must rate-limit the token
  endpoint.
- **A grace of one second** forgives a poll that arrives slightly early through network jitter.
- **The exchange** inserts the token and marks the grant `consumed` with a guarded UPDATE in the
  same transaction. Of concurrent exchanges exactly one keeps its token; the others roll back
  and get `invalid_grant`. A replayed device code never yields a second token.
- **The token is returned once.** If the response carrying it is lost (a dropped connection), the
  grant is already consumed, and the device must start a new grant. The orphaned token stays
  valid until revoked, so hosts should list agent tokens where people can revoke them.

## Decisions

- **`ApproveDevice` and `DenyDevice`** are guarded UPDATEs on a pending, unexpired grant. Of a
  concurrent approval and denial exactly one wins; the other gets `ErrNotFound`, as do an unknown
  code, an expired grant and an already decided one.
- **Approved scopes** must be in the service's scope set and a subset of the requested scopes;
  otherwise the call fails with `RequestError{Field: "Scopes"}`.
- **The token expiry** is bounded by the agent kind's lifetime when approved, and clamped again
  to that lifetime at the exchange.

## Events

`Config.OnEvent` receives, inside the write transaction:

- `EventDeviceApproved` with `GrantID`, `ClientID`, the subject, `Actor` and the approved
  `Scopes`
- `EventDeviceDenied` with `GrantID`, `ClientID`, the denier's org and subject, and `Actor`
- `EventIssued` when the device exchanges the grant, with `GrantID`, `ClientID`, `Scopes` and
  `Actor`, the approver

An error from `OnEvent` rolls the change back. A refused approval leaves the grant pending; a
refused issue stores no token and leaves the grant approved.

## Housekeeping

`PurgeDeviceGrants(ctx, before)` deletes grants, in every state, that expired before `before`.
Run it from a periodic job. The tokens that grants were exchanged for are not affected.

`StartDevice` first deletes up to 16 grants that expired over an hour ago, in a transaction of
its own. This is best-effort: a failure, such as a PostgreSQL deadlock between two starts purging
overlapping batches, is dropped. It keeps the table bounded between purges, but it does not
replace `PurgeDeviceGrants`.

`StartDevice` refuses with `ErrTooManyPending` once `Device.MaxPending` grants are pending, or the
request's source holds `Device.MaxPendingPerIP`. On
SQLite the count is exact. On PostgreSQL, concurrent starts may overshoot it by the number running
at once, which bounds growth just the same.
