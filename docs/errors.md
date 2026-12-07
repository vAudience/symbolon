# Errors and outcomes

symbolon returns standard Go errors and never logs. Test them with `errors.Is` and `errors.As`.
[ADR-005](../ADRs.md) explains why there is no error framework.

## Sentinel errors

| Error                  | Returned by                         | Meaning                                                            |
|------------------------|-------------------------------------|--------------------------------------------------------------------|
| `ErrInvalid`           | Verify                              | The token is not accepted. The reason goes to the Observer only.   |
| `ErrUnavailable`       | Verify, every management call       | The store could not answer. Verify never authenticates on it.      |
| `ErrNotFound`          | Revoke, Rotate, LookupUserCode, ApproveDevice, DenyDevice, RevokeGrant | No such token in the caller's org (and subject, when given); for the device calls, no pending, unexpired grant with that user code; for RevokeGrant, no such grant of that subject (a malformed id included). |
| `ErrRevoked`           | Rotate                              | The token is already revoked or expired, or a concurrent Rotate won. |
| `ErrInvalidRequest`    | Issue, Revoke, RevokeAll, Rotate, List, StartDevice, ApproveDevice, DenyDevice, IssueAuthCode, ListGrants, RevokeGrant, PurgeOAuth | A request field breaks a rule; wrapped in `*RequestError`. |
| `ErrInvalidConfig`     | `New`, `middleware.New`, `sqlstore.New`, `sqlstore.Migrate`, the device and OAuth calls | Unusable configuration; wrapped in `*ConfigError`. A device call without the device formats or a `DeviceStore` gets it; an OAuth call without the `code`, `access` and `refresh` formats or an `OAuthStore` too. |
| `ErrSchemaOutdated`    | `sqlstore.Store.Check`              | The database schema is older than this release. Run `sqlstore.Migrate`. |
| `ErrKindNotConfigured` | Rotate                              | The token's kind is no longer in `Config.Kinds`, so it is not renewed. A configuration matter, not a caller error. |
| `ErrDuplicateID`       | the store, to the Service           | An insert hit an existing id (or a pending user code). Issue, Rotate, StartDevice, IssueAuthCode, ExchangeAuthCode and RefreshTokens retry with fresh ids, and callers never see it; a generator that keeps repeating is `ErrUnavailable`. |
| `ErrAuthorizationPending` | PollDevice                       | Nobody has decided yet. RFC 8628 `authorization_pending`.          |
| `ErrSlowDown`          | PollDevice                          | Polled before the interval passed; the interval grew by 5 s. `slow_down`. |
| `ErrExpiredToken`      | PollDevice                          | The grant, or the approved token expiry, passed before the exchange. `expired_token`. |
| `ErrAccessDenied`      | PollDevice                          | The person denied the grant. `access_denied`.                      |
| `ErrInvalidGrant`      | PollDevice, ExchangeAuthCode, RefreshTokens | Malformed, unknown, wrong, expired or already used device code, authorization code or refresh token, or one bound to another client, redirect URI or resource. `invalid_grant`. |
| `ErrInvalidScope`      | RefreshTokens                       | The refresh asked for scopes the presented token does not hold, or for malformed scopes. `invalid_scope`. |
| `ErrTooManyGrants`     | ExchangeAuthCode                    | The subject holds `OAuth.MaxFamiliesPerSubject` live grants; the code was not consumed. |
| `ErrTooManyPending`    | StartDevice                         | `Device.MaxPending` grants are pending. Retry later.               |
| `sqlstore.ErrSchemaNewer`    | `sqlstore.Migrate`            | A newer symbolon already migrated this database. It still serves; it is not migrated. |
| `sqlstore.ErrReadOnlyHandle` | `sqlstore.Migrate`            | Migrate was given a SQLite `query_only` handle.                    |
| `sqlstore.ErrNoBusyTimeout`  | `sqlstore.Migrate`            | The SQLite writer handle has no `busy_timeout` ([storage.md](storage.md)). |

- `RequestError.Field` and `ConfigError.Field` name the field that broke a rule (`Name`, `Scopes`,
  `Realm`, …). They never contain the value.
- Management calls return the context's error when their context ends.
- An error returned by `Config.OnEvent` comes back wrapped: `errors.Is(err, yourErr)` holds, and
  the change it rejected is rolled back. If the call's context has ended by then, the context's
  error is returned instead.
- Rotate refuses with:
  - `ErrKindNotConfigured` when the token's kind is no longer configured;
  - `RequestError{Field: "Scopes"}` when none of its scopes is still granted;
  - `ErrUnavailable` when the stored scopes are corrupt, because that is a store problem and not
    a caller's mistake.
  The replacement always carries the prefix configured for the kind today.
- The device flow's state machine and the order in which PollDevice checks are in
  [device.md](device.md).
- A failing entropy source (`Config.Rand`) is reported as `ErrUnavailable`.
- RevokeAll reports `EventRevokedAll` even when it revoked nothing (`Count` 0). An offboarding
  attempt is worth an audit row either way.

## Verify outcomes

Verify gives the caller three possible answers: success, `ErrInvalid` or `ErrUnavailable`, plus the
context's error. A host that echoes the error therefore can't tell an attacker which guess came
closer. The exact reason goes to `Config.Observer` as one of these outcomes:

| Outcome              | Verify returns                        | Cause                                                        |
|----------------------|---------------------------------------|--------------------------------------------------------------|
| `ok`                 | the principal                         | accepted                                                     |
| `malformed`          | `ErrInvalid`                          | fails the offline format checks; the store was not touched   |
| `kind_refused`       | `ErrInvalid`                          | well formed, but of a kind this caller does not accept; `refresh`, `code` and `device` always |
| `unknown`            | `ErrInvalid`                          | no token with this id                                        |
| `mismatch`           | `ErrInvalid`                          | the id exists, the secret is wrong                           |
| `corrupt`            | `ErrInvalid`                          | the stored row is malformed (hash, kind, prefix, scopes)     |
| `revoked`            | `ErrInvalid`                          | revoked                                                      |
| `expired`            | `ErrInvalid`                          | `now >= expires_at`                                          |
| `subject_refused`    | `ErrInvalid`                          | `Config.CheckSubject` refused the principal                  |
| `audience_refused`   | `ErrInvalid`                          | the token's resource differs from `VerifyRequest.Audience` (an access token where no audience is named, a PAT where one is) |
| `insufficient_scope` | (middleware only)                     | `RequireScopes` refused an authenticated principal           |
| `unavailable`        | `ErrUnavailable`                      | the store failed, or the context deadline passed while waiting for it (the error then also wraps `context.DeadlineExceeded`) |
| `canceled`           | `context.Canceled`                    | the caller went away                                         |
| `touch_failed`       | (sent after `ok`, which still stands) | the last-used write failed; the request proceeds             |

- `Outcomes()` lists them all, so a host can pre-create a metric series per outcome.
- `touch_failed` may arrive after Verify returned, from another goroutine. It is also reported when
  64 last-used writes are already in flight and the write is skipped. An Observer must be fast and
  safe for concurrent use, and must never panic.
- `VerifyEvent.TokenID` is empty for `malformed`, `kind_refused` and `unknown`, because those ids
  are made up by the sender. It is set from `mismatch` on, once the store knows the id. It is one
  value per token, so use it in logs and audit, never as a metric label.
- `CheckSubject` may return an error wrapping `ErrUnavailable` (say, a user directory that is down).
  Verify then reports `unavailable` instead of refusing the token. The same applies to any error
  returned after the request's context ended: a deadline is reported as `unavailable`, a
  cancellation as `canceled`.
