# Errors and outcomes

symbolon returns standard Go errors and never logs. Test them with `errors.Is` and `errors.As`.
[ADR-005](../ADRs.md) explains why there is no error framework.

## Sentinel errors

| Error                  | Returned by                         | Meaning                                                            |
|------------------------|-------------------------------------|--------------------------------------------------------------------|
| `ErrInvalid`           | Verify                              | The token is not accepted. The reason goes to the Observer only.   |
| `ErrUnavailable`       | Verify, every management call       | The store could not answer. Verify never authenticates on it.      |
| `ErrNotFound`          | Revoke, Rotate                      | No such token in the caller's org (and subject, when given).       |
| `ErrRevoked`           | Rotate                              | The token is already revoked or expired, or a concurrent Rotate won. |
| `ErrInvalidRequest`    | Issue, Revoke, RevokeAll, Rotate, List | A request field breaks a rule; wrapped in `*RequestError`.      |
| `ErrInvalidConfig`     | `New`, `middleware.New`, `sqlstore.New`, `sqlstore.Migrate` | Unusable configuration; wrapped in `*ConfigError`. |
| `ErrSchemaOutdated`    | `sqlstore.Store.Check`              | The database schema is older than this release. Run `sqlstore.Migrate`. |
| `ErrDuplicateID`       | the store, to the Service           | An insert hit an existing id. Issue and Rotate retry, and callers never see it. |
| `sqlstore.ErrSchemaNewer`    | `sqlstore.Migrate`            | A newer symbolon already migrated this database. It still serves; it is not migrated. |
| `sqlstore.ErrReadOnlyHandle` | `sqlstore.Migrate`            | Migrate was given a SQLite `query_only` handle.                    |

- `RequestError.Field` and `ConfigError.Field` name the field that broke a rule (`Name`, `Scopes`,
  `Realm`, …). They never contain the value.
- Management calls return the context's error when their context ends.
- An error returned by `Config.OnEvent` comes back unchanged: `errors.Is(err, yourErr)` holds. The
  change it rejected is rolled back.

## Verify outcomes

Verify gives the caller three possible answers: success, `ErrInvalid` or `ErrUnavailable`, plus the
context's error. A host that echoes the error therefore can't tell an attacker which guess came
closer. The exact reason goes to `Config.Observer` as one of these outcomes:

| Outcome              | Verify returns                        | Cause                                                        |
|----------------------|---------------------------------------|--------------------------------------------------------------|
| `ok`                 | the principal                         | accepted                                                     |
| `malformed`          | `ErrInvalid`                          | fails the offline format checks; the store was not touched   |
| `kind_refused`       | `ErrInvalid`                          | well formed, but of a kind this caller does not accept       |
| `unknown`            | `ErrInvalid`                          | no token with this id                                        |
| `mismatch`           | `ErrInvalid`                          | the id exists, the secret is wrong                           |
| `corrupt`            | `ErrInvalid`                          | the stored row is malformed (hash, kind, prefix, scopes)     |
| `revoked`            | `ErrInvalid`                          | revoked                                                      |
| `expired`            | `ErrInvalid`                          | `now >= expires_at`                                          |
| `subject_refused`    | `ErrInvalid`                          | `Config.CheckSubject` refused the principal                  |
| `insufficient_scope` | (middleware only)                     | `RequireScopes` refused an authenticated principal           |
| `unavailable`        | `ErrUnavailable`                      | the store failed, or the context deadline passed while waiting for it (the error then also wraps `context.DeadlineExceeded`) |
| `canceled`           | `context.Canceled`                    | the caller went away                                         |
| `touch_failed`       | (sent after `ok`, which still stands) | the last-used write failed; the request proceeds             |

- `Outcomes()` lists them all, so a host can pre-create a metric series per outcome.
- `VerifyEvent.TokenID` is set once the token parsed. For `unknown` and `mismatch` the sender chose
  it, so use it in logs and never as a metric label.
- `CheckSubject` may return an error wrapping `ErrUnavailable` (say, a user directory that is down).
  Verify then reports `unavailable` instead of refusing the token.
