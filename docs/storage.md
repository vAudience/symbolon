# Storage

`sqlstore` keeps tokens in PostgreSQL or SQLite through `database/sql`, and imports no driver. The
host opens its handles with whatever driver it already uses. The suite runs against pgx's stdlib
driver and modernc.org/sqlite; lib/pq and mattn/go-sqlite3 speak the same SQL.

## Options

| Field     | Meaning                                                                                   |
|-----------|-------------------------------------------------------------------------------------------|
| `Dialect` | `sqlstore.DialectPostgres` or `sqlstore.DialectSQLite`                                    |
| `Writer`  | runs every write. On SQLite it may be a single-connection handle.                         |
| `Reader`  | runs `Get` and `List`; defaults to `Writer`. On SQLite it may be a `query_only` pool.     |

**`Reader` must see the writer's commits.** Verify reads on it, so a revocation takes effect only once
the reader sees it. A PostgreSQL streaming replica as `Reader` keeps revoked tokens working for as
long as it lags. Use the primary, or a pool on it, unless that delay is acceptable.

**SQLite writers need a `busy_timeout`.** Write transactions wait for each other only while the busy
timeout lasts. Without one, a second concurrent writer fails at once, and Rotate's "the others get
`ErrRevoked`" becomes "the others get `ErrUnavailable`". Set it in the DSN so every pooled
connection has it (modernc: `_pragma=busy_timeout(5000)`). That is the only supported way: a
`PRAGMA` run once through `db.Exec` reaches only one pooled connection. `Migrate` refuses a writer
handle whose connection has no busy timeout (`ErrNoBusyTimeout`). The check is best effort, because
it can only see one connection.

SQLite write transactions run on a dedicated connection opened with `BEGIN IMMEDIATE`, so the write
lock is taken before anything is read. A `_txlock=immediate` DSN option is therefore not needed,
and does no harm. If a transaction does not commit, the store rolls it back under a context that
cannot be canceled. If even that rollback fails, the connection is discarded rather than returned
to the pool with a transaction still open.

## Schema

Migration 1 creates:

- `symbolon_tokens`: one row per token, the plaintext never.
- `symbolon_tokens_org_created`: the `(org_id, created_at, id)` index behind `List`.
- `symbolon_schema_version`: one row per applied version.

Migration 2 creates `symbolon_device_grants` ([device.md](device.md)):

- one row per device grant, with hashes of the device code and the user code, never either code
- `symbolon_device_grants_user_code`, a partial unique index that allows at most one *pending*
  grant per user code
- `symbolon_device_grants_expires`, behind `PurgeDeviceGrants`
- like `kind`, `status` has no `CHECK` constraint

Migration 3 creates the OAuth tables ([oauth.md](oauth.md)):

- `symbolon_token_families`: one row per grant (subject, client, resource, scopes, an absolute
  `expires_at`, last refresh, rotation count, revocation), with indexes behind `ListGrants` and `PurgeOAuth`
- `symbolon_auth_codes`: one row per authorization code, the hash of the code, never the code;
  its binding (client, redirect URI, S256 challenge, resource, scopes, subject) and the id of the
  grant its exchange creates
- `symbolon_tokens_family`, a partial index on `symbolon_tokens.family_id`, behind grant
  revocation and purge. On PostgreSQL it is a plain `CREATE INDEX`, which blocks writes to
  `symbolon_tokens` while it builds: on a large table, run the migration in a quiet window.

The OAuth writes lock rows in one global order, **codes, then families, then tokens**: an
exchange consumes its code before it inserts the grant, a refresh touches its family (a guarded
`UPDATE` that refuses a revoked or expired grant) before it inserts or retires tokens, a grant
revocation marks the family before its tokens, and `RevokeAll` invalidates codes, then marks
families, then revokes tokens. Revocations skip expired families and (in `RevokeAll`) expired
tokens and codes that expired more than 30 s ago; `PurgeOAuth` deletes only rows at least
`PurgeMinAge` (1 min) past their expiry, family row before its tokens, codes last. The two
therefore never lock the same row and never wait on each other.
`symbolon_auth_codes_subject`, a partial index on unconsumed codes, keeps `RevokeAll`'s code step
off a full scan. On PostgreSQL this order is what keeps a refresh racing a
revocation from deadlocking, and what guarantees no token minted by that refresh outlives it.

`symbolon_tokens` already had every column the device flow and the OAuth authorization server will need:
`client_id`, `resource`, `family_id`, `created_by`. They are nullable, so later releases only add
and never rebuild; migration 3 added none. `kind` has no `CHECK` constraint: the library validates it, and SQLite can't
drop a constraint without rebuilding the table.

Times are stored as fixed-width UTC text with six fractional digits
(`2006-01-02T15:04:05.000000Z`):

- `timestamptz` on PostgreSQL, which accepts the same text.
- `TEXT` on SQLite, which compares text byte by byte. A variable-width form would sort `…:05Z`
  after `…:05.5Z`.

Reading a time in any other text form is an error, and Verify answers `ErrUnavailable`.

## Migrate

```go
if err := sqlstore.Migrate(ctx, writerDB, sqlstore.DialectPostgres); err != nil { … }
```

- **All or nothing.** One transaction brings the schema to `sqlstore.SchemaVersionLatest`. A failure
  leaves the previous version intact.
- **Safe from every instance at start-up.** PostgreSQL instances serialise on the transaction-scoped
  advisory lock `sqlstore.MigrateLockKey` (`0x73796d626f6c6f6e`, the ASCII of "symbolon").
  golang-migrate uses a different key, so a host's own migrations never wait on symbolon's. SQLite
  serialises on `BEGIN IMMEDIATE`.
- **Expand-only.** Migrations add tables, columns and indexes, and never drop, rename or rewrite. A
  guard test enforces this. An older release keeps running on a newer schema, so rolling deploys
  need no coordination. `Migrate` refuses to touch a schema newer than itself (`ErrSchemaNewer`).
- **Pass a handle without `statement_timeout`.** A migration that waits for the lock must not be
  canceled by the timeout. Bound the wait with the context instead.
- **Never on a `query_only` handle.** On SQLite, Migrate refuses one (`ErrReadOnlyHandle`).
- **Driver errors pass through.** `Migrate`, `SchemaVersion` and `Check` return the driver's errors
  as they are, and these can name the host, user and database. They are meant for start-up logs and
  readiness probes, so never echo them to clients. The request-path calls (Verify, Issue, Revoke,
  List) collapse every store error to `ErrUnavailable`.

`sqlstore.SchemaVersion(ctx, db, dialect)` reads the version and writes nothing: a database Migrate
never touched is version 0. `Store.Check(ctx)` returns `ErrSchemaOutdated` while the schema is older
than this release needs. Hosts that migrate from a separate job call it from their readiness probe.

## Purging a subject

`Service.PurgeSubject(ctx, subjectID)` deletes every row whose subject is `subjectID`, in every org:
tokens (revoked or not), grant families, auth codes and device grants. It is meant for an account
deletion. Revoke first (`RevokeAll`), keep the tokens revoked through the host's grace period, then
purge. The purge runs as one transaction in the global lock order (codes, device grants, families,
tokens), so it waits for a running exchange, poll or refresh instead of deadlocking with it. A purged
token verifies as unknown. The purge emits no event; the host deletes its own rows about the subject.
A store must implement `symbolon.SubjectStore` (sqlstore does), otherwise the call answers
`ErrInvalidConfig`.

## Conformance

`internal/storetest` is the suite every dialect passes. It covers:

- every column round-trips
- an insert never overwrites an existing id
- touch throttling, counted by a database trigger
- guarded revocation
- keyset paging
- rollback on error, panic and cancellation
- exactly one winner among concurrent rotations
- `OnEvent` atomicity
- fail-closed lookups
- a subject purge removes every row of that subject and nothing of another
- concurrent `Migrate`

It runs on:

- SQLite with a plain handle
- SQLite with split handles as a production host opens them: a WAL writer with one connection and
  `_txlock=immediate`, and a `query_only` reader pool
- PostgreSQL in a container (`make integration`)

The suite stays internal until a second Store implementation exists, so the interface is not frozen
by accident.
