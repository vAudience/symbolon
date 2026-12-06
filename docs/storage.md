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

The table already has every column the device flow and the OAuth authorization server will need:
`client_id`, `resource`, `family_id`, `created_by`. They are nullable, so later releases only add
and never rebuild. `kind` has no `CHECK` constraint: the library validates it, and SQLite can't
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

`sqlstore.SchemaVersion(ctx, db, dialect)` reads the version and writes nothing: a database Migrate
never touched is version 0. `Store.Check(ctx)` returns `ErrSchemaOutdated` while the schema is older
than this release needs. Hosts that migrate from a separate job call it from their readiness probe.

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
- concurrent `Migrate`

It runs on:

- SQLite with a plain handle
- SQLite with split handles exactly as askur opens them: a WAL writer with one connection and
  `_txlock=immediate`, and a `query_only` reader pool
- PostgreSQL in a container (`make integration`)

The suite stays internal until a second Store implementation exists, so the interface is not frozen
by accident.
