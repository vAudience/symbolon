# Architecture Decision Records

## ADR-001 — Opaque tokens checked against storage, no JWT in v1 (2026-12-06)

**Context.** JWTs avoid a storage lookup but make revocation slow and need key rotation.
**Decision.** Opaque, hashed tokens; every check hits storage (callers may add a short cache).
**Consequence.** Revocation takes effect immediately; one indexed lookup per request.

## ADR-002 — Token format, hashing and kinds (2026-12-06)

**Context.** Tokens must be found by secret scanners, reject typos without a lookup, and be safe to
store. One service needs several kinds: personal tokens now, agent, access, refresh and device
tokens later.

**Decision.**
- **Format.** `<prefix>_<id 12><secret 32><checksum 6>`, base62, with a fixed-width body
  ([docs/tokens.md](docs/tokens.md)).
- **Checksum.** CRC32, encoded as fixed-width base62 and compared as a string, so it has one valid
  spelling. It covers the prefix, so a token cannot be moved to another kind or service.
- **Randomness.** Rejection sampling, so there is no modulo bias.
- **Kinds.** One prefix per kind (`Config.Kinds`). No prefix may extend another.
- **Hashing.** SHA-256 of the full token, stored as hex with a `hash_alg` column.
  - **No pepper and no slow KDF.** The secret carries about 190 bits of entropy, so a stolen hash
    can't be brute-forced, and a slow KDF would only cost CPU on every request. A pepper would
    defend only against a reader of the database who is not also a writer, and a writer can mint
    tokens anyway.
  - **Algorithm changes.** `hash_alg` lets a later release change the algorithm row by row.
- **Comparison.** Constant time, with no dummy-hash timing equalisation. Database jitter dwarfs the
  difference, and token ids are documented as not secret.
- **Ids.** The public id is `tok_<id>`, matching the house prefixed-id style; storage keeps the bare
  id.

**Consequence.**
- The documented regex finds tokens offline.
- Malformed input never reaches the database.
- Several kinds can share one table without ambiguity.
- Changing the format or algorithm is a versioned migration, not a rewrite.

## ADR-003 — Closed scope set, no wildcards or constraints in v0.1 (2026-12-06)

**Context.** Wildcards (`items:*`) and per-object constraints (`items:read:123`) are the usual route
to privilege escalation: a scope ends up matching more than it says.

**Decision.**
- Scopes are `resource:action`, matched exactly and case-sensitively.
- The host registers the closed set; Issue refuses anything else.
- Verify intersects the stored scopes with the current set, so removing a scope takes effect at
  once.
- Rotate narrows to the scopes still granted.
- At most 32 scopes per token.

**Consequence.** Matching is trivially auditable. Hosts that need object-level rules apply them in
their own authorization layer. Wildcards or constraints may come later as an explicit, separately
reviewed feature.

## ADR-004 — Self-migrating, expand-only storage with split handles (2026-12-06)

**Context.** symbolon lives inside host databases that have their own migration tools (golang-migrate
and the like), and hosts run SQLite with split handles: a single-connection writer and a `query_only`
reader pool.

**Decision.**
- **Migrations.** `sqlstore.Migrate` owns symbolon's tables and its own version table. It runs one
  transaction under a symbolon-specific PostgreSQL advisory lock, or under SQLite `BEGIN IMMEDIATE`.
- **Expand-only.** Migrations only add; a guard test enforces it.
  - An older release keeps running on a newer schema.
  - `Migrate` refuses to touch a newer one.
  - `Check` reports an older one.
- **Columns for later kinds.** Migration 1 already holds the columns the device flow and the
  authorization server need.
- **Handles.** The store takes a writer and an optional reader handle.
- **SQLite write transactions.** These use a dedicated connection with `BEGIN IMMEDIATE`, and roll
  back under a context that cannot be canceled.
- **One SQL text.** A single text with `$n` placeholders serves both dialects; times are fixed-width
  UTC text.
- **No driver import.**

**Consequence.**
- Hosts call one function at start-up and need no coordination across instances.
- No later DC needs a table rebuild.
- The library stays free of driver dependencies.
- Every query is tested on both dialects through one conformance suite.

## ADR-005 — Sentinel errors, no logging, Observer and OnEvent (2026-12-06)

**Context.**
- The library must not decide how a host logs, alerts or audits.
- The library must not leak to clients which part of a token was wrong.
- The library must not depend on a private error framework.

**Decision.**
- **Errors.** Standard Go sentinel errors, with `RequestError`/`ConfigError` naming the field and
  never the value.
- **Verify.** Verify returns only `ErrInvalid`, `ErrUnavailable` or the context's error. The precise
  outcome goes to an `Observer`, from a closed set that is safe as a metric label.
- **Deadlines.** A deadline that passes while waiting for the store, or for `CheckSubject`, is an
  outage (`ErrUnavailable`, wrapping `context.DeadlineExceeded`). A cancellation is reported as
  `canceled`, not as an outage. The middleware still answers it with a 503 rather than an implicit
  200.
- **Changes.** Changes are reported to `OnEvent` inside the write transaction, with its executor, so
  a host's audit row commits or rolls back with the token change.
- **Logging.** The library never logs.

**Consequence.**
- Hosts map the sentinels to their own error codes.
- Metrics and audit stay the host's.
- A careless host that echoes errors still leaks nothing useful.

## ADR-006 — Device grant: the code is the grant, the token is minted at the exchange (2026-12-06)

**Context.**
- CLIs and agents need tokens a person approved on another screen (RFC 8628).
- The grant must survive restarts and run on several instances, so it is stored.
- A stored, already minted token waiting for pickup would be a plaintext secret in the database.

**Decision.**
- **The device code uses the token format** under the `device` kind. Its id is the grant id, its
  secret is hashed like any token, and parsing, checksum and constant-time comparison are reused.
  - Device codes live in their own table, so `Verify` can never accept one.
  - `Issue` refuses the kind.
- **The user code** is 8 letters from a 20-letter alphabet without vowels, stored as a
  domain-separated hash. A partial unique index keeps it unique among pending grants, and a
  collision makes StartDevice draw again.
- **Every transition is a guarded UPDATE:**
  - approve and deny: pending and unexpired
  - poll: interval and last poll
  - exchange: approved and unexpired
  Concurrency has exactly one outcome on both dialects.
- **The exchange mints the token inside the poll's transaction.** The approval stores the
  subject, the scopes, the name and the token expiry, never a secret.
- **The issued token is the `agent` kind**, bounded by `KindLifetimes[agent]`.
- **Hosts own** the HTTP endpoints, the login, the approval page and rate limits.

**Consequence.**
- No plaintext token is ever at rest.
- A replayed device code is `invalid_grant`.
- The store contract grows by `DeviceStore`/`DeviceStoreTx`. Before v1 that is allowed, and a
  store without them makes the device calls fail with `ErrInvalidConfig` instead of
  compile-breaking hosts that do not use the flow.

## ADR-007 — Authorization code grant: grants as families, checks before writes (2026-12-07)

**Context.**
- MCP clients authorize with OAuth 2.1: PKCE S256, audience-bound access tokens (RFC 8707) and
  rotating refresh tokens.
- An adversarial review of the first design found three problems:
  - A replay rule that fired on any second use let a code seen in a log kill the session it
    started.
  - Strict refresh reuse detection revoked the grant of a client that merely lost a response.
  - A sliding refresh lifetime made a grant immortal.

**Decision.**
- **A grant is a stored family** with an absolute expiry. Its tokens carry its id and are
  revoked with it.
  - Its token rows are deleted only with the family, so reuse stays detectable for as long as the
    grant could live.
- **The binding and the verifier are checked before any write.** Only a full match counts as a
  use, and only a full second match counts as a replay, which revokes the grant.
- **A refresh rotates every time.** A retired token presented within a short leeway is refused
  quietly; later it revokes the grant.
- **Audience checking lives in Verify**, both ways, and `refresh`/`code` never verify. A host
  cannot forget either check.
- **The code carries the id of the grant it will create**, so a replay can find what to revoke.
- **Clients, redirect registration, consent and HTTP stay with the host.**

**Consequence.**
- The store contract grows by `OAuthStore`/`OAuthStoreTx`. A store without them fails the OAuth
  calls with `ErrInvalidConfig`.
- Two concurrent redemptions of one code end with the grant revoked, by design.
- Two concurrent refreshes keep the grant.

