# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.5.0] - 2026-12-09 - Subject purge

### Added
- `Service.PurgeSubject` and the `SubjectStore` contract (sqlstore implements it): an account
  deletion removes every token, grant family, auth code and device grant of one subject, in every
  org, in one transaction in the global lock order ([docs/storage.md](docs/storage.md#purging-a-subject)).
  Conformance test `PurgeSubject` on both dialects.

## [0.4.0] - 2026-12-07 - Authorization code grant

### Added
- **OAuth 2.1 authorization code grant** ([docs/oauth.md](docs/oauth.md)):
  - `IssueAuthCode`: codes bound to client, redirect URI, PKCE S256 challenge (no `plain`),
    resource and subject; stored as a hash
  - `ExchangeAuthCode`: every binding and the verifier are checked before any write, so a
    mismatch never burns a code; a replay revokes the grant the first exchange created
  - `RefreshTokens`: rotation on every use, a 10 s reuse leeway for lost responses and parallel
    refreshes, and reuse after it revokes the whole grant; scopes may only narrow; the subject
    check runs at refresh
  - grants (token families) with an absolute lifetime (default 90 days), `ListGrants`,
    `RevokeGrant`, `RevokeOAuthToken` (RFC 7009) and `PurgeOAuth` (batched; a consumed code
    stays while its grant exists, so a late replay still ends the grant)
  - a cap on live grants per subject (`ErrTooManyGrants`, at most 200)
  - `Config.CheckSubject` also runs before an exchange and before a refresh
  - one global lock order (codes, families, tokens): a refresh racing a revocation neither
    deadlocks nor leaves a live token; revocations skip expired grants and codes, so the purge
    never deadlocks with them (race tests on both dialects)
  - a refresh narrows only the access token (RFC 6749 §6), writes nothing when refused, and
    prunes its grant's expired access rows; rotated refresh rows stay until the grant is purged,
    so a reuse is detected for the grant's whole life
  - a cap on rotations per grant (`OAuth.MaxRefreshesPerFamily`, default 3 000) that bounds a
    grant's rows; `Grant.RefreshCount`
  - every write reads the clock once its transaction has begun; `RevokeAll` also invalidates
    codes that expired in the last 30 s, and `PurgeOAuth` deletes nothing younger than
    `PurgeMinAge` (1 min) past its expiry, so purge and revocations never lock the same rows
- `middleware.Options.ResourceMetadata` accepts an `http` URL on a loopback host (local development
  and tests); any other host still needs `https`.
- `VerifyRequest.Audience` and `middleware.Options.Audience`: a resource-bound token verifies only
  where its audience is named exactly, and a named audience accepts only tokens bound to it
  (`OutcomeAudienceRefused`).
- The `code` kind (`KindAuthCode`); `Config.OAuth`; `ErrInvalidScope`, `ErrTooManyGrants`;
  `ReasonReplayed`; events `code_issued`, `code_exchanged`, `refreshed`, `family_revoked`; `Event`
  gains `FamilyID`, `CodeID`, `AccessTokenID` and `RefreshTokenID`.
- `OAuthStore`/`OAuthStoreTx` and their sqlstore implementation. Migration 3 adds
  `symbolon_token_families`, `symbolon_auth_codes` and an index on `symbolon_tokens.family_id`.
- Conformance tests on both dialects (concurrent exchange and refresh, refresh racing every kind
  of revocation, replay, reuse inside and after the leeway, lifetime caps, purge batches, corrupt
  rows, canceled contexts, `OnEvent` rollback), deterministic loser-path and outage tests, and
  `FuzzPKCE`.

### Changed
- **Breaking:** `refresh`, `code` and `device` tokens never verify, whatever `AcceptKinds` lists;
  `Issue` refuses `refresh` and `code`.
- **Breaking:** `Issue` refuses a `Resource` on any kind but `access`; a resource with a bare
  `#` is refused.
- **Breaking:** a token with a `Resource` verifies only where `VerifyRequest.Audience` names it:
  tokens issued by 0.3.0 with a resource stop verifying on routes that name no audience.
- **Breaking:** without a `Config.KindLifetimes` entry, `access` tokens live at most
  `DefaultAccessLifetime` (1 h) and `refresh` tokens `DefaultRefreshLifetime` (30 days), not
  `MaxLifetime`.
- `Revoke` of any token of a grant revokes the grant, even a token already revoked (a rotated
  refresh token); `RevokeAll` invalidates the subject's unconsumed codes and revokes its grants,
  and now skips tokens that already expired (they authenticate nothing; `Count` no longer
  includes them);
  `Rotate` refuses grant tokens.
- Migration 3's index on `symbolon_tokens.family_id` blocks writes to that table on PostgreSQL
  while it builds ([docs/storage.md](docs/storage.md)).
- `ErrInvalidGrant` reads "invalid grant": it now also covers codes and refresh tokens.

## [0.3.0] - 2026-12-07 - Device codes bound to their client

### Changed
- **Breaking:** `PollDevice(ctx, deviceCode, clientID)` takes the polling client's id. A code
  issued to another client is `ErrInvalidGrant`, as RFC 8628 §3.4 requires. The check runs on
  the read path, so a wrong client never takes the write lock or counts as a poll.

## [0.2.0] - 2026-12-06 - Device authorization grant

### Added
- **Device authorization grant (RFC 8628)** ([docs/device.md](docs/device.md)):
  - `StartDevice`: a device code in the token format (the `device` kind), and an 8-letter user
    code without vowels (`XXXX-XXXX`), redrawn when it collides with a pending one
  - `LookupUserCode`
  - `ApproveDevice` and `DenyDevice`: guarded, one winner; approved scopes are a subset of
    those requested
  - `PollDevice`: `authorization_pending`, `slow_down` (+5 s, capped at 60 s), `expired_token`,
    `access_denied` and `invalid_grant`. It mints the `agent` token once, at the first poll after
    approval, so no secret is ever stored for pickup.
  - `PurgeDeviceGrants`
  - `NormaliseUserCode`
  - pending caps (`ErrTooManyPending`): global, and per source (an IPv4 address or an IPv6 /64)
  - `Device.Scopes`, the scopes a device may request
  - approvals and denials bound to the `GrantID` the approver was shown
  - a wrong device code is refused before any write transaction
  - a best-effort purge of long-expired grants on each start
- `Config.KindLifetimes`: a per-kind maximum lifetime, applied by Issue, Rotate and approvals.
- `Config.Device`: code lifetime, poll interval and pending cap.
- Events `EventDeviceApproved` and `EventDeviceDenied`. `Event` gains `GrantID`, `ClientID` and
  `Scopes`; the token from an exchange is reported as `EventIssued` with `GrantID`.
- `DeviceStore`/`DeviceStoreTx` contract and its sqlstore implementation. Migration 2 adds
  `symbolon_device_grants`.
- Conformance tests for the device flow on both dialects:
  - concurrent decisions and concurrent polls
  - `OnEvent` atomicity
  - purge
- `FuzzUserCode`.

### Changed
- `Issue` refuses the `device` kind; device codes come from `StartDevice` only.
- `Rotate` checks the replacement's expiry against the token kind's lifetime, after reading the
  token. A past expiry is still refused before any lookup.

## [0.1.0] - 2026-12-06 - Personal access tokens

### Added
- **Token format** ([docs/tokens.md](docs/tokens.md)):
  - `<prefix>_<id><secret><checksum>`, with a fixed-width base62 body
  - a CRC32 checksum with one valid spelling; it covers the prefix
  - rejection-sampled randomness
  - one prefix per kind (`pat` now; `agent`, `access`, `refresh` and `device` reserved)
  - a documented scanner regex (`TokenRegexp`)
- **`Service`**: `Issue`, `Verify`, `Revoke`, `RevokeAll`, `Rotate`, `List`.
  - Hashed storage (SHA-256 with `hash_alg`) and a constant-time comparison.
  - A closed scope set, intersected on every Verify.
  - Required expiry with a configurable maximum.
  - Last-used time, written at most once per interval; the client address only with `RecordIP`.
    Verify waits at most 250 ms for that write, so a locked database can't stall requests.
  - Revocation is idempotent and keeps the first revocation.
  - Rotation is atomic: of several concurrent rotations exactly one wins. The replacement carries
    the prefix configured for the kind today.
  - Keyset paging for `List`.
  - Owner validation, with UUID v4 or prefixed NanoID as the default.
  - The `CheckSubject` hook.
- **`Secret`**: the plaintext token, redacted in every formatting, logging and marshalling path;
  `Reveal()` is the only accessor.
- **Observability**: the `Observer` with closed verification outcomes, and `OnEvent` inside the
  write transaction for atomic host audit rows. The library never logs.
- **Errors**: sentinel errors ([docs/errors.md](docs/errors.md)). Verify returns a single refusal
  error. A deadline, including one that passes during `CheckSubject`, counts as an outage. The
  Observer never receives a token id the sender made up.
- **`middleware`**: `Authenticate`, `RequireScopes` and `PrincipalFrom`, with the fixed RFC 6750/9728
  response table, strict header parsing and validated challenge parameters
  ([docs/middleware.md](docs/middleware.md)).
- **`sqlstore`**: PostgreSQL and SQLite through `database/sql`, with no driver import
  ([docs/storage.md](docs/storage.md)).
  - Self-migrating and expand-only, under an advisory lock or `BEGIN IMMEDIATE`.
  - Split reader and writer handles; `Migrate` refuses a SQLite writer without a `busy_timeout`.
  - Safe SQLite transactions.
  - `Check` for readiness probes.
- **Tests**:
  - the conformance suite on SQLite (plain and split handles) and PostgreSQL
  - an adversarial suite
  - end-to-end tests over a real HTTP server on both dialects
  - fuzz targets `FuzzParse`, `FuzzScope`, `FuzzClientIP` and `FuzzBearerHeader`
  - a guard against non-constant-time hash comparison
- **Gates**: `make ci-local` covers build, vet, lint and shellcheck; tidy and stdlib-only; tests
  with `-race` and coverage of at least 85%; fuzzing; PostgreSQL integration and e2e; govulncheck,
  licenses, docs, public hygiene and gitleaks.
- `SECURITY.md` and ADR-002 to ADR-005.
