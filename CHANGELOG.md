# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
