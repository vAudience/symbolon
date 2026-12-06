# symbolon — scope

Status per goal: **delivered** (with the release), or planned. The device flow arrived in v0.2.0;
the authorization server comes next.

## Goals

1. **Personal access tokens (PATs)**: delivered in v0.1.0, except resource ID constraints, which are deferred
   ([ADR-003](../ADRs.md))
   - Format: `<prefix>_<id><secret><checksum>` (e.g. `askur_pat_…`; spec in [tokens.md](tokens.md)), prefix
     configurable per service and kind, CRC32/base62 checksum so secret scanners can recognise tokens offline and
     reject typos cheaply
   - Stored as a hash only (SHA-256 of a high-entropy secret; no slow KDF needed at ≥ 128 bits of entropy),
     constant-time comparison, a short lookup ID kept separate from the secret
   - Scopes as `resource:action` (+ optional resource ID constraints), expiry (required, maximum configurable),
     last-used timestamp + IP, revocation, rotation
   - Owner binding: user ID + org ID (UUID v4 or prefixed NanoID)
2. **Built-in OAuth 2.1 authorization server** for REST and MCP: planned. The v0.1 data model already holds its
   columns (client, resource, token family) and token kinds
   - RFC 9728 protected resource metadata, RFC 8414 authorization server metadata
   - Authorization code + PKCE (S256 only), RFC 8707 resource indicators (audience-bound tokens)
   - Client ID Metadata Documents (MCP 2025-11-25+); optional RFC 7591 dynamic client registration
   - Device authorization grant (RFC 8628) for CLIs, agent pairing and native apps: **delivered** in v0.2.0
     ([device.md](device.md)); the host serves the endpoints
   - Refresh token rotation with reuse detection; RFC 7662 introspection; RFC 7009 revocation
   - The user signs in through the host service's OIDC login; symbolon only asks the host "who is this user"
3. **Middleware**: `net/http` middleware that verifies a bearer token, enforces scopes and puts the principal in the
   context, plus the `WWW-Authenticate` responses MCP clients use for discovery. **Delivered** in v0.1.0
   ([middleware.md](middleware.md)).
4. **Storage interface** with PostgreSQL and SQLite implementations and a shared conformance test suite.
   **Delivered** in v0.1.0 ([storage.md](storage.md)).

## Non-goals

- Being an identity provider (no passwords, no user directory, no social login)
- JWT access tokens in v1: tokens are opaque and checked against storage. Revocation takes effect
  immediately and nothing needs a key-rotation story. JWT may come later as an option
- A UI: the host service builds its own token management screens

## Quality bar

Security-critical. Required before 1.0: fuzz tests on token parsing, adversarial tests (timing,
replay, token reuse, PKCE downgrade, open redirect, scope escalation, cross-org access), conformance tests
against the MCP authorization spec, and an external review.

## Dependencies

The library imports only the Go standard library. Errors are standard sentinel errors ([ADR-005](../ADRs.md)),
and storage goes through `database/sql`, with the host choosing the driver. Test-only dependencies (testify, a
pure-Go SQLite driver, pgx, testcontainers) are all permissively licensed, and `make license-check` enforces
that. The heavier ones live in the separate `tests/` module, so consumers never download them. No private
vAudience modules.
