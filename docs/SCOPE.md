# symbolon — scope

## Goals

1. **Personal access tokens (PATs)**
   - Format: `<prefix>_<random>_<checksum>` (e.g. `askur_pat_…`), prefix configurable per service, CRC32/base62
     checksum so secret scanners can recognise tokens offline and reject typos cheaply
   - Stored as a hash only (SHA-256 of a high-entropy secret; no slow KDF needed at ≥ 128 bits of entropy),
     constant-time comparison, a short lookup ID kept separate from the secret
   - Scopes as `resource:action` (+ optional resource ID constraints), expiry (required, maximum configurable),
     last-used timestamp + IP, revocation, rotation
   - Owner binding: user ID + org ID (UUID v4 or prefixed NanoID)
2. **Built-in OAuth 2.1 authorization server** for REST and MCP
   - RFC 9728 protected resource metadata, RFC 8414 authorization server metadata
   - Authorization code + PKCE (S256 only), RFC 8707 resource indicators (audience-bound tokens)
   - Client ID Metadata Documents (MCP 2025-11-25+); optional RFC 7591 dynamic client registration
   - Device authorization grant (RFC 8628) for CLIs, agent pairing and native apps
   - Refresh token rotation with reuse detection; RFC 7662 introspection; RFC 7009 revocation
   - The user signs in through the host service's OIDC login; symbolon only asks the host "who is this user"
3. **Middleware**: `net/http` middleware that verifies a bearer token, enforces scopes and puts the principal in the
   context, plus the `WWW-Authenticate` responses MCP clients use for discovery
4. **Storage interface** with PostgreSQL and SQLite implementations and a shared conformance test suite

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

Minimal and public only: stdlib, pgx, a pure-Go SQLite driver, and go-cuserr for errors (to decide).
No private vAudience modules.
