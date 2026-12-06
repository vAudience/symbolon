# Architecture Decision Records

## ADR-001 — Opaque tokens checked against storage, no JWT in v1 (2026-12-06)

**Context.** JWTs avoid a storage lookup but make revocation slow and need key rotation.
**Decision.** Opaque, hashed tokens; every check hits storage (callers may add a short cache).
**Consequence.** Revocation takes effect immediately; one indexed lookup per request.
