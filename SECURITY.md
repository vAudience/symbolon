# Security policy

symbolon authenticates requests for other services, so a flaw in it is a flaw in every host.

## Reporting a vulnerability

Report it privately through GitHub's **"Report a vulnerability"** button on the repository's
Security tab. Please do not open a public issue. You will get an acknowledgement within a few
working days. A fix is released before the details are published.

## Supported versions

Before v1, only the latest release receives fixes.

## What symbolon promises

- Tokens are stored as SHA-256 hashes and compared in constant time. The plaintext exists only in
  the value Issue or Rotate returns, and `Secret` redacts itself in every formatting, logging and
  marshalling path.
- Verify fails closed. A store error, a malformed row or an unreadable time never authenticates.
- A wrong secret reveals nothing about a token's state: a revoked or expired token with a wrong
  secret is reported as a mismatch.
- Callers see one refusal error (`ErrInvalid`); only the Observer learns the reason.
- Of concurrent rotations of one token, exactly one succeeds.
- The library never logs and imports nothing outside the Go standard library.

## What it leaves to the host

- **Rate limiting before authentication**: [docs/middleware.md](docs/middleware.md#rate-limiting).
- **Which proxy headers to trust** for the client address (`middleware.Options.ClientIP`).
- **Token ids are not secret.** Response timing can reveal whether an id exists. The secret, not the
  id, authenticates.
- **The read handle must see revocations.** Verify reads from `sqlstore.Options.Reader`. A lagging
  replica there delays revocation ([docs/storage.md](docs/storage.md#options)).
- **Write access to the database is total access.** Anyone who can write the token table can mint a
  token. symbolon does not defend against a compromised database writer ([ADR-002](ADRs.md)).
