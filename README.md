# symbolon

Scoped access tokens for Go services. symbolon provides personal access tokens that secret scanners
recognise, the device authorization grant (RFC 8628) for pairing command-line tools and agents,
`net/http` middleware, and PostgreSQL and SQLite storage. A later release adds an OAuth 2.1
authorization server that meets the MCP authorization spec, behind **any** OIDC login.

> Status: **v0.3.0, pre-release.** The API may change before v1. Scope: [`docs/SCOPE.md`](docs/SCOPE.md).

## Why

MCP clients expect OAuth 2.1 with protected-resource metadata, PKCE, resource indicators and client
registration through Client ID Metadata Documents. Many identity providers a self-hoster runs can't do
all of that. symbolon lets a service act as its own authorization server for its API and MCP endpoint,
while users still sign in through whatever OIDC provider they already have, and adds PATs that
secret scanners recognise.

Built for [askur](https://github.com/vaudience/askur), usable by any Go service. The library imports
nothing outside the Go standard library.

## Use

```go
store, _ := sqlstore.New(sqlstore.Options{Dialect: sqlstore.DialectPostgres, Writer: db})
if err := sqlstore.Migrate(ctx, db, sqlstore.DialectPostgres); err != nil { … }

svc, err := symbolon.New(symbolon.Config{
	Store:       store,
	Kinds:       map[symbolon.Kind]symbolon.Format{symbolon.KindPAT: {Prefix: "myapp_pat"}},
	Scopes:      []symbolon.Scope{"items:read", "items:write"},
	MaxLifetime: 90 * 24 * time.Hour,
})

issued, err := svc.Issue(ctx, symbolon.IssueRequest{
	Kind: symbolon.KindPAT, OrgID: orgID, SubjectType: "user", SubjectID: userID,
	Name: "laptop", Scopes: []symbolon.Scope{"items:read"}, ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
})
showOnce(issued.Secret.Reveal()) // myapp_pat_…; printing `issued` shows [REDACTED]

mw, _ := middleware.New(middleware.Options{Verifier: svc, Realm: "myapp"})
mux.Handle("GET /items", mw.Authenticate(mw.RequireScopes("items:read")(handler)))
```

The service also offers `Verify`, `Revoke`, `RevokeAll` (offboarding), `Rotate` (atomic; of several
concurrent rotations exactly one wins) and `List` (keyset paging). Rotate sets a fresh expiry,
capped by `MaxLifetime`. Whether token holders may rotate their own tokens is the host's decision,
because repeated rotation renews a token indefinitely.

The device flow (`StartDevice`, `LookupUserCode`, `ApproveDevice`, `DenyDevice`, `PollDevice`,
`PurgeDeviceGrants`) lets a person approve a device on another screen; the device then receives a
`KindAgent` token, minted once at its first poll after approval. See [docs/device.md](docs/device.md).

The authorization code grant (`IssueAuthCode`, `ExchangeAuthCode`, `RefreshTokens`,
`RevokeOAuthToken`, `ListGrants`, `RevokeGrant`, `PurgeOAuth`) holds the token side of an OAuth
2.1 authorization server: PKCE S256 codes, audience-bound access tokens, rotating refresh tokens
with reuse detection, and grants that end as a whole. The host keeps clients, consent and the HTTP
endpoints. See [docs/oauth.md](docs/oauth.md).

**Rate-limit by client address before `Authenticate`.** Every well-formed token costs one store
read, whether it exists or not.

## Configuration

| `symbolon.Config` field | Meaning                                                                                                  |
|-------------------------|----------------------------------------------------------------------------------------------------------|
| `Store`                 | the token store, usually a `*sqlstore.Store`. Required.                                                   |
| `Kinds`                 | the prefix per token kind, e.g. `askur_pat`. Required; no prefix may extend another.                    |
| `Scopes`                | the closed set of `resource:action` scopes tokens may carry. Required.                                   |
| `MaxLifetime`           | the longest expiry Issue and Rotate accept. Required: every token expires.                               |
| `KindLifetimes`         | per-kind overrides of `MaxLifetime`, e.g. a longer bound for device-paired agent tokens.                |
| `Device`                | the device flow: code lifetime (10 min), poll interval (5 s), pending cap (1000). [device.md](docs/device.md) |
| `OAuth`                 | the code grant: code lifetime (60 s), grant lifetime (90 days), refresh reuse leeway (10 s), grants per subject (20). [oauth.md](docs/oauth.md) |
| `LastUsedInterval`      | how often last-used is written for a busy token. Default 1 minute.                                       |
| `RecordIP`              | stores the client address with last-used. Off by default, because an address is personal data.          |
| `ValidateOwner`         | accepts org, subject and actor ids. The default accepts a lowercase UUID v4 or a prefixed NanoID.       |
| `CheckSubject`          | called on every successful Verify, and before an OAuth code exchange or refresh; refuse principals whose user left the org. |
| `OnEvent`               | called inside the write transaction of Issue, Revoke, RevokeAll, Rotate, the device decisions and exchange, and every OAuth change, with its `Executor`. Write your audit row here; an error rolls the change back. |
| `Observer`              | receives every Verify outcome. symbolon never logs.                                                      |
| `Clock`                 | the time source; default `time.Now`.                                                                     |
| `Rand`                  | the entropy source; default `crypto/rand`. For tests only; never set it in production.                  |

## Documentation

- [Token format](docs/tokens.md): the spec, the scanner regex, the checksum, hashing and the
  verification order.
- [Device authorization grant](docs/device.md): the flow, codes, polling and events.
- [Authorization code grant](docs/oauth.md): codes, grants, rotation, reuse and audience binding.
- [Errors and outcomes](docs/errors.md)
- [Middleware](docs/middleware.md): the response table and header rules.
- [Storage](docs/storage.md): the schema, `Migrate` and the SQLite handles.
- [ADRs](ADRs.md), [Security policy](SECURITY.md), [Changelog](CHANGELOG.md)

## Development

`make ci-local` runs every gate:

- build, vet, golangci-lint and shellcheck
- tidy, the stdlib-only check, tests with `-race` and a coverage floor
- fuzzing
- PostgreSQL conformance and end-to-end tests (Docker required)
- govulncheck, licenses, docs, public hygiene and gitleaks

## License

Apache-2.0
