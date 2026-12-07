# Middleware

`symbolon/middleware` authenticates `net/http` requests with bearer tokens (RFC 6750), enforces
scopes, and answers with the challenges MCP clients use for discovery (RFC 9728).

```go
mw, err := middleware.New(middleware.Options{
	Verifier:         svc,
	Realm:            "askur",
	ResourceMetadata: "https://askur.example.com/.well-known/oauth-protected-resource",
	Observer:         observer,
	ClientIP:         clientIPFromTrustedProxy,
})
mux.Handle("GET /items", mw.Authenticate(mw.RequireScopes("items:read")(itemsHandler)))
```

Inside the handler, `middleware.PrincipalFrom(r.Context())` returns the principal.

## Response table

| Request                                                          | Response                                                                     |
|------------------------------------------------------------------|------------------------------------------------------------------------------|
| No `Authorization` header, an empty one, or another scheme       | 401, `WWW-Authenticate: Bearer realm="…"[, resource_metadata="…"]`, no error code |
| `Authorization` repeated; `Bearer` not followed by exactly one space and one token (a tab, extra spaces, two tokens); a Bearer header over 512 bytes; or `access_token` in the query | 400, `error="invalid_request"` |
| Token refused (any Verify refusal)                               | 401, `error="invalid_token"`, plus `resource_metadata`                       |
| Authenticated, but a required scope is missing                   | 403, `error="insufficient_scope", scope="…"`, plus `resource_metadata`       |
| Store unavailable, too slow for the request's deadline, or the request canceled | 503, `Retry-After: 5`, no challenge                           |
| `RequireScopes` without `Authenticate` before it                 | 500: a wiring error, not a client error                                      |

A canceled request still gets its 503. Returning without a status would make `net/http` send an
empty 200, and a cancellation may come from a proxy or from the host itself rather than from a
client that left. The Observer still counts it as `canceled`, not as an outage.

`RequireScopes` panics at start-up when it is given no scope, or a scope that breaks the grammar.
The scopes it reports in the challenge are canonical: sorted, without duplicates.

- Every refusal carries `Cache-Control: no-store`.
- No `error_description` is sent. The code says enough, and a description is one more place for
  detail to leak.

## Header parsing

- Only one `Authorization` header is accepted.
- The scheme runs up to the first space or tab, and is compared case-insensitively in **ASCII only**.
  Unicode folding would accept `Bearer` spelled with U+212A KELVIN SIGN. Any other scheme (Basic,
  Negotiate, …) is answered with the bare challenge whatever its length.
- After `Bearer` comes exactly one space and then the token: no tab, and nothing after the token.
  The 512-byte cap applies to Bearer headers.
- The token must be an RFC 7235 `token68`.
- A token in the query string (`access_token=`) is refused rather than ignored: it is already in
  access logs and browser history, and the client must learn that the token is burnt. Form bodies
  are never read, because reading one would consume the body the handler needs.

A differential fuzz target (`FuzzBearerHeader`) checks the parser against an independent
reference implementation.

## Options

| Field              | Meaning                                                                                                      |
|--------------------|--------------------------------------------------------------------------------------------------------------|
| `Verifier`         | the `*symbolon.Service`. Required.                                                                           |
| `Realm`            | the realm in every challenge. Required: printable ASCII without `"` or `\`, at most 128 bytes.              |
| `ResourceMetadata` | the RFC 9728 metadata URL. An absolute `https` URL (`http` only on `127.0.0.1`, `[::1]` or `localhost`, for a server on its own machine) without user info, fragment, `"`, `\` or control characters. |
| `AcceptKinds`      | passed to Verify; empty means personal access tokens only. `refresh`, `code` and `device` never verify.      |
| `Audience`         | passed to Verify: the resource this route serves. Set it to accept OAuth access tokens bound to it; empty refuses them. |
| `ClientIP`         | extracts the client address for last-used tracking. symbolon can't know which proxies a host trusts, so it never reads `X-Forwarded-For` itself. Nil records no address. |
| `ErrorWriter`      | writes refusal bodies (a host's JSON error envelope, for example). It receives a `Failure` with the status, code and required scope. The headers are already set. If it writes a body without calling `WriteHeader`, or writes nothing at all, the refusal still goes out with `f.Status`, never as 200. Nil writes the status alone. |
| `Observer`         | receives `insufficient_scope`; pass the Observer given to `symbolon.Config`.                                 |

## Rate limiting

Rate-limit by client address **before** `Authenticate`. A well-formed token costs one store read
whether it exists or not, and the 50-character body makes a guess of the secret hopeless. Floods of
well-formed garbage are still a load problem that only the host can throttle.
