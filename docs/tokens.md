# Token format

This page is the specification of a symbolon token. Secret scanners and the services that issue
tokens can implement it from this page alone.

## Shape

```
<prefix>_<id><secret><checksum>
```

| Part       | Length | Alphabet                         | Meaning                                               |
|------------|--------|----------------------------------|-------------------------------------------------------|
| `prefix`   | 2–24   | `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`  | the service and kind, e.g. `askur_pat`                |
| `_`        | 1      |                                  | separator                                             |
| `id`       | 12     | base62 `0-9A-Za-z`               | public lookup key; the token's id is `tok_<id>`       |
| `secret`   | 32     | base62                           | about 190 bits of entropy; never stored               |
| `checksum` | 6      | base62                           | CRC32 of everything before it (see below)             |

The body (`id` + `secret` + `checksum`) is always exactly 50 characters. A prefix may contain `_`
because the body has a fixed width, so the parser never has to guess where the prefix ends.

A service configures one prefix per **kind**: `pat` (personal access token), `agent` (issued by the
device flow), `device` (a device code), and `code`, `access` and `refresh` for the OAuth
authorization code grant ([oauth.md](oauth.md)). `device`, `code` and `refresh` never verify as
bearer tokens. No
configured prefix may equal another or be another prefix plus `_` (`askur` together with `askur_pat`
is refused), so every token belongs to exactly one kind.

## Finding tokens (secret scanners)

```
\b<prefix>_[0-9A-Za-z]{50}\b
```

`symbolon.TokenRegexp(prefix)` returns this expression with the prefix quoted. A match is a token
candidate. Verify the checksum to drop false positives without calling the service.

## Checksum

```
checksum = base62_fixed6( CRC32_IEEE( prefix + "_" + id + secret ) )
```

- CRC32 uses the IEEE polynomial, as in Go's `hash/crc32.ChecksumIEEE`, zlib and PNG.
- `base62_fixed6` writes the value in base 62 with the digit alphabet
  `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`, most significant digit first, padded
  with `0` to exactly 6 digits. 62⁶ > 2³², so every CRC32 fits.
- The parser re-encodes and compares **strings**. A checksum has exactly one valid spelling: a body
  whose last six characters decode to the right number but are spelled differently (for example a
  value above 2³²) is refused.

The checksum covers the prefix. A token cut out of one service or kind and pasted under another
prefix fails before any lookup.

## Generation

The `id` and `secret` characters come from `crypto/rand` by rejection sampling. Random bytes of
248 or above are discarded, so each of the 62 characters is equally likely. A plain `byte % 62`
would favour the first eight characters.

## Storage and comparison

- The database stores `hash_alg` (`1` = SHA-256) and `token_hash`: the lowercase hex SHA-256 of the
  **full** token string. The plaintext is returned once by Issue and Rotate and never stored.
- A fast hash is enough because the secret has about 190 bits of entropy, and there is no pepper:
  [ADR-002](../ADRs.md).
- Verify decodes both hashes and compares them with `crypto/subtle.ConstantTimeCompare`. A guard
  test forbids `==` and `bytes.Equal` on hash values anywhere in the library.
- The `id` is not secret. Anyone can tell whether an id exists by measuring response times, and
  symbolon does not try to hide it: the secret, not the id, is what authenticates.

## Verification order

1. Parse offline: length, configured prefix, base62 body, checksum. A failure costs no storage
   access.
2. The kind must be one the caller accepts (default: `pat` only).
3. Look up the id on the read handle.
4. The stored hash must use a known algorithm and be well formed; anything else is `corrupt`.
5. Compare hashes. A wrong secret is reported as `mismatch` even when the row is revoked or expired,
   so a guesser learns nothing about the row's state.
6. The stored kind and prefix must match the token, and the stored scopes must parse; anything
   else is `corrupt`.
7. Then revoked, then expired (`now >= expires_at`).
8. Then the host's `CheckSubject`.
9. The principal's scopes are the stored scopes still in the host's current scope set.
10. The last-used time (and, with `RecordIP`, the client address) is written at most once per
    `LastUsedInterval`. A failed write never refuses the token. Verify waits at most 250 ms for the
    write and leaves it running in the background if it takes longer, so a locked SQLite file can't
    hold requests for its whole busy timeout. At most one write per token, and 64 in total, are in
    flight; further uses are covered by the write in flight or skipped (`touch_failed`).

[errors.md](errors.md) lists what each outcome returns.

## Scopes

A scope is `resource:action`. Each part matches `[a-z][a-z0-9_-]{0,31}`, and matching is exact and
case-sensitive. There are no wildcards and no per-object constraints ([ADR-003](../ADRs.md)). The
host registers the closed set in `Config.Scopes`:

- Issue refuses any scope outside the set.
- Tokens store their scopes sorted and deduplicated, at most 32 of them.
- A scope the host later removes stops granting anything at the next Verify.
- Rotate narrows a token to the scopes still granted, and refuses to rotate one with no scope left
  (`RequestError{Field: "Scopes"}`).

## Resource (audience)

`IssueRequest.Resource` binds a token to an audience (RFC 8707): an absolute URI without a
fragment, not even a bare `#`. Only `access` tokens carry one; `Issue` refuses a resource on any
other kind (`RequestError{Field: "Resource"}`), because Verify would treat it as an audience the
token can never be presented to. OAuth access tokens get theirs from the grant
([oauth.md](oauth.md)).
