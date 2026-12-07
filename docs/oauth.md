# Authorization code grant (OAuth 2.1)

symbolon holds the token state machine of an OAuth 2.1 authorization server: codes, grants,
rotation and revocation. The host holds the policy: which clients exist, which redirect URIs and
resources they may use, the consent screen, and the HTTP endpoints. The library never sees a
request, a client registration or a redirect.

## Kinds and formats

The grant needs three formats in `Config.Kinds`:

| Kind       | What it is                                         | Verifies as a bearer? |
|------------|----------------------------------------------------|-----------------------|
| `code`     | the authorization code, redeemed once              | never                 |
| `access`   | the bearer token, bound to one resource (audience) | only where `VerifyRequest.Audience` equals its resource |
| `refresh`  | renews a grant, rotated on every use               | never                 |

`Issue` refuses `code` and `refresh`: they exist only inside a grant. Without all three formats, or
with a `Store` that does not implement `OAuthStore`, every call below returns `ErrInvalidConfig`.

## Grants

A **grant** (stored as a token family, shown as `fam_…`) is one consent: one subject, one client,
one resource and a scope set. Its access and refresh tokens carry its id.

- The grant's `expires_at` is absolute (`OAuth.FamilyLifetime`, default 90 days). No token of the
  grant outlives it, however often the refresh token rotates.
- The access token lives for the `access` kind's lifetime (`Config.KindLifetimes`, else
  `MaxLifetime`). The refresh token lives for the `refresh` kind's lifetime, which acts as an idle
  limit: each rotation starts it again, capped by the grant's expiry.
- A subject holds at most `OAuth.MaxFamiliesPerSubject` live grants (default 20). The exchange that
  would exceed the cap returns `ErrTooManyGrants` and does not consume the code.
- Revoking a grant revokes every token it minted. `RevokeGrant` (the subject), `RevokeOAuthToken`
  with a refresh token (the client, RFC 7009), `Revoke` of any token of the grant (the host),
  `RevokeAll` (offboarding) and both replay rules below all end the grant.
- `Rotate` refuses grant tokens (`RequestError{Field: "Kind"}`): they renew through
  `RefreshTokens`.

## The calls

### IssueAuthCode

The host calls it after the subject approved the consent screen, as that subject. The host has
already checked the client and its redirect URI. symbolon refuses:

- a `CodeChallengeMethod` other than `S256` (no `plain`)
- a challenge that is not 43 base64url characters decoding to 32 bytes
- an empty or non-absolute `Resource`, or one with a fragment
- a redirect URI that is not absolute `http(s)`, or that has userinfo, a fragment, a backslash or
  more than 2048 bytes. This is a sanity bound; matching the URI against the registration is
  the host's job.
- the usual owner, name and scope rules of `Issue`

The code lives for `OAuth.CodeLifetime` (default 60 s, at most 10 min). The row holds its hash,
never the code, and the id of the grant the exchange will create.

### ExchangeAuthCode

Every refusal is `ErrInvalidGrant`, apart from `ErrTooManyGrants`. The checks run in this order:

1. The format: a `code` token, and a verifier of 43–128 unreserved characters. A missing verifier
   is refused.
2. On the read path, without a write lock: the code exists, its hash matches in constant time, and
   the client id, redirect URI, resource (when given) and S256 verifier match the stored ones.
   **A mismatch writes nothing**, so a code seen without its verifier can be neither used nor
   burnt.
3. In the write transaction, the same match again. Then:
   - an already consumed code is a **replay**: the grant its first exchange created is revoked
     (`ReasonReplayed`, `EventFamilyRevoked`) and committed;
   - an expired code is refused;
   - the guarded consume (`consumed_at IS NULL AND expires_at > now`) decides concurrent exchanges.
     The loser is a replay too.
4. The grant row and the first token pair are inserted, and `EventCodeExchanged` is emitted, all
   in the same transaction.

A concurrent double redemption therefore ends with one token pair minted and its grant revoked.
RFC 9700 §4.5 asks for exactly this: a code used twice may have been stolen.

### RefreshTokens

1. The format: a `refresh` token. Requested scopes must parse.
2. On the read path:
   - the hash matches;
   - the client id equals the grant's;
   - the resource, when given, equals the grant's;
   - `Config.CheckSubject` accepts the subject (a disabled user cannot refresh).
3. In the write transaction:
   - **A rotated token presented again within `OAuth.RefreshReuseLeeway`** (default 10 s, at most
     1 min) is refused and nothing else happens. This covers a lost response, or two sessions
     refreshing at once.
   - **Later, it is a reuse:** the whole grant is revoked (RFC 9700 §4.14).
   - A token revoked for any other reason, an expired token, or a revoked or expired grant is
     refused.
   - Scopes may narrow the new pair; asking for more than the presented token holds is
     `ErrInvalidScope`. A narrowed refresh token stays narrowed.
   - The new pair is inserted.
   - The old refresh token is retired by a guarded `UPDATE` (`revoked_reason = rotated`,
     `replaced_by` = the new one). The loser of a concurrent refresh rolls back, re-reads and
     lands in the leeway.
   - `EventRefreshed` is emitted.

Earlier access tokens stay valid until they expire.

### RevokeOAuthToken (RFC 7009)

The client revokes its own token. A refresh token revokes the grant; an access token revokes
itself. The call returns nil, as the RFC asks, when the token is:

- malformed or unknown;
- another client's;
- of another kind.

Only an outage is an error.

### ListGrants, RevokeGrant, PurgeOAuth

- `ListGrants(org, subject)` lists the live grants, oldest first: id, client, resource, name,
  scopes, creation, expiry and last refresh.
- `RevokeGrant` revokes one of the subject's grants. Another subject's grant is `ErrNotFound`, and
  revoking twice succeeds.
- `PurgeOAuth(before)` deletes:
  - codes that expired before `before`;
  - grants that expired before it, **with all their token rows**.

  A rotated refresh token's row therefore lives exactly as long as its grant could, so reuse stays
  detectable.

## Verify and audience

`VerifyRequest.Audience` names the resource the caller serves:

- A token with a resource verifies only where `Audience` equals it byte for byte.
- A non-empty `Audience` accepts only tokens bound to it.

An OAuth access token is therefore never accepted on a route that names no audience, and a PAT is
never accepted on a route that does. Both refusals are `OutcomeAudienceRefused`.

`refresh`, `code` and `device` tokens never verify, whatever `AcceptKinds` says
(`OutcomeKindRefused`).

## Events

| Event                | When                                  | Fields                                                    |
|----------------------|---------------------------------------|-----------------------------------------------------------|
| `code_issued`        | IssueAuthCode                         | `GrantID` (`cod_…`), `FamilyID`, `ClientID`, `Scopes`, the subject |
| `code_exchanged`     | the first pair                        | `TokenID` (access), `GrantID` (the code), `FamilyID`, `ClientID`, `Scopes` |
| `refreshed`          | a rotation                            | `TokenID` (retired refresh), `ReplacedBy` (new refresh), `FamilyID`, `Scopes` |
| `family_revoked`     | a grant ended                         | `FamilyID`, `ClientID`, `Reason` (`replayed` for a replay), `Count` (tokens revoked) |
| `revoked`            | RFC 7009 with an access token         | `TokenID`, `FamilyID`, `ClientID`                         |

Each runs inside the transaction of its change. An `OnEvent` error rolls the change back: the code
stays unconsumed, and the refresh token stays unrotated.
