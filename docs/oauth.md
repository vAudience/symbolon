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
  `DefaultAccessLifetime`, 1 h). The refresh token lives for the `refresh` kind's lifetime (else
  `DefaultRefreshLifetime`, 30 days), which acts as an idle limit: each rotation starts it again.
  Both are capped by `MaxLifetime` and the grant's expiry. Without a configured lifetime an access
  token is never as long-lived as a PAT by accident; `Issue` of an `access` token obeys the same
  bound.
- `OAuth.CodeLifetime` is `MinAuthCodeLifetime` (1 s) to `MaxAuthCodeLifetime` (10 min);
  `OAuth.FamilyLifetime` at least `MinFamilyLifetime` (1 min).
- An expired grant has ended: revocations leave it alone (no event) and `PurgeOAuth` deletes it.
- A subject holds at most `OAuth.MaxFamiliesPerSubject` live grants (default 20, at most
  `MaxFamiliesPerSubjectLimit` = 200). The exchange that would exceed the cap returns
  `ErrTooManyGrants` and does not consume the code. The count is exact on SQLite (one writer).
  On PostgreSQL two exchanges of one subject running at the same instant can both pass it, so
  the cap can be exceeded by the number of exchanges in flight. It is a resource bound, not a
  security boundary.
- Revoking a grant revokes every token it minted. `RevokeGrant` (the subject), `RevokeOAuthToken`
  with a refresh token (the client, RFC 7009), `Revoke` of any token of the grant (the host, even
  a token already revoked, such as a rotated refresh token), `RevokeAll` (offboarding) and both
  replay rules below all end the grant.
- **Rows per grant.** Each refresh adds an access and a refresh row. The refresh prunes its grant's
  access tokens that expired unrevoked. Rotated refresh tokens stay until `PurgeOAuth` deletes the
  grant, so presenting any of them is detected as a reuse for the grant's whole life, however long
  ago it rotated. A grant rotates at most `OAuth.MaxRefreshesPerFamily` times (default 3 000, at
  most `MaxRefreshesPerFamilyLimit` = 1 000 000; one rotation an hour, the default access lifetime,
  needs 2 160 over the default 90-day grant). The rotation past it is `ErrInvalidGrant` and writes
  nothing: the last access token works until it expires, the last refresh token rotates no more,
  and the client asks the subject again. Presenting an earlier refresh token still ends the grant.
  A grant therefore holds at most one refresh row per rotation plus its live access tokens, and a
  subject at most `MaxFamiliesPerSubject` × `MaxRefreshesPerFamily` refresh rows (60 000 with the
  defaults, for up to the grant lifetime). `Grant.RefreshCount` shows the count. Rate-limit the
  token endpoint per client: that keeps a misbehaving client far below the bound.
- `Rotate` refuses grant tokens (`RequestError{Field: "Kind"}`): they renew through
  `RefreshTokens`.

## The calls

### Lock order

Every OAuth write locks rows in one order: **codes, then families, then tokens**
([storage.md](storage.md)). Revocations never lock an expired grant or code, and `PurgeOAuth`
touches only expired ones (family row, then its tokens, then codes), so the purge shares no row
with a revocation and cannot deadlock with one. A refresh's first write is a guarded touch of its family row
(`revoked_at IS NULL AND expires_at > now`), so a revocation that holds the family makes a
concurrent refresh wait and then refuse, and a refresh that holds it finishes before the
revocation reads the grant's tokens. No token minted by a refresh outlives a revocation that
raced it.

### IssueAuthCode

The host calls it after the subject approved the consent screen, as that subject. The host has
already checked the client and its redirect URI. symbolon refuses:

- a `CodeChallengeMethod` other than `S256` (no `plain`)
- a challenge that is not 43 base64url characters decoding to 32 bytes
- an empty or non-absolute `Resource`, or one with a fragment (a bare `#` included)
- a redirect URI that is not absolute `https`, or `http` on a loopback host (`127.0.0.1`, `[::1]`,
  `localhost`; RFC 8252 §7.3), or that has userinfo, a fragment, a backslash or more than 2048
  bytes. This is a sanity bound; matching the URI against the registration is the host's job.
- the usual owner, name and scope rules of `Issue`

The code lives for `OAuth.CodeLifetime` (default 60 s, at most 10 min). The row holds its hash,
never the code, and the id of the grant the exchange will create.

symbolon does not cap the number of pending codes: each one needs the subject's consent, which
the host authenticates, so the host's rate limit on its consent endpoint is the bound. `RevokeAll`
invalidates a subject's unconsumed codes (live ones, and those that expired in the last 30 s).

### ExchangeAuthCode

Every refusal is `ErrInvalidGrant`, apart from `ErrTooManyGrants`. The checks run in this order:

1. The format: a `code` token, and a verifier of 43–128 unreserved characters. A missing verifier
   is refused.
2. On the read path, without a write lock: the code exists, its hash matches in constant time, and
   the client id, redirect URI, resource (when given) and S256 verifier match the stored ones.
   **A mismatch writes nothing**, so a code seen without its verifier can be neither used nor
   burnt. Then, for an unconsumed code, `Config.CheckSubject` runs with the code's subject
   (`Kind` is `code`, `Scopes` the code's): a subject disabled after consenting cannot start the
   grant. A refusal is `ErrInvalidGrant`, an outage `ErrUnavailable`; neither consumes the code.
3. In the write transaction, the same match again. Then:
   - an already consumed code is a **replay**: the grant its first exchange created is revoked
     (`ReasonReplayed`, `EventFamilyRevoked` with an empty `Actor`) and committed;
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
   - `Config.CheckSubject` accepts the refresh token's principal, scopes included (a disabled user
     cannot refresh).
3. In the write transaction:
   - **A rotated token presented again less than `OAuth.RefreshReuseLeeway` after its rotation**
     (default 10 s, at most 1 min; a negative value means none: even a reuse at the same instant
     revokes) is refused and nothing else happens. This covers a lost
     response, or two sessions refreshing at once.
   - **Later, it is a reuse:** the whole grant is revoked (RFC 9700 §4.14).
   - A token revoked for any other reason, or an expired token, is refused.
   - The family is touched by a guarded `UPDATE`, the transaction's first lock: a revoked or
     expired grant, or one that used up its rotations, is refused here, even when its token row
     is still live.
   - Scopes may narrow the new **access** token; asking for more than the presented token holds is
     `ErrInvalidScope`. The new refresh token keeps the presented one's scopes (RFC 6749 §6), so a
     later refresh may ask for the rest again. The scopes are decided before anything is written: a
     refused refresh changes nothing, not even the grant's last refresh time.
   - The new pair is inserted, and the grant's expired access rows are pruned (see Grants).
   - The old refresh token is retired by a guarded `UPDATE` (`revoked_reason = rotated`,
     `replaced_by` = the new one). The loser of a concurrent refresh rolls back, re-reads and
     lands in the leeway.
   - `EventRefreshed` is emitted.

Earlier access tokens stay valid until they expire.

### RevokeOAuthToken (RFC 7009)

`RevokeOAuthToken(ctx, RevokeOAuthTokenRequest{Token, ClientID})`: the client revokes its own
token. A refresh token, even an already rotated one, revokes the grant; an access token revokes
itself. The events carry an empty `Actor`: the client acted, not a subject. The call returns nil,
as the RFC asks, when the token is:

- malformed or unknown;
- another client's (checked before its hash is compared);
- of another kind;
- already revoked.

A row symbolon cannot read (corrupt) is `ErrUnavailable`, as in every other call.

Only an outage is an error.

### ListGrants, RevokeGrant, PurgeOAuth

- `ListGrants(org, subject)` lists the live grants, oldest first: id, client, resource, name,
  scopes, creation, expiry, last refresh and rotation count.
- `RevokeGrant` revokes one of the subject's grants. Another subject's grant is `ErrNotFound`, and
  revoking twice succeeds.
- `PurgeOAuth(before, limit)` deletes, in one transaction, and returns `OAuthPurged{Codes, Grants}`:
  - at most `limit` grants that expired before `before`, **with all their token rows**;
  - at most `limit` codes that expired before it and are unconsumed, or whose grant no longer
    exists.

  Whatever `before` says, nothing younger than `PurgeMinAge` (1 min) past its expiry is deleted.
  Revocations touch only grants that have not expired and codes that expired at most 30 s ago,
  so a purge and a revocation never lock the same row and cannot deadlock, even when their
  clocks were read a moment apart. `RevokeAll` invalidates those just-expired codes so that an
  exchange whose clock trails its own still finds its code consumed. The guarantee assumes the
  host's instances keep their clocks within 30 s of each other.

  Run one purge at a time per database (a single sweeper, or a lock around it): two purges
  deleting overlapping batches may deadlock each other on PostgreSQL. One of them then fails with
  `ErrUnavailable` and the next sweep finishes the work; nothing is lost.

  A rotated refresh token's row therefore lives as long as its grant could, and a consumed
  code exactly as long as its grant, so both reuse and a late code replay stay detectable. A
  revoked grant that has not expired is kept for the same reason. `limit` is 1 to
  `MaxPurgeBatch` (10 000); a host repeats while a batch comes back full. Pass the current time (or
  earlier) as `before`, never a future one: revocations skip only what has expired at their own
  clock.

### Time

Each write reads the clock (`Config.Now`) once its transaction has begun, so time spent waiting for
a connection (SQLite has one writer) or on an earlier attempt does not count. A statement that then
waits on a row lock still judges expiry by that reading; the margins below absorb the difference.
Run every instance of a host from one well-synchronised clock (NTP). Expiry comparisons are exact; a host
whose instances disagree by seconds sees a token expire seconds early or late on some of them,
and the refresh reuse leeway shifts by the same amount.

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
| `code_issued`        | IssueAuthCode                         | `CodeID` (`cod_…`), `FamilyID`, `ClientID`, `Scopes`, the subject, `Actor` (who consented) |
| `code_exchanged`     | the first pair                        | `CodeID`, `FamilyID`, `AccessTokenID`, `RefreshTokenID`, `ClientID`, `Scopes` |
| `refreshed`          | a rotation                            | `TokenID` (retired refresh), `ReplacedBy` and `RefreshTokenID` (new refresh), `AccessTokenID`, `FamilyID`, `ClientID`, `Scopes` |
| `family_revoked`     | a grant ended (reported once)         | `FamilyID`, `ClientID`, `Reason` (`replayed` for a replay), `Count` (tokens revoked), `Actor` (the request's `Actor`, else its `SubjectID`; empty for a replay, RFC 7009 or a host `Revoke` that names neither) |
| `revoked`            | RFC 7009 with an access token; the host's `Revoke` of a grant token that ended the grant | `TokenID`, `FamilyID`, `ClientID` |

`GrantID` belongs to the device grant; OAuth events never set it.

`Actor` is the consenting subject for code events. For revocations it is the caller's actor, or the
subject when the host gives none. It is empty only for a replay and for RFC 7009 revocation (the
client acted; its id is in `ClientID`). `RevokeAll` reports one `revoked_all` event, whose `Count`
includes the grants' tokens, and no `family_revoked` per grant.

Each event runs inside the transaction of its change. An `OnEvent` error rolls the change back: the
code stays unconsumed and the refresh token unrotated. **That includes a replay revocation:** while
`OnEvent` keeps failing, a replayed code or a reused refresh token is refused (`ErrUnavailable`)
but its grant is not revoked. An audit sink that is down therefore delays theft containment;
alert on it.

## Host hooks

`Config.CheckSubject` decides a refusal or an outage by its error. An error that does not wrap
`ErrUnavailable` refuses (`ErrInvalidGrant` at exchange and refresh, which tells a client to drop
its grant), so a host's own database error must be wrapped in `ErrUnavailable`, never returned
bare.

Loopback redirect URIs: symbolon accepts `localhost` as well as `127.0.0.1` and `[::1]` for `http`
redirects. RFC 8252 §8.3 prefers the IP literals, because `localhost` can be resolved elsewhere;
a host that registers exact URIs decides which forms it allows.
