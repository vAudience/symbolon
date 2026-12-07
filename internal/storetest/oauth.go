// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/sqlstore"
)

// OAuth test values: synthetic.
const (
	ClientMCP   = "https://client.example/oauth/metadata.json"
	RedirectMCP = "http://127.0.0.1:43123/callback"
	ResourceMCP = "https://askur.test/mcp"
	// Verifier is a fixed PKCE verifier (43 unreserved characters).
	Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

// Challenge is S256 of v.
func Challenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func runOAuth(t *testing.T, open func(t *testing.T) Harness) {
	t.Run("OAuthRecordRoundTrip", func(t *testing.T) { testOAuthRoundTrip(t, open(t)) })
	t.Run("OAuthLifecycle", func(t *testing.T) { testOAuthLifecycle(t, open(t)) })
	t.Run("OAuthMismatchNeverConsumes", func(t *testing.T) { testOAuthMismatchNeverConsumes(t, open(t)) })
	t.Run("OAuthCodeReplayRevokesTheGrant", func(t *testing.T) { testOAuthCodeReplay(t, open(t)) })
	t.Run("OAuthExpiredCode", func(t *testing.T) { testOAuthExpiredCode(t, open(t)) })
	t.Run("OAuthConcurrentExchangeMintsOnce", func(t *testing.T) { testOAuthConcurrentExchange(t, open(t)) })
	t.Run("OAuthRefreshReuse", func(t *testing.T) { testOAuthRefreshReuse(t, open(t)) })
	t.Run("OAuthConcurrentRefreshKeepsTheGrant", func(t *testing.T) { testOAuthConcurrentRefresh(t, open(t)) })
	t.Run("OAuthRefreshScopesAndClient", func(t *testing.T) { testOAuthRefreshScopesAndClient(t, open(t)) })
	t.Run("OAuthGrantCap", func(t *testing.T) { testOAuthGrantCap(t, open(t)) })
	t.Run("OAuthGrantLifetimeCapsRotation", func(t *testing.T) { testOAuthFamilyLifetime(t, open(t)) })
	t.Run("OAuthRevocation", func(t *testing.T) { testOAuthRevocation(t, open(t)) })
	t.Run("OAuthOnEventIsAtomic", func(t *testing.T) { testOAuthOnEventAtomic(t, open(t)) })
	t.Run("OAuthPurge", func(t *testing.T) { testOAuthPurge(t, open(t)) })
	t.Run("OAuthSubjectCheckAtRefresh", func(t *testing.T) { testOAuthSubjectCheck(t, open(t)) })
	runOAuthAdversarial(t, open)
}

// OAuthKit is a Kit with token lifetimes set for the code grant: access 1h,
// refresh 24h.
func OAuthKit(t *testing.T, h Harness, tweak func(*symbolon.Config)) Kit {
	return NewKit(t, h, func(c *symbolon.Config) {
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAccess: time.Hour, symbolon.KindRefresh: 24 * time.Hour}
		if tweak != nil {
			tweak(c)
		}
	})
}

// IssueCode issues a code for UserA in OrgA with both scopes.
func (k Kit) IssueCode(t *testing.T, mod func(*symbolon.AuthCodeRequest)) symbolon.AuthCode {
	t.Helper()
	req := symbolon.AuthCodeRequest{
		ClientID: ClientMCP, RedirectURI: RedirectMCP, CodeChallenge: Challenge(Verifier),
		CodeChallengeMethod: symbolon.CodeChallengeMethodS256, Resource: ResourceMCP,
		Scopes: []symbolon.Scope{ScopeRead, ScopeWrite}, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA,
		Actor: UserA, Name: "Example client",
	}
	if mod != nil {
		mod(&req)
	}
	c, err := k.Service.IssueAuthCode(context.Background(), req)
	require.NoError(t, err)
	return c
}

// ExchangeReq is the matching token request for a code.
func ExchangeReq(c symbolon.AuthCode) symbolon.ExchangeRequest {
	return symbolon.ExchangeRequest{Code: c.Code.Reveal(), ClientID: ClientMCP, RedirectURI: RedirectMCP, CodeVerifier: Verifier}
}

func (k Kit) exchange(t *testing.T) symbolon.TokenPair {
	t.Helper()
	pair, err := k.Service.ExchangeAuthCode(context.Background(), ExchangeReq(k.IssueCode(t, nil)))
	require.NoError(t, err)
	return pair
}

func (k Kit) refresh(raw string) (symbolon.TokenPair, error) {
	return k.Service.RefreshTokens(context.Background(), symbolon.RefreshRequest{Token: raw, ClientID: ClientMCP})
}

// verifyAccess verifies an access token as the MCP resource does.
func (k Kit) verifyAccess(raw string) error {
	_, err := k.Service.Verify(context.Background(), raw,
		symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAccess}, Audience: ResourceMCP})
	return err
}

func oauthTx(t *testing.T, st *sqlstore.Store, fn func(ctx context.Context, tx symbolon.OAuthStoreTx) error) error {
	t.Helper()
	return st.Write(context.Background(), func(ctx context.Context, tx symbolon.StoreTx) error {
		otx, ok := tx.(symbolon.OAuthStoreTx)
		require.True(t, ok, "sqlstore transactions implement the OAuth contract")
		return fn(ctx, otx)
	})
}

func testOAuthRoundTrip(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	consumed := Epoch.Add(30 * time.Second)
	refreshed := Epoch.Add(time.Hour)
	code := symbolon.AuthCodeRecord{ //nolint:gosec // G101: synthetic fixture hashes
		ID: "codecodecode", HashAlg: symbolon.HashAlgSHA256, CodeHash: strings.Repeat("ab", 32), ClientID: ClientMCP,
		RedirectURI: RedirectMCP, CodeChallenge: Challenge(Verifier), Resource: ResourceMCP, Scopes: "items:read",
		OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, CreatedBy: UserB, TokenName: "ünïcode client",
		FamilyID: "famfamfamfam", CreatedAt: Epoch, ExpiresAt: Epoch.Add(time.Minute), ConsumedAt: &consumed,
	}
	fam := symbolon.FamilyRecord{
		ID: "famfamfamfam", OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, ClientID: ClientMCP, Resource: ResourceMCP,
		Scopes: "items:read", Name: "ünïcode client", CreatedBy: UserB, CreatedAt: Epoch, ExpiresAt: Epoch.Add(90 * 24 * time.Hour),
		LastRefreshedAt: &refreshed, RefreshCount: 7,
	}
	require.NoError(t, oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		if err := tx.InsertAuthCode(ctx, code); err != nil {
			return err
		}
		return tx.InsertFamily(ctx, fam)
	}))
	got, err := st.GetAuthCode(ctx, code.ID)
	require.NoError(t, err)
	assert.Equal(t, code, got)
	err = oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		f, err := tx.GetFamily(ctx, fam.ID)
		assert.Equal(t, fam, f)
		return err
	})
	require.NoError(t, err)

	require.ErrorIs(t, oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		return tx.InsertAuthCode(ctx, code)
	}), symbolon.ErrDuplicateID, "an insert never overwrites a code")
	require.ErrorIs(t, oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		return tx.InsertFamily(ctx, fam)
	}), symbolon.ErrDuplicateID, "an insert never overwrites a family")
	_, err = st.GetAuthCode(ctx, "nonexistent0")
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	err = oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		_, err := tx.GetFamily(ctx, "nonexistent0")
		return err
	})
	require.ErrorIs(t, err, symbolon.ErrNotFound)

	// The consume guard: a consumed or expired code never consumes again.
	fresh := code
	fresh.ID, fresh.ConsumedAt = "freshfreshfr", nil
	require.NoError(t, oauthTx(t, st, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		if err := tx.InsertAuthCode(ctx, fresh); err != nil {
			return err
		}
		n, err := tx.ConsumeAuthCode(ctx, fresh.ID, Epoch.Add(time.Minute))
		assert.Zero(t, n, "an expired code is not consumed")
		if err != nil {
			return err
		}
		n, err = tx.ConsumeAuthCode(ctx, fresh.ID, Epoch.Add(10*time.Second))
		assert.Equal(t, int64(1), n)
		if err != nil {
			return err
		}
		n, err = tx.ConsumeAuthCode(ctx, fresh.ID, Epoch.Add(11*time.Second))
		assert.Zero(t, n, "a consumed code is not consumed again")
		return err
	}))
}

func testOAuthLifecycle(t *testing.T, h Harness) {
	var events []symbolon.Event
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			events = append(events, e)
			return nil
		}
	})
	ctx := context.Background()
	code := k.IssueCode(t, nil)
	assert.True(t, strings.HasPrefix(code.Code.Reveal(), PrefixCode+"_"))
	assert.Equal(t, k.Clock.Now().Add(symbolon.DefaultAuthCodeLifetime), code.ExpiresAt)

	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err)
	access, refresh := pair.Access.Secret.Reveal(), pair.Refresh.Secret.Reveal()
	assert.True(t, strings.HasPrefix(access, PrefixAccess+"_"))
	assert.True(t, strings.HasPrefix(refresh, PrefixRefresh+"_"))
	assert.Equal(t, k.Clock.Now().Add(time.Hour), pair.Access.Token.ExpiresAt)
	assert.Equal(t, k.Clock.Now().Add(24*time.Hour), pair.Refresh.Token.ExpiresAt)
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, pair.Access.Token.Scopes)
	assert.Equal(t, ResourceMCP, pair.Access.Token.Resource)
	assert.Equal(t, ClientMCP, pair.Access.Token.ClientID)

	// Audience binding both ways.
	p, err := k.Service.Verify(ctx, access, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAccess}, Audience: ResourceMCP})
	require.NoError(t, err)
	assert.Equal(t, UserA, p.SubjectID)
	assert.Equal(t, ClientMCP, p.ClientID)
	_, err = k.Service.Verify(ctx, access, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindPAT, symbolon.KindAccess}})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "an access token never verifies where no audience is named")
	assert.Equal(t, symbolon.OutcomeAudienceRefused, k.Observer.Last())
	_, err = k.Service.Verify(ctx, access, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAccess}, Audience: ResourceMCP + "/"})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "the audience matches exactly")
	pat := k.Issue(t, nil).Secret.Reveal()
	_, err = k.Service.Verify(ctx, pat, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindPAT, symbolon.KindAccess}, Audience: ResourceMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "a PAT never verifies at an audience")
	assert.Equal(t, symbolon.OutcomeAudienceRefused, k.Observer.Last())
	_, err = k.Service.Verify(ctx, refresh, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindRefresh}, Audience: ResourceMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "a refresh token never verifies, whatever the caller accepts")
	assert.Equal(t, symbolon.OutcomeKindRefused, k.Observer.Last())
	_, err = k.Service.Verify(ctx, code.Code.Reveal(), symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAuthCode}})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "a code never verifies")

	grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, pair.GrantID, grants[0].ID)
	assert.Equal(t, "Example client", grants[0].Name)
	assert.Nil(t, grants[0].LastRefreshedAt)

	k.Clock.Advance(10 * time.Minute)
	next, err := k.refresh(refresh)
	require.NoError(t, err)
	assert.Equal(t, pair.GrantID, next.GrantID)
	require.NoError(t, k.verifyAccess(access), "the earlier access token lives until its expiry")
	require.NoError(t, k.verifyAccess(next.Access.Secret.Reveal()))
	grants, err = k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	require.NotNil(t, grants[0].LastRefreshedAt)
	assert.Equal(t, k.Clock.Now(), *grants[0].LastRefreshedAt)
	old, err := k.Store.Get(ctx, bareID(pair.Refresh.Token.ID))
	require.NoError(t, err)
	assert.Equal(t, string(symbolon.ReasonRotated), old.RevokedReason)
	assert.Equal(t, bareID(next.Refresh.Token.ID), old.ReplacedBy)

	require.NoError(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{
		OrgID: OrgA, SubjectID: UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser, Actor: UserA,
	}))
	require.ErrorIs(t, k.verifyAccess(next.Access.Secret.Reveal()), symbolon.ErrInvalid)
	require.ErrorIs(t, k.verifyAccess(access), symbolon.ErrInvalid)
	_, err = k.refresh(next.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	grants, err = k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	assert.Empty(t, grants)
	require.NoError(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{
		OrgID: OrgA, SubjectID: UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser,
	}), "revoking a revoked grant succeeds")
	require.ErrorIs(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{
		OrgID: OrgA, SubjectID: UserB, GrantID: pair.GrantID, Reason: symbolon.ReasonUser,
	}), symbolon.ErrNotFound, "another subject's grant is not found")

	var types []symbolon.EventType
	for _, e := range events {
		types = append(types, e.Type)
	}
	assert.Equal(t, []symbolon.EventType{
		symbolon.EventCodeIssued, symbolon.EventCodeExchanged, symbolon.EventIssued, symbolon.EventRefreshed, symbolon.EventFamilyRevoked,
	}, types)
	assert.Equal(t, int64(3), events[4].Count, "the revocation revoked the live access token, the earlier one and the refresh token")
	assert.Equal(t, UserA, events[4].Actor)
	issued, exchanged, refreshed := events[0], events[1], events[3]
	assert.Equal(t, code.ID, issued.CodeID)
	assert.Equal(t, pair.GrantID, issued.FamilyID, "the code names the grant its exchange creates")
	assert.Empty(t, issued.GrantID, "GrantID is the device grant's field")
	assert.Equal(t, code.ID, exchanged.CodeID)
	assert.Equal(t, pair.GrantID, exchanged.FamilyID)
	assert.Equal(t, pair.Access.Token.ID, exchanged.AccessTokenID)
	assert.Equal(t, pair.Refresh.Token.ID, exchanged.RefreshTokenID)
	assert.Empty(t, exchanged.GrantID)
	assert.Equal(t, pair.Refresh.Token.ID, refreshed.TokenID, "the retired refresh token")
	assert.Equal(t, next.Refresh.Token.ID, refreshed.ReplacedBy)
	assert.Equal(t, next.Refresh.Token.ID, refreshed.RefreshTokenID)
	assert.Equal(t, next.Access.Token.ID, refreshed.AccessTokenID)
}

func bareID(tokenID string) string { return strings.TrimPrefix(tokenID, symbolon.TokenIDPrefix) }

func testOAuthMismatchNeverConsumes(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()
	code := k.IssueCode(t, nil)
	other := "N0tTheR1ghtVer1f1er-N0tTheR1ghtVer1f1er-xyz"
	cases := map[string]func(*symbolon.ExchangeRequest){
		"wrong verifier":      func(r *symbolon.ExchangeRequest) { r.CodeVerifier = other },
		"short verifier":      func(r *symbolon.ExchangeRequest) { r.CodeVerifier = "short" },
		"no verifier":         func(r *symbolon.ExchangeRequest) { r.CodeVerifier = "" },
		"verifier as plain":   func(r *symbolon.ExchangeRequest) { r.CodeVerifier = Challenge(Verifier) },
		"other client":        func(r *symbolon.ExchangeRequest) { r.ClientID = "https://evil.example/c.json" },
		"other redirect":      func(r *symbolon.ExchangeRequest) { r.RedirectURI = "http://127.0.0.1:43124/callback" },
		"other resource":      func(r *symbolon.ExchangeRequest) { r.Resource = "https://evil.example/mcp" },
		"wrong secret":        func(r *symbolon.ExchangeRequest) { r.Code = forgeSibling(r.Code) },
		"not a code":          func(r *symbolon.ExchangeRequest) { r.Code = k.Issue(t, nil).Secret.Reveal() },
		"garbage":             func(r *symbolon.ExchangeRequest) { r.Code = "garbage" },
		"trailing redirect /": func(r *symbolon.ExchangeRequest) { r.RedirectURI = RedirectMCP + "/" },
	}
	for name, mod := range cases {
		req := ExchangeReq(code)
		mod(&req)
		_, err := k.Service.ExchangeAuthCode(ctx, req)
		require.ErrorIs(t, err, symbolon.ErrInvalidGrant, name)
	}
	req := ExchangeReq(code)
	req.Resource = ResourceMCP
	_, err := k.Service.ExchangeAuthCode(ctx, req)
	require.NoError(t, err, "no refused attempt consumed the code; an explicit matching resource is fine")
}

// forgeSibling keeps a token's prefix and id and replaces its secret, with
// a valid checksum, so the store lookup succeeds and the hash comparison
// is what refuses it.
func forgeSibling(raw string) string {
	i := strings.LastIndex(raw, "_")
	prefix, id, secret := raw[:i], raw[i+1:i+1+symbolon.IDLength], strings.Repeat("Q", symbolon.SecretLength)
	return prefix + "_" + id + secret + tokenChecksum(prefix, id, secret)
}

// tokenChecksum is the checksum of docs/tokens.md: CRC32 (IEEE) of
// prefix_id+secret as fixed-width base62.
func tokenChecksum(prefix, id, secret string) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	v := uint64(crc32.ChecksumIEEE([]byte(prefix + "_" + id + secret)))
	out := make([]byte, symbolon.ChecksumLength)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = alphabet[v%uint64(len(alphabet))]
		v /= uint64(len(alphabet))
	}
	return string(out)
}

func testOAuthCodeReplay(t *testing.T, h Harness) {
	var events []symbolon.Event
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			events = append(events, e)
			return nil
		}
	})
	ctx := context.Background()
	code := k.IssueCode(t, nil)
	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err)

	// A replay without the verifier (a code seen in a log) burns nothing.
	bad := ExchangeReq(code)
	bad.CodeVerifier = strings.Repeat("v", 43)
	_, err = k.Service.ExchangeAuthCode(ctx, bad)
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	require.NoError(t, k.verifyAccess(pair.Access.Secret.Reveal()), "a mismatched replay revokes nothing")

	// A full replay is a stolen code and verifier: the grant ends.
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	require.ErrorIs(t, k.verifyAccess(pair.Access.Secret.Reveal()), symbolon.ErrInvalid)
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	tok, err := k.Store.Get(ctx, bareID(pair.Refresh.Token.ID))
	require.NoError(t, err)
	assert.Equal(t, string(symbolon.ReasonReplayed), tok.RevokedReason)
	last := events[len(events)-1]
	assert.Equal(t, symbolon.EventFamilyRevoked, last.Type)
	assert.Equal(t, symbolon.ReasonReplayed, last.Reason)
	assert.Empty(t, last.Actor, "nobody chose a replay revocation")
	assert.Equal(t, UserA, last.SubjectID)

	// A third replay finds the grant ended and reports nothing more.
	before := len(events)
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	assert.Len(t, events, before)
}

func testOAuthExpiredCode(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	code := k.IssueCode(t, nil)
	k.Clock.Advance(symbolon.DefaultAuthCodeLifetime)
	_, err := k.Service.ExchangeAuthCode(context.Background(), ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
}

// testOAuthConcurrentExchange: of concurrent redemptions of one code
// exactly one gets tokens; every other one is a replay, so the grant ends
// (RFC 9700: a code used twice may have been stolen).
func testOAuthConcurrentExchange(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	code := k.IssueCode(t, nil)
	const n = 6
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		won     []symbolon.TokenPair
		refused int
	)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pair, err := k.Service.ExchangeAuthCode(context.Background(), ExchangeReq(code))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won = append(won, pair)
			case errors.Is(err, symbolon.ErrInvalidGrant):
				refused++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	require.Len(t, won, 1, "exactly one exchange mints tokens")
	assert.Equal(t, n-1, refused)
	require.ErrorIs(t, k.verifyAccess(won[0].Access.Secret.Reveal()), symbolon.ErrInvalid, "the replays ended the grant")
}

func testOAuthRefreshReuse(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	pair := k.exchange(t)
	r1 := pair.Refresh.Secret.Reveal()
	p2, err := k.refresh(r1)
	require.NoError(t, err)

	// Within the leeway: refused, nothing else happens.
	k.Clock.Advance(symbolon.DefaultRefreshReuseLeeway / 2)
	_, err = k.refresh(r1)
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	p3, err := k.refresh(p2.Refresh.Secret.Reveal())
	require.NoError(t, err, "the grant survived a quick retry")

	// After it: a reuse, the whole grant ends, later tokens included.
	k.Clock.Advance(symbolon.DefaultRefreshReuseLeeway)
	_, err = k.refresh(r1)
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.refresh(p3.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	require.ErrorIs(t, k.verifyAccess(p3.Access.Secret.Reveal()), symbolon.ErrInvalid)
	grants, err := k.Service.ListGrants(context.Background(), OrgA, UserA)
	require.NoError(t, err)
	assert.Empty(t, grants)
}

// testOAuthConcurrentRefresh: of concurrent refreshes of one token exactly
// one rotates; the others land inside the leeway and leave the grant
// alone.
func testOAuthConcurrentRefresh(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	pair := k.exchange(t)
	const n = 6
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		won     []symbolon.TokenPair
		refused int
	)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := k.refresh(pair.Refresh.Secret.Reveal())
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won = append(won, p)
			case errors.Is(err, symbolon.ErrInvalidGrant):
				refused++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	require.Len(t, won, 1, "exactly one refresh rotates")
	assert.Equal(t, n-1, refused)
	require.NoError(t, k.verifyAccess(won[0].Access.Secret.Reveal()))
	_, err := k.refresh(won[0].Refresh.Secret.Reveal())
	require.NoError(t, err, "the grant survived the race")
}

func testOAuthRefreshScopesAndClient(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()
	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(k.IssueCode(t, func(r *symbolon.AuthCodeRequest) {
		r.Scopes = []symbolon.Scope{ScopeRead}
	})))
	require.NoError(t, err)
	raw := pair.Refresh.Secret.Reveal()

	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: raw, ClientID: ClientMCP, Scopes: []symbolon.Scope{ScopeWrite}})
	require.ErrorIs(t, err, symbolon.ErrInvalidScope, "no escalation on refresh")
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: raw, ClientID: "https://evil.example/c.json"})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "another client cannot refresh")
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: raw, ClientID: ClientMCP, Resource: "https://evil.example/mcp"})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "another audience cannot be asked for")
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: forgeSibling(raw), ClientID: ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Access.Secret.Reveal(), ClientID: ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "an access token is not a refresh token")

	next, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: raw, ClientID: ClientMCP, Resource: ResourceMCP, Scopes: []symbolon.Scope{ScopeRead}})
	require.NoError(t, err, "none of the refused attempts rotated or revoked anything")
	assert.Equal(t, symbolon.Scopes{ScopeRead}, next.Access.Token.Scopes)

	// Narrowing applies to the access token only (RFC 6749 §6): the new
	// refresh token keeps the presented one's scopes, so a later refresh
	// may ask for the rest again.
	wide, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(k.IssueCode(t, nil)))
	require.NoError(t, err)
	narrow, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: wide.Refresh.Secret.Reveal(), ClientID: ClientMCP, Scopes: []symbolon.Scope{ScopeRead}})
	require.NoError(t, err)
	assert.Equal(t, symbolon.Scopes{ScopeRead}, narrow.Access.Token.Scopes)
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, narrow.Refresh.Token.Scopes)
	again, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: narrow.Refresh.Secret.Reveal(), ClientID: ClientMCP, Scopes: []symbolon.Scope{ScopeWrite}})
	require.NoError(t, err)
	assert.Equal(t, symbolon.Scopes{ScopeWrite}, again.Access.Token.Scopes)

	// A refused refresh writes nothing: not even the grant's last refresh.
	fresh, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(k.IssueCode(t, func(r *symbolon.AuthCodeRequest) {
		r.Scopes = []symbolon.Scope{ScopeRead}
	})))
	require.NoError(t, err)
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: fresh.Refresh.Secret.Reveal(), ClientID: ClientMCP, Scopes: []symbolon.Scope{ScopeWrite}})
	require.ErrorIs(t, err, symbolon.ErrInvalidScope)
	grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	for _, g := range grants {
		if g.ID == fresh.GrantID {
			assert.Nil(t, g.LastRefreshedAt, "the refused refresh touched nothing")
		}
	}
}

func testOAuthGrantCap(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.MaxFamiliesPerSubject = 2 })
	ctx := context.Background()
	first := k.exchange(t)
	k.exchange(t)
	code := k.IssueCode(t, nil)
	_, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrTooManyGrants)
	require.NoError(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: first.GrantID, Reason: symbolon.ReasonUser}))
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err, "the refused exchange did not consume the code")
}

func testOAuthFamilyLifetime(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.FamilyLifetime = 30 * time.Hour })
	pair := k.exchange(t)
	familyEnd := k.Clock.Now().Add(30 * time.Hour)
	raw := pair.Refresh.Secret.Reveal()
	for range 3 {
		k.Clock.Advance(9 * time.Hour)
		next, err := k.refresh(raw)
		require.NoError(t, err)
		assert.False(t, next.Refresh.Token.ExpiresAt.After(familyEnd), "rotation never extends the grant")
		assert.False(t, next.Access.Token.ExpiresAt.After(familyEnd))
		raw = next.Refresh.Secret.Reveal()
	}
	k.Clock.Advance(3 * time.Hour) // 30 h: the grant's end
	_, err := k.refresh(raw)
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "the grant ended at its absolute expiry")
}

func testOAuthRevocation(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()

	// RFC 7009 with an access token: only that token.
	a := k.exchange(t)
	require.NoError(t, k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: a.Access.Secret.Reveal(), ClientID: "https://evil.example/c.json"}))
	require.NoError(t, k.verifyAccess(a.Access.Secret.Reveal()), "another client's revocation is ignored")
	require.NoError(t, k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: a.Access.Secret.Reveal(), ClientID: ClientMCP}))
	require.ErrorIs(t, k.verifyAccess(a.Access.Secret.Reveal()), symbolon.ErrInvalid)
	require.NoError(t, k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: a.Access.Secret.Reveal(), ClientID: ClientMCP}),
		"revoking a revoked token succeeds")
	_, err := k.refresh(a.Refresh.Secret.Reveal())
	require.NoError(t, err, "revoking the access token keeps the grant")

	// RFC 7009 with a refresh token: the grant.
	b := k.exchange(t)
	require.NoError(t, k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: b.Refresh.Secret.Reveal(), ClientID: ClientMCP}))
	require.ErrorIs(t, k.verifyAccess(b.Access.Secret.Reveal()), symbolon.ErrInvalid)
	for _, junk := range []string{"", "junk", forgeSibling(b.Refresh.Secret.Reveal()), k.Issue(t, nil).Secret.Reveal()} {
		require.NoError(t, k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: junk, ClientID: ClientMCP}),
			"unknown tokens are ignored")
	}

	// The host's Revoke of any family token ends the grant; Rotate refuses.
	c := k.exchange(t)
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: OrgA, SubjectID: UserA, TokenID: c.Access.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	var re *symbolon.RequestError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, "Kind", re.Field)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, SubjectID: UserA, TokenID: c.Access.Token.ID, Reason: symbolon.ReasonUser}))
	_, err = k.refresh(c.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)

	// RevokeAll (offboarding) ends every grant.
	d := k.exchange(t)
	_, err = k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
	require.NoError(t, err)
	_, err = k.refresh(d.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	assert.Empty(t, grants)
}

func testOAuthOnEventAtomic(t *testing.T, h Harness) {
	fail := symbolon.EventType("")
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			if e.Type == fail {
				return errors.New("audit down")
			}
			return nil
		}
	})
	ctx := context.Background()
	code := k.IssueCode(t, nil)
	fail = symbolon.EventCodeExchanged
	_, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.Error(t, err)
	fail = symbolon.EventRefreshed
	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err, "the rolled-back exchange did not consume the code")
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.Error(t, err)
	fail = ""
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.NoError(t, err, "the rolled-back refresh did not rotate")
}

func testOAuthPurge(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.FamilyLifetime = 2 * time.Hour })
	ctx := context.Background()
	old := k.exchange(t)
	stale := k.IssueCode(t, nil)
	k.Clock.Advance(3 * time.Hour)
	live := k.exchange(t)

	n, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 100)
	require.NoError(t, err)
	assert.Equal(t, symbolon.OAuthPurged{Codes: 2, Grants: 1}, n,
		"the expired grant, its consumed code (the grant is gone) and the unconsumed expired code")
	_, err = k.Store.Get(ctx, bareID(old.Refresh.Token.ID))
	require.ErrorIs(t, err, symbolon.ErrNotFound, "the expired grant's tokens went with it")
	_, err = k.Store.GetAuthCode(ctx, strings.TrimPrefix(stale.ID, symbolon.AuthCodeIDPrefix))
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	require.NoError(t, k.verifyAccess(live.Access.Secret.Reveal()), "a live grant is kept")
	_, err = k.refresh(old.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	n, err = k.Service.PurgeOAuth(ctx, k.Clock.Now(), 100)
	require.NoError(t, err)
	assert.Equal(t, symbolon.OAuthPurged{}, n, "nothing left to purge")
}

func testOAuthSubjectCheck(t *testing.T, h Harness) {
	var verdict error
	var seen []symbolon.Principal
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.CheckSubject = func(_ context.Context, p symbolon.Principal) error {
			seen = append(seen, p)
			return verdict
		}
	})
	ctx := context.Background()
	code := k.IssueCode(t, nil)

	verdict = errors.New("user disabled")
	_, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a subject disabled after consenting cannot start the grant")
	require.NotEmpty(t, seen)
	assert.Equal(t, symbolon.KindAuthCode, seen[len(seen)-1].Kind)
	assert.Equal(t, UserA, seen[len(seen)-1].SubjectID)
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, seen[len(seen)-1].Scopes)
	verdict = fmt.Errorf("directory down: %w", symbolon.ErrUnavailable)
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "an outage is not a refusal")

	verdict = nil
	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err, "the refused exchanges did not consume the code")

	verdict = errors.New("user disabled")
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a disabled subject cannot refresh")
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, seen[len(seen)-1].Scopes, "the refresh principal carries its scopes")
	assert.Equal(t, symbolon.KindRefresh, seen[len(seen)-1].Kind)
	verdict = fmt.Errorf("directory down: %w", symbolon.ErrUnavailable)
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	verdict = nil
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.NoError(t, err, "the refused refreshes changed nothing")
}
