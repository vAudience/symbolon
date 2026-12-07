// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
)

// raceDeadline bounds the race tests: a deadlock surfaces as a timeout or,
// on PostgreSQL, as a detected deadlock (ErrUnavailable), never as a hang.
const raceDeadline = 30 * time.Second

func runOAuthAdversarial(t *testing.T, open func(t *testing.T) Harness) {
	t.Run("OAuthHostRevokeOfARotatedTokenEndsTheGrant", func(t *testing.T) { testOAuthHostRevokeRotated(t, open(t)) })
	t.Run("OAuthOffboardingStopsPendingCodes", func(t *testing.T) { testOAuthOffboardingCodes(t, open(t)) })
	t.Run("OAuthRevocationRacesRefresh", func(t *testing.T) { testOAuthRevocationRacesRefresh(t, open) })
	t.Run("OAuthPurgeKeepsWhatCanStillBeReplayed", func(t *testing.T) { testOAuthPurgeKeeps(t, open(t)) })
	t.Run("OAuthUnknownCode", func(t *testing.T) { testOAuthUnknownCode(t, open(t)) })
	t.Run("OAuthRevokedGrantRefusesItsLiveToken", func(t *testing.T) { testOAuthRevokedFamilyLiveToken(t, open(t)) })
	t.Run("OAuthScopesShrunkByConfig", func(t *testing.T) { testOAuthScopesShrunk(t, open(t)) })
	t.Run("OAuthListGrantsIsBounded", func(t *testing.T) { testOAuthListGrantsBounded(t, open(t)) })
	t.Run("OAuthCanceledContext", func(t *testing.T) { testOAuthCanceled(t, open(t)) })
	t.Run("OAuthCorruptRowsAreAnOutage", func(t *testing.T) { testOAuthCorruptRows(t, open(t)) })
	t.Run("OAuthExchangeRacesOffboarding", func(t *testing.T) { testOAuthExchangeRacesOffboarding(t, open(t)) })
	t.Run("OAuthPurgeRacesRevocation", func(t *testing.T) { testOAuthPurgeRacesRevocation(t, open(t)) })
	t.Run("OAuthRefreshPrunesDeadRows", func(t *testing.T) { testOAuthPrune(t, open(t)) })
	t.Run("OAuthExpiredGrantIsLeftToThePurge", func(t *testing.T) { testOAuthExpiredGrantRevoke(t, open(t)) })
	t.Run("OAuthRotationCap", func(t *testing.T) { testOAuthRotationCap(t, open(t)) })
	t.Run("OAuthPurgeMargins", func(t *testing.T) { testOAuthPurgeMargins(t, open(t)) })
	t.Run("OAuthHostRevokeActor", func(t *testing.T) { testOAuthHostRevokeActor(t, open(t)) })
	t.Run("OAuthDefaultLifetimes", func(t *testing.T) { testOAuthDefaultLifetimes(t, open(t)) })
}

func recordingKit(t *testing.T, h Harness) (Kit, *[]symbolon.Event) {
	var (
		mu     sync.Mutex
		events []symbolon.Event
	)
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, e)
			return nil
		}
	})
	return k, &events
}

// testOAuthHostRevokeRotated: a host that knows only an old token id (a
// rotated refresh token, from its audit log) can still end the grant.
func testOAuthHostRevokeRotated(t *testing.T, h Harness) {
	k, events := recordingKit(t, h)
	ctx := context.Background()
	pair := k.exchange(t)
	next, err := k.refresh(pair.Refresh.Secret.Reveal())
	require.NoError(t, err)

	revoke := symbolon.RevokeRequest{OrgID: OrgA, SubjectID: UserA, TokenID: pair.Refresh.Token.ID, Reason: symbolon.ReasonAdmin, Actor: UserB}
	require.NoError(t, k.Service.Revoke(ctx, revoke))
	_, err = k.refresh(next.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "the current refresh token died with its grant")
	require.ErrorIs(t, k.verifyAccess(next.Access.Secret.Reveal()), symbolon.ErrInvalid)
	last := (*events)[len(*events)-1]
	assert.Equal(t, symbolon.EventRevoked, last.Type)
	assert.Equal(t, pair.GrantID, last.FamilyID)
	assert.Equal(t, ClientMCP, last.ClientID)
	assert.Equal(t, symbolon.EventFamilyRevoked, (*events)[len(*events)-2].Type)
	assert.Equal(t, UserB, (*events)[len(*events)-2].Actor)

	before := len(*events)
	require.NoError(t, k.Service.Revoke(ctx, revoke), "revoking again succeeds")
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{
		OrgID: OrgA, SubjectID: UserA, TokenID: next.Access.Token.ID, Reason: symbolon.ReasonAdmin,
	}))
	assert.Len(t, *events, before, "an ended grant reports nothing more")
	require.ErrorIs(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{
		OrgID: OrgA, SubjectID: UserB, TokenID: next.Access.Token.ID, Reason: symbolon.ReasonAdmin,
	}), symbolon.ErrNotFound, "another subject's grant token is not found")
}

func testOAuthOffboardingCodes(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()
	pending := k.IssueCode(t, nil)
	other := k.IssueCode(t, func(r *symbolon.AuthCodeRequest) { r.SubjectID, r.Actor = UserB, UserB })
	_, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
	require.NoError(t, err)
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(pending))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a code issued before the offboarding cannot start a grant after it")
	grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	assert.Empty(t, grants)
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(other))
	require.NoError(t, err, "another subject's code is untouched")
}

// testOAuthRevocationRacesRefresh races a refresh chain against each way a
// grant ends. Whatever the interleaving, nothing deadlocks (PostgreSQL
// would report it as ErrUnavailable) and no token minted by the chain
// outlives the revocation.
func testOAuthRevocationRacesRefresh(t *testing.T, open func(t *testing.T) Harness) {
	ways := map[string]func(ctx context.Context, k Kit, pair symbolon.TokenPair) error{
		"subject": func(ctx context.Context, k Kit, pair symbolon.TokenPair) error {
			return k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser})
		},
		"client": func(ctx context.Context, k Kit, pair symbolon.TokenPair) error {
			return k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: ClientMCP})
		},
		"host": func(ctx context.Context, k Kit, pair symbolon.TokenPair) error {
			return k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, TokenID: pair.Access.Token.ID, Reason: symbolon.ReasonAdmin})
		},
		"offboarding": func(ctx context.Context, k Kit, _ symbolon.TokenPair) error {
			_, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
			return err
		},
	}
	for name, revoke := range ways {
		t.Run(name, func(t *testing.T) {
			k := OAuthKit(t, open(t), nil)
			ctx, cancel := context.WithTimeout(context.Background(), raceDeadline)
			defer cancel()
			for range 8 {
				pair := k.exchange(t)
				var (
					wg     sync.WaitGroup
					minted []symbolon.TokenPair
				)
				wg.Add(2)
				go func() {
					defer wg.Done()
					cur := pair.Refresh.Secret.Reveal()
					for range 25 {
						p, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: cur, ClientID: ClientMCP})
						if err != nil {
							if !errors.Is(err, symbolon.ErrInvalidGrant) {
								t.Errorf("refresh: %v", err)
							}
							return
						}
						minted = append(minted, p)
						cur = p.Refresh.Secret.Reveal()
					}
				}()
				go func() {
					defer wg.Done()
					if err := revoke(ctx, k, pair); err != nil {
						t.Errorf("revoke: %v", err)
					}
				}()
				wg.Wait()
				require.NoError(t, ctx.Err(), "no deadlock")
				for _, p := range append(minted, pair) {
					require.ErrorIs(t, k.verifyAccess(p.Access.Secret.Reveal()), symbolon.ErrInvalid, "no token outlives the revocation")
					_, err := k.refresh(p.Refresh.Secret.Reveal())
					require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
				}
				grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
				require.NoError(t, err)
				require.Empty(t, grants)
			}
		})
	}
}

func testOAuthPurgeKeeps(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.FamilyLifetime = 2 * time.Hour })
	ctx := context.Background()
	codeA := k.IssueCode(t, nil)
	a, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(codeA))
	require.NoError(t, err)
	b := k.exchange(t)
	require.NoError(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: b.GrantID, Reason: symbolon.ReasonUser}))
	k.Clock.Advance(2 * symbolon.DefaultAuthCodeLifetime)
	live := k.IssueCode(t, nil)

	n, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 100)
	require.NoError(t, err)
	assert.Equal(t, symbolon.OAuthPurged{}, n, "consumed codes of live grants, a revoked unexpired grant and a live code all stay")
	_, err = k.Store.Get(ctx, bareID(b.Refresh.Token.ID))
	require.NoError(t, err, "a revoked grant keeps its tokens until it expires: reuse stays detectable")
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(codeA))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	require.ErrorIs(t, k.verifyAccess(a.Access.Secret.Reveal()), symbolon.ErrInvalid, "the kept code still detected its replay")
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(live))
	require.NoError(t, err, "the live code was kept")

	// Batches: three grants expire; limit 1 takes them one at a time.
	k.Clock.Advance(3 * time.Hour)
	var total symbolon.OAuthPurged
	for range 10 {
		n, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 1)
		require.NoError(t, err)
		if n == (symbolon.OAuthPurged{}) {
			break
		}
		assert.LessOrEqual(t, n.Grants, int64(1))
		assert.LessOrEqual(t, n.Codes, int64(1))
		total.Codes += n.Codes
		total.Grants += n.Grants
	}
	assert.Equal(t, symbolon.OAuthPurged{Codes: 3, Grants: 3}, total)

	for _, bad := range []int{0, -1, symbolon.MaxPurgeBatch + 1} {
		_, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), bad)
		var re *symbolon.RequestError
		require.ErrorAs(t, err, &re, "limit %d", bad)
	}
}

func testOAuthUnknownCode(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	code := k.IssueCode(t, nil)
	raw := code.Code.Reveal()
	i := strings.LastIndex(raw, "_")
	prefix, id, secret := raw[:i], strings.Repeat("Z", symbolon.IDLength), strings.Repeat("Q", symbolon.SecretLength)
	unknown := prefix + "_" + id + secret + tokenChecksum(prefix, id, secret)
	req := ExchangeReq(code)
	req.Code = unknown
	_, err := k.Service.ExchangeAuthCode(context.Background(), req)
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.Service.ExchangeAuthCode(context.Background(), ExchangeReq(code))
	require.NoError(t, err)
}

// testOAuthRevokedFamilyLiveToken: the family row decides, not only the
// token row. RevokeFamilies marks grants only (RevokeAll revokes the
// tokens after it); a refresh between the two still fails.
func testOAuthRevokedFamilyLiveToken(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	pair := k.exchange(t)
	require.NoError(t, oauthTx(t, k.Store, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		_, err := tx.RevokeFamilies(ctx, OrgA, UserA, k.Clock.Now(), symbolon.ReasonAdmin)
		return err
	}))
	tok, err := k.Store.Get(context.Background(), bareID(pair.Refresh.Token.ID))
	require.NoError(t, err)
	require.Nil(t, tok.RevokedAt, "precondition: the token row is live")
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
}

func testOAuthScopesShrunk(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	narrow := OAuthKit(t, h, func(c *symbolon.Config) { c.Scopes = []symbolon.Scope{ScopeWrite} })
	ctx := context.Background()
	readOnly := func(r *symbolon.AuthCodeRequest) { r.Scopes = []symbolon.Scope{ScopeRead} }

	code := k.IssueCode(t, readOnly)
	_, err := narrow.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a code whose every scope is no longer granted mints nothing")
	pair, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code))
	require.NoError(t, err, "the refused exchange rolled back")

	_, err = narrow.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.NoError(t, err, "the refused refresh rotated nothing")
}

func testOAuthListGrantsBounded(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	require.NoError(t, oauthTx(t, k.Store, func(ctx context.Context, tx symbolon.OAuthStoreTx) error {
		for i := range symbolon.MaxFamiliesPerSubjectLimit + 5 {
			if err := tx.InsertFamily(ctx, symbolon.FamilyRecord{
				ID: fmt.Sprintf("f%011d", i), OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, ClientID: ClientMCP,
				Resource: ResourceMCP, Scopes: string(ScopeRead), Name: "n", CreatedBy: UserA,
				CreatedAt: k.Clock.Now(), ExpiresAt: k.Clock.Now().Add(time.Hour),
			}); err != nil {
				return err
			}
		}
		return nil
	}))
	grants, err := k.Service.ListGrants(context.Background(), OrgA, UserA)
	require.NoError(t, err)
	assert.Len(t, grants, symbolon.MaxFamiliesPerSubjectLimit)
}

func testOAuthCanceled(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	code := k.IssueCode(t, nil)
	pair := k.exchange(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := map[string]func() error{
		"IssueAuthCode": func() error {
			_, err := k.Service.IssueAuthCode(ctx, symbolon.AuthCodeRequest{
				ClientID: ClientMCP, RedirectURI: RedirectMCP, CodeChallenge: Challenge(Verifier),
				CodeChallengeMethod: symbolon.CodeChallengeMethodS256, Resource: ResourceMCP,
				Scopes: []symbolon.Scope{ScopeRead}, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, Name: "n",
			})
			return err
		},
		"ExchangeAuthCode": func() error { _, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(code)); return err },
		"RefreshTokens": func() error {
			_, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: ClientMCP})
			return err
		},
		"RevokeOAuthToken": func() error {
			return k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: ClientMCP})
		},
		"ListGrants": func() error { _, err := k.Service.ListGrants(ctx, OrgA, UserA); return err },
		"RevokeGrant": func() error {
			return k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser})
		},
		"PurgeOAuth": func() error { _, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 10); return err },
	}
	for name, call := range calls {
		require.ErrorIs(t, call(), context.Canceled, name)
	}
	_, err := k.Service.ExchangeAuthCode(context.Background(), ExchangeReq(code))
	require.NoError(t, err, "the canceled calls changed nothing")
	require.NoError(t, k.verifyAccess(pair.Access.Secret.Reveal()))
}

// testOAuthCorruptRowsAreAnOutage: a row the library cannot read is
// ErrUnavailable, never a refusal that looks like the client's fault and
// never a grant.
func testOAuthCorruptRows(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := h.Writer.ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	codeID := func(c symbolon.AuthCode) string { return strings.TrimPrefix(c.ID, symbolon.AuthCodeIDPrefix) }

	badHash := k.IssueCode(t, nil)
	exec(`UPDATE symbolon_auth_codes SET code_hash = $1 WHERE id = $2`, "zz", codeID(badHash))
	_, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(badHash))
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "corrupt code hash")

	badScopes := k.IssueCode(t, nil)
	exec(`UPDATE symbolon_auth_codes SET scopes = $1 WHERE id = $2`, "!! not scopes", codeID(badScopes))
	_, err = k.Service.ExchangeAuthCode(ctx, ExchangeReq(badScopes))
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "corrupt code scopes")

	p1 := k.exchange(t)
	exec(`UPDATE symbolon_tokens SET prefix = $1 WHERE id = $2`, "zz", bareID(p1.Refresh.Token.ID))
	_, err = k.refresh(p1.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "corrupt token prefix")

	p2 := k.exchange(t)
	exec(`UPDATE symbolon_tokens SET kind = $1 WHERE id = $2`, string(symbolon.KindPAT), bareID(p2.Refresh.Token.ID))
	_, err = k.refresh(p2.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "corrupt token kind")

	p3 := k.exchange(t)
	exec(`UPDATE symbolon_tokens SET scopes = $1 WHERE id = $2`, "!! not scopes", bareID(p3.Refresh.Token.ID))
	_, err = k.refresh(p3.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "corrupt token scopes")

	p4 := k.exchange(t)
	exec(`UPDATE symbolon_tokens SET hash_alg = $1 WHERE id = $2`, 99, bareID(p4.Refresh.Token.ID))
	err = k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: p4.Refresh.Secret.Reveal(), ClientID: ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "a corrupt row is an outage for revocation too")
}

// testOAuthExchangeRacesOffboarding: exchanges racing RevokeAll never
// leave a live grant behind (RevokeAll invalidates codes before it reads
// the families, so an exchange holding its code finishes first).
func testOAuthExchangeRacesOffboarding(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx, cancel := context.WithTimeout(context.Background(), raceDeadline)
	defer cancel()
	for range 6 {
		codes := make([]symbolon.AuthCode, 4)
		for i := range codes {
			codes[i] = k.IssueCode(t, nil)
		}
		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			minted []symbolon.TokenPair
		)
		for _, c := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p, err := k.Service.ExchangeAuthCode(ctx, ExchangeReq(c))
				if err != nil {
					if !errors.Is(err, symbolon.ErrInvalidGrant) {
						t.Errorf("exchange: %v", err)
					}
					return
				}
				mu.Lock()
				minted = append(minted, p)
				mu.Unlock()
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded}); err != nil {
				t.Errorf("revoke all: %v", err)
			}
		}()
		wg.Wait()
		require.NoError(t, ctx.Err(), "no deadlock")
		for _, p := range minted {
			require.ErrorIs(t, k.verifyAccess(p.Access.Secret.Reveal()), symbolon.ErrInvalid)
		}
		grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
		require.NoError(t, err)
		require.Empty(t, grants, "no ghost grant")
	}
}

// testOAuthPurgeRacesRevocation: the purge and the revocations share no
// row (revocations skip expired grants and codes past
// codeInvalidateSlack; the purge waits PurgeMinAge), so running them at
// once never deadlocks. Each round holds several codes per subject at
// every age: long expired (the purge's), just expired (RevokeAll's) and
// live, plus expired grants.
func testOAuthPurgeRacesRevocation(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.FamilyLifetime = time.Hour })
	ctx, cancel := context.WithTimeout(context.Background(), raceDeadline)
	defer cancel()
	for range 6 {
		var pairs []symbolon.TokenPair
		for range 4 {
			pairs = append(pairs, k.exchange(t))
		}
		for range 4 {
			k.IssueCode(t, nil) // long expired by the race
		}
		k.Clock.Advance(2 * time.Hour)
		for range 4 {
			k.IssueCode(t, nil) // expired a few seconds before the race
		}
		k.Clock.Advance(symbolon.DefaultAuthCodeLifetime + 10*time.Second)
		for range 4 {
			k.IssueCode(t, nil) // live
		}
		var wg sync.WaitGroup
		// A revocation that finds its grant already purged is ErrNotFound:
		// a fine outcome; anything else (a deadlock is ErrUnavailable) not.
		run := func(name string, fn func() error) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := fn(); err != nil && !errors.Is(err, symbolon.ErrNotFound) {
					t.Errorf("%s: %v", name, err)
				}
			}()
		}
		run("purge", func() error { _, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 100); return err })
		run("revoke all", func() error {
			_, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
			return err
		})
		for _, p := range pairs {
			run("revoke grant", func() error {
				return k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: p.GrantID, Reason: symbolon.ReasonUser})
			})
			run("revoke token", func() error {
				return k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, TokenID: p.Access.Token.ID, Reason: symbolon.ReasonAdmin})
			})
		}
		wg.Wait()
		require.NoError(t, ctx.Err(), "no deadlock")
	}
}

func testOAuthPrune(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil) // access 1 h, refresh 24 h
	ctx := context.Background()
	other := k.exchange(t)
	p0 := k.exchange(t)
	gone := func(id, why string) {
		t.Helper()
		_, err := k.Store.Get(ctx, bareID(id))
		require.ErrorIs(t, err, symbolon.ErrNotFound, why)
	}
	kept := func(id, why string) {
		t.Helper()
		_, err := k.Store.Get(ctx, bareID(id))
		require.NoError(t, err, why)
	}

	k.Clock.Advance(2 * time.Hour)
	p1, err := k.refresh(p0.Refresh.Secret.Reveal())
	require.NoError(t, err)
	gone(p0.Access.Token.ID, "an expired access token is pruned")
	kept(p0.Refresh.Token.ID, "a rotated refresh token is kept while it could be reused")

	k.Clock.Advance(23 * time.Hour)
	p2, err := k.refresh(p1.Refresh.Secret.Reveal())
	require.NoError(t, err)
	gone(p1.Access.Token.ID, "an expired access token is pruned")
	kept(p0.Refresh.Token.ID, "a rotated refresh token past its own expiry stays: a reuse is still detected")
	kept(p1.Refresh.Token.ID, "the just-rotated refresh token stays")
	kept(other.Access.Token.ID, "another grant's rows are untouched")
	_, err = k.refresh(p0.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.Service.Verify(ctx, p2.Access.Secret.Reveal(), accessOnly)
	require.ErrorIs(t, err, symbolon.ErrInvalid, "reusing a long-rotated refresh token still ends the grant")
}

var accessOnly = symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAccess}, Audience: ResourceMCP}

// testOAuthRotationCap: a grant rotates at most MaxRefreshesPerFamily
// times; the refusal writes nothing and leaves the last pair working.
func testOAuthRotationCap(t *testing.T, h Harness) {
	var events atomic.Int64
	k := OAuthKit(t, h, func(c *symbolon.Config) {
		c.OAuth.MaxRefreshesPerFamily = 2
		c.OnEvent = func(context.Context, symbolon.Executor, symbolon.Event) error { events.Add(1); return nil }
	})
	ctx := context.Background()
	first := k.exchange(t)
	pair := first
	for range 2 {
		next, err := k.refresh(pair.Refresh.Secret.Reveal())
		require.NoError(t, err)
		pair = next
	}
	grants, err := k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	lastRefresh := *grants[0].LastRefreshedAt
	before := events.Load()

	k.Clock.Advance(time.Minute)
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "the third rotation is refused")
	assert.Equal(t, before, events.Load(), "a refused rotation emits nothing")
	_, err = k.Service.Verify(ctx, pair.Access.Secret.Reveal(), accessOnly)
	require.NoError(t, err, "a refused rotation does not end the grant")
	got, err := k.Store.Get(ctx, bareID(pair.Refresh.Token.ID))
	require.NoError(t, err)
	assert.Nil(t, got.RevokedAt, "the refused refresh token was not retired")
	grants, err = k.Service.ListGrants(ctx, OrgA, UserA)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, 2, grants[0].RefreshCount)
	assert.Equal(t, lastRefresh, *grants[0].LastRefreshedAt, "a refused rotation writes nothing")

	// A reuse is still a reuse at the cap: it ends the grant.
	_, err = k.refresh(first.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.Service.Verify(ctx, pair.Access.Secret.Reveal(), accessOnly)
	require.ErrorIs(t, err, symbolon.ErrInvalid, "reuse at the cap revokes the grant")
}

// testOAuthHostRevokeActor: a host Revoke of a grant token without an
// Actor reports the request's subject as the actor.
func testOAuthHostRevokeActor(t *testing.T, h Harness) {
	k, events := recordingKit(t, h)
	ctx := context.Background()
	pair := k.exchange(t)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, SubjectID: UserA, TokenID: pair.Refresh.Token.ID, Reason: symbolon.ReasonUser}))
	var fam symbolon.Event
	for _, e := range *events {
		if e.Type == symbolon.EventFamilyRevoked {
			fam = e
		}
	}
	assert.Equal(t, UserA, fam.Actor)
}

func testOAuthExpiredGrantRevoke(t *testing.T, h Harness) {
	k, events := recordingKit(t, h)
	ctx := context.Background()
	pair := k.exchange(t)
	k.Clock.Advance(symbolon.DefaultFamilyLifetime)
	before := len(*events)
	n0, err := k.Service.PurgeOAuth(ctx, k.Clock.Now().Add(time.Hour), 10)
	require.NoError(t, err)
	assert.Zero(t, n0.Grants, "a grant expired less than PurgeMinAge ago is kept, whatever before says")
	require.NoError(t, k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: OrgA, SubjectID: UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser}))
	assert.Len(t, *events, before, "an expired grant is not revoked again: it ended, and the purge owns it")
	k.Clock.Advance(symbolon.PurgeMinAge + time.Second) // the purge deletes what expired strictly before
	n, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 10)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n.Grants)
}

// testOAuthPurgeMargins pins the bounds that keep purge and revocations
// on disjoint rows: a code 45 s past its expiry is neither invalidated by
// RevokeAll (30 s slack) nor purged (PurgeMinAge); a grant 30 s past its
// expiry is neither revoked nor purged.
func testOAuthPurgeMargins(t *testing.T, h Harness) {
	k := OAuthKit(t, h, func(c *symbolon.Config) { c.OAuth.FamilyLifetime = time.Hour })
	ctx := context.Background()
	pair := k.exchange(t)
	k.Clock.Advance(time.Hour - symbolon.DefaultAuthCodeLifetime - 15*time.Second)
	code := k.IssueCode(t, nil)
	k.Clock.Advance(symbolon.DefaultAuthCodeLifetime + 45*time.Second) // code: expired 45 s ago; grant: 30 s ago

	_, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
	require.NoError(t, err)
	got, err := k.Store.GetAuthCode(ctx, strings.TrimPrefix(code.ID, symbolon.AuthCodeIDPrefix))
	require.NoError(t, err)
	assert.Nil(t, got.ConsumedAt, "a code past the 30 s slack is not locked by RevokeAll")
	n, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 100)
	require.NoError(t, err)
	assert.Zero(t, n.Codes, "nor by the purge (PurgeMinAge)")
	assert.Zero(t, n.Grants, "a grant 30 s past expiry is the purge's only after PurgeMinAge")
	var fam symbolon.FamilyRecord
	require.NoError(t, k.Store.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		otx, _ := tx.(symbolon.OAuthStoreTx)
		var err error
		fam, err = otx.GetFamily(ctx, strings.TrimPrefix(pair.GrantID, symbolon.FamilyIDPrefix))
		return err
	}))
	assert.Nil(t, fam.RevokedAt, "an expired grant is not revoked by RevokeAll")
}

// testOAuthDefaultLifetimes: without KindLifetimes an access token lives
// DefaultAccessLifetime, never MaxLifetime (the PAT bound).
func testOAuthDefaultLifetimes(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	pair := k.exchange(t)
	assert.Equal(t, k.Clock.Now().Add(symbolon.DefaultAccessLifetime), pair.Access.Token.ExpiresAt)
	assert.Equal(t, k.Clock.Now().Add(symbolon.DefaultRefreshLifetime), pair.Refresh.Token.ExpiresAt)
}
