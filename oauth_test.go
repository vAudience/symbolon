// SPDX-License-Identifier: Apache-2.0

package symbolon_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/sqlstore"
)

func TestNew_RefusesUnusableOAuthConfig(t *testing.T) {
	cases := map[string]func(*symbolon.Config){
		"code lifetime too long":   func(c *symbolon.Config) { c.OAuth.CodeLifetime = 11 * time.Minute },
		"code lifetime too short":  func(c *symbolon.Config) { c.OAuth.CodeLifetime = time.Millisecond },
		"grant lifetime too short": func(c *symbolon.Config) { c.OAuth.FamilyLifetime = time.Second },
		"leeway too long":          func(c *symbolon.Config) { c.OAuth.RefreshReuseLeeway = 2 * time.Minute },
		"negative grant cap":       func(c *symbolon.Config) { c.OAuth.MaxFamiliesPerSubject = -1 },
		"grant cap above limit": func(c *symbolon.Config) {
			c.OAuth.MaxFamiliesPerSubject = symbolon.MaxFamiliesPerSubjectLimit + 1
		},
		"negative rotation cap": func(c *symbolon.Config) { c.OAuth.MaxRefreshesPerFamily = -1 },
		"rotation cap above limit": func(c *symbolon.Config) {
			c.OAuth.MaxRefreshesPerFamily = symbolon.MaxRefreshesPerFamilyLimit + 1
		},
		"code kind lifetime": func(c *symbolon.Config) {
			c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAuthCode: time.Minute}
		},
	}
	for name, mod := range cases {
		h := harness(t)
		st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: h.Writer})
		require.NoError(t, err)
		cfg := symbolon.Config{
			Store: st, Kinds: map[symbolon.Kind]symbolon.Format{symbolon.KindPAT: {Prefix: "sym_pat"}},
			Scopes: []symbolon.Scope{"items:read"}, MaxLifetime: time.Hour,
		}
		mod(&cfg)
		_, err = symbolon.New(cfg)
		var ce *symbolon.ConfigError
		require.ErrorAs(t, err, &ce, name)
	}
}

func TestOAuth_NeedsFormatsAndAnOAuthStore(t *testing.T) {
	ctx := context.Background()
	for _, k := range []symbolon.Kind{symbolon.KindAuthCode, symbolon.KindAccess, symbolon.KindRefresh} {
		kt, _ := kit(t, func(c *symbolon.Config) { delete(c.Kinds, k) })
		_, err := kt.Service.IssueAuthCode(ctx, symbolon.AuthCodeRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "no %s format", k)
		_, err = kt.Service.ExchangeAuthCode(ctx, symbolon.ExchangeRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
		_, err = kt.Service.RefreshTokens(ctx, symbolon.RefreshRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
		require.ErrorIs(t, kt.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: "x", ClientID: "c"}), symbolon.ErrInvalidConfig)
	}
	kt, _ := kit(t, func(c *symbolon.Config) { c.Store = storeOnly{c.Store} })
	_, err := kt.Service.IssueAuthCode(ctx, symbolon.AuthCodeRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "a store without the OAuth contract")
	_, err = kt.Service.ListGrants(ctx, storetest.OrgA, storetest.UserA)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
	_, err = kt.Service.PurgeOAuth(ctx, time.Now(), 10)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
	_, err = kt.Service.PurgeSubject(ctx, storetest.UserA)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "a store without the subject contract")
}

func TestIssueAuthCode_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, nil)
	cases := map[string]struct {
		field string
		mod   func(*symbolon.AuthCodeRequest)
	}{
		"no client":           {"ClientID", func(r *symbolon.AuthCodeRequest) { r.ClientID = "" }},
		"plain PKCE":          {"CodeChallengeMethod", func(r *symbolon.AuthCodeRequest) { r.CodeChallengeMethod = "plain" }},
		"no PKCE method":      {"CodeChallengeMethod", func(r *symbolon.AuthCodeRequest) { r.CodeChallengeMethod = "" }},
		"short challenge":     {"CodeChallenge", func(r *symbolon.AuthCodeRequest) { r.CodeChallenge = "abc" }},
		"padded challenge":    {"CodeChallenge", func(r *symbolon.AuthCodeRequest) { r.CodeChallenge = r.CodeChallenge[:42] + "=" }},
		"std base64":          {"CodeChallenge", func(r *symbolon.AuthCodeRequest) { r.CodeChallenge = strings.Repeat("+", 43) }},
		"no resource":         {"Resource", func(r *symbolon.AuthCodeRequest) { r.Resource = "" }},
		"relative resource":   {"Resource", func(r *symbolon.AuthCodeRequest) { r.Resource = "/mcp" }},
		"resource fragment":   {"Resource", func(r *symbolon.AuthCodeRequest) { r.Resource = "https://askur.test/mcp#x" }},
		"no redirect":         {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "" }},
		"javascript redirect": {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "javascript:alert(1)" }},
		"custom scheme":       {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "app://cb" }},
		"redirect fragment":   {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "https://c.example/cb#" }},
		"redirect userinfo":   {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "https://u:p@c.example/cb" }},
		"redirect backslash":  {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = `https://c.example\@evil.example/` }},
		"redirect too long":   {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "https://c.example/" + strings.Repeat("a", 2048) }},
		"http off loopback":   {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "http://c.example/cb" }},
		"http lookalike host": {"RedirectURI", func(r *symbolon.AuthCodeRequest) { r.RedirectURI = "http://127.0.0.1.evil.example/cb" }},
		"resource bare hash":  {"Resource", func(r *symbolon.AuthCodeRequest) { r.Resource = "https://askur.test/mcp#" }},
		"bad org":             {"OrgID", func(r *symbolon.AuthCodeRequest) { r.OrgID = "ACME" }},
		"bad subject type":    {"SubjectType", func(r *symbolon.AuthCodeRequest) { r.SubjectType = "User" }},
		"no subject":          {"SubjectID", func(r *symbolon.AuthCodeRequest) { r.SubjectID = "" }},
		"no name":             {"Name", func(r *symbolon.AuthCodeRequest) { r.Name = "" }},
		"name with control":   {"Name", func(r *symbolon.AuthCodeRequest) { r.Name = "a\u202eb" }},
		"unknown scope":       {"Scopes", func(r *symbolon.AuthCodeRequest) { r.Scopes = []symbolon.Scope{"items:answer"} }},
		"no scopes":           {"Scopes", func(r *symbolon.AuthCodeRequest) { r.Scopes = nil }},
	}
	for name, c := range cases {
		req := symbolon.AuthCodeRequest{
			ClientID: storetest.ClientMCP, RedirectURI: storetest.RedirectMCP, CodeChallenge: storetest.Challenge(storetest.Verifier),
			CodeChallengeMethod: symbolon.CodeChallengeMethodS256, Resource: storetest.ResourceMCP,
			Scopes: []symbolon.Scope{storetest.ScopeRead}, OrgID: storetest.OrgA, SubjectType: storetest.UserType,
			SubjectID: storetest.UserA, Name: "client",
		}
		c.mod(&req)
		_, err := k.Service.IssueAuthCode(context.Background(), req)
		var re *symbolon.RequestError
		require.ErrorAs(t, err, &re, name)
		assert.Equal(t, c.field, re.Field, name)
	}
}

func TestRevokeGrant_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	err := k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: storetest.OrgA, SubjectID: storetest.UserA, GrantID: "fam_x", Reason: symbolon.ReasonReplayed})
	var re *symbolon.RequestError
	require.ErrorAs(t, err, &re, "a library reason is not a caller reason")
	for _, id := range []string{"", "fam_", "tok_AAAAAAAAAAAA", "fam_AAAAAAAAAAA!", "fam_AAAAAAAAAAAAA"} {
		err := k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{OrgID: storetest.OrgA, SubjectID: storetest.UserA, GrantID: id, Reason: symbolon.ReasonUser})
		require.ErrorIs(t, err, symbolon.ErrNotFound, id)
	}
	_, err = k.Service.ListGrants(ctx, storetest.OrgA, "")
	require.ErrorAs(t, err, &re, "grants are listed per subject")
}

func TestOAuth_NegativeLeewayMeansNone(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) {
		c.OAuth.RefreshReuseLeeway = -time.Second
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAccess: time.Hour, symbolon.KindRefresh: 24 * time.Hour}
	})
	ctx := context.Background()
	pair, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(k.IssueCode(t, nil)))
	require.NoError(t, err)
	next, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.NoError(t, err)
	// At the same instant: with no leeway even that is a reuse.
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: next.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "without leeway the first reuse ends the grant")
}

func TestIssue_ResourceOnlyOnAccessTokens(t *testing.T) {
	k, _ := kit(t, nil)
	for _, kind := range []symbolon.Kind{symbolon.KindPAT, symbolon.KindAgent} {
		_, err := k.Service.Issue(context.Background(), symbolon.IssueRequest{
			Kind: kind, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA, Name: "n",
			Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: k.Clock.Now().Add(time.Hour), Resource: storetest.ResourceMCP,
		})
		var re *symbolon.RequestError
		require.ErrorAs(t, err, &re, string(kind))
		assert.Equal(t, "Resource", re.Field)
	}
}

func TestOAuth_RetriesIDCollisions(t *testing.T) {
	pattern := bytes.Repeat([]byte{9}, 64)
	// Each code draws an id batch, a secret batch and a family id batch:
	// the second code repeats all three, collides and is redrawn.
	rr := &replayReader{pattern: pattern, left: 6}
	k, _ := kit(t, func(c *symbolon.Config) { c.Rand = rr })
	first := k.IssueCode(t, nil)
	second := k.IssueCode(t, nil)
	assert.NotEqual(t, first.ID, second.ID)

	always := &replayReader{pattern: pattern, left: 1 << 30}
	k2, _ := kit(t, func(c *symbolon.Config) { c.Rand = always })
	k2.IssueCode(t, nil)
	_, err := k2.Service.IssueAuthCode(context.Background(), symbolon.AuthCodeRequest{
		ClientID: storetest.ClientMCP, RedirectURI: storetest.RedirectMCP, CodeChallenge: storetest.Challenge(storetest.Verifier),
		CodeChallengeMethod: symbolon.CodeChallengeMethodS256, Resource: storetest.ResourceMCP,
		Scopes: []symbolon.Scope{storetest.ScopeRead}, OrgID: storetest.OrgA, SubjectType: storetest.UserType,
		SubjectID: storetest.UserA, Name: "client",
	})
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "a generator that only repeats is an outage, never an overwrite")
}

// racyStore makes chosen guarded writes report zero rows, as a concurrent
// winner would, so the loser paths run deterministically on SQLite.
type racyStore struct {
	*sqlstore.Store
	consumeLost bool
	revokeLost  int
	// staleCode shows a consumed code as unconsumed inside the write
	// transaction: the guarded consume then loses for real.
	staleCode bool
}

// fullTx is what sqlstore's transactions implement.
type fullTx interface {
	symbolon.StoreTx
	symbolon.OAuthStoreTx
}

type racyTx struct {
	fullTx
	s *racyStore
}

func (s *racyStore) Write(ctx context.Context, fn func(ctx context.Context, tx symbolon.StoreTx) error) error {
	return s.Store.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		return fn(ctx, racyTx{fullTx: tx.(fullTx), s: s})
	})
}

func (t racyTx) GetAuthCode(ctx context.Context, id string) (symbolon.AuthCodeRecord, error) {
	c, err := t.fullTx.GetAuthCode(ctx, id)
	if t.s.staleCode {
		c.ConsumedAt = nil
	}
	return c, err
}

func (t racyTx) ConsumeAuthCode(ctx context.Context, id string, at time.Time) (int64, error) {
	if t.s.consumeLost {
		return 0, nil
	}
	return t.fullTx.ConsumeAuthCode(ctx, id, at)
}

func (t racyTx) Revoke(ctx context.Context, q symbolon.RevokeQuery) (int64, error) {
	if q.Reason == symbolon.ReasonRotated && t.s.revokeLost > 0 {
		t.s.revokeLost--
		return 0, nil
	}
	return t.fullTx.Revoke(ctx, q)
}

func TestOAuth_LoserPaths(t *testing.T) {
	var (
		racy   *racyStore
		events []symbolon.Event
	)
	k, _ := kit(t, func(c *symbolon.Config) {
		racy = &racyStore{Store: c.Store.(*sqlstore.Store)}
		c.Store = racy
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAccess: time.Hour, symbolon.KindRefresh: 24 * time.Hour}
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			events = append(events, e)
			return nil
		}
	})
	ctx := context.Background()
	pair, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(k.IssueCode(t, nil)))
	require.NoError(t, err)

	// A refresh whose guarded rotation lost rolls back and retries.
	racy.revokeLost = 1
	next, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.NoError(t, err, "the retry rotated")
	// One that always loses gives up as a refusal, and changed nothing.
	racy.revokeLost = 1 << 20
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: next.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	racy.revokeLost = 0
	_, err = k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: next.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
	require.NoError(t, err)

	// An exchange whose guarded consume lost is a replay: the grant the
	// winner created ends (here no family exists yet, so nothing does).
	racy.consumeLost = true
	code := k.IssueCode(t, nil)
	_, err = k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	racy.consumeLost = false
	won, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code))
	require.NoError(t, err, "the lost consume wrote nothing")

	// The loser of a real race: its read saw the code unconsumed, the
	// guarded consume found it taken. That is a replay: the winner's grant
	// ends.
	racy.staleCode = true
	_, err = k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code))
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)
	racy.staleCode = false
	_, err = k.Service.Verify(ctx, won.Access.Secret.Reveal(),
		symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAccess}, Audience: storetest.ResourceMCP})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "the loser's replay ended the winner's grant")
	last := events[len(events)-1]
	assert.Equal(t, symbolon.EventFamilyRevoked, last.Type)
	assert.Equal(t, symbolon.ReasonReplayed, last.Reason)
	assert.Equal(t, won.GrantID, last.FamilyID)
}

func TestOAuth_StoreOutage(t *testing.T) {
	k, h := kit(t, func(c *symbolon.Config) {
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAccess: time.Hour, symbolon.KindRefresh: 24 * time.Hour}
	})
	ctx := context.Background()
	code := k.IssueCode(t, nil)
	pair, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(k.IssueCode(t, nil)))
	require.NoError(t, err)
	require.NoError(t, h.Writer.Close())
	calls := map[string]func() error{
		"IssueAuthCode": func() error {
			_, err := k.Service.IssueAuthCode(ctx, symbolon.AuthCodeRequest{
				ClientID: storetest.ClientMCP, RedirectURI: storetest.RedirectMCP, CodeChallenge: storetest.Challenge(storetest.Verifier),
				CodeChallengeMethod: symbolon.CodeChallengeMethodS256, Resource: storetest.ResourceMCP,
				Scopes: []symbolon.Scope{storetest.ScopeRead}, OrgID: storetest.OrgA, SubjectType: storetest.UserType,
				SubjectID: storetest.UserA, Name: "client",
			})
			return err
		},
		"ExchangeAuthCode": func() error { _, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code)); return err },
		"RefreshTokens": func() error {
			_, err := k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
			return err
		},
		"RevokeOAuthToken": func() error {
			return k.Service.RevokeOAuthToken(ctx, symbolon.RevokeOAuthTokenRequest{Token: pair.Refresh.Secret.Reveal(), ClientID: storetest.ClientMCP})
		},
		"ListGrants": func() error { _, err := k.Service.ListGrants(ctx, storetest.OrgA, storetest.UserA); return err },
		"RevokeGrant": func() error {
			return k.Service.RevokeGrant(ctx, symbolon.RevokeGrantRequest{
				OrgID: storetest.OrgA, SubjectID: storetest.UserA, GrantID: pair.GrantID, Reason: symbolon.ReasonUser,
			})
		},
		"PurgeOAuth": func() error { _, err := k.Service.PurgeOAuth(ctx, k.Clock.Now(), 10); return err },
	}
	for name, call := range calls {
		require.ErrorIs(t, call(), symbolon.ErrUnavailable, name)
	}
}

func TestOAuth_ExchangeAndRefreshRetryIDCollisions(t *testing.T) {
	pattern := bytes.Repeat([]byte{11}, 64)
	rr := &replayReader{pattern: pattern}
	k, _ := kit(t, func(c *symbolon.Config) {
		c.Rand = rr
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAccess: time.Hour, symbolon.KindRefresh: 24 * time.Hour}
	})
	ctx := context.Background()
	refresh := func(raw string) (symbolon.TokenPair, error) {
		return k.Service.RefreshTokens(ctx, symbolon.RefreshRequest{Token: raw, ClientID: storetest.ClientMCP})
	}
	code := k.IssueCode(t, nil)
	// The access and the refresh token draw the same id: the insert
	// collides, the transaction rolls back and the next attempt redraws.
	rr.left = 4
	pair, err := k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code))
	require.NoError(t, err)
	assert.NotEqual(t, pair.Access.Token.ID, pair.Refresh.Token.ID)
	rr.left = 4
	next, err := refresh(pair.Refresh.Secret.Reveal())
	require.NoError(t, err)

	// A generator that only repeats is an outage, and the rollbacks left
	// the code and the refresh token as they were.
	code2 := k.IssueCode(t, nil)
	rr.left = 1 << 30
	_, err = k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code2))
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	_, err = refresh(next.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	rr.left = 0
	_, err = k.Service.ExchangeAuthCode(ctx, storetest.ExchangeReq(code2))
	require.NoError(t, err)
	_, err = refresh(next.Refresh.Secret.Reveal())
	require.NoError(t, err)
}
