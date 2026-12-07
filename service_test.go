// SPDX-License-Identifier: Apache-2.0

package symbolon_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/sqlstore"
)

func openDB(t *testing.T, path string, busyMS int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)", path, busyMS))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func harness(t *testing.T) storetest.Harness {
	t.Helper()
	db := openDB(t, filepath.Join(t.TempDir(), "s.db"), 5000)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
	return storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db, Fresh: func(t *testing.T) *sql.DB {
		return openDB(t, filepath.Join(t.TempDir(), "f.db"), 5000)
	}}
}

func kit(t *testing.T, tweak func(*symbolon.Config)) (storetest.Kit, storetest.Harness) {
	t.Helper()
	h := harness(t)
	return storetest.NewKit(t, h, tweak), h
}

func bare(tokenID string) string { return strings.TrimPrefix(tokenID, symbolon.TokenIDPrefix) }

func TestNew_RefusesUnusableConfig(t *testing.T) {
	h := harness(t)
	st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: h.Writer})
	require.NoError(t, err)
	base := func() symbolon.Config {
		return symbolon.Config{
			Store: st, Kinds: map[symbolon.Kind]symbolon.Format{symbolon.KindPAT: {Prefix: "sym_pat"}},
			Scopes: []symbolon.Scope{"items:read"}, MaxLifetime: time.Hour,
		}
	}
	cases := map[string]func(*symbolon.Config){
		"no store":          func(c *symbolon.Config) { c.Store = nil },
		"no kinds":          func(c *symbolon.Config) { c.Kinds = nil },
		"bad prefix":        func(c *symbolon.Config) { c.Kinds = map[symbolon.Kind]symbolon.Format{symbolon.KindPAT: {Prefix: "X"}} },
		"no scopes":         func(c *symbolon.Config) { c.Scopes = nil },
		"bad scope":         func(c *symbolon.Config) { c.Scopes = []symbolon.Scope{"items:*"} },
		"no lifetime":       func(c *symbolon.Config) { c.MaxLifetime = 0 },
		"negative interval": func(c *symbolon.Config) { c.LastUsedInterval = -time.Second },
	}
	for name, mod := range cases {
		cfg := base()
		mod(&cfg)
		_, err := symbolon.New(cfg)
		var ce *symbolon.ConfigError
		require.ErrorAs(t, err, &ce, name)
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig, name)
		assert.NotEmpty(t, ce.Field, name)
	}
	_, err = symbolon.New(base())
	require.NoError(t, err)
}

func TestIssue_RefusesAnUnconfiguredKind(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) { delete(c.Kinds, symbolon.KindAgent) })
	_, err := k.Service.Issue(context.Background(), symbolon.IssueRequest{
		Kind: symbolon.KindAgent, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "n", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: k.Clock.Now().Add(time.Hour),
	})
	var re *symbolon.RequestError
	require.ErrorAs(t, err, &re, "a known kind without a format is refused")
	assert.Equal(t, "Kind", re.Field)
}

func TestIssue_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, nil)
	now := k.Clock.Now()
	cases := map[string]struct {
		field string
		mod   func(*symbolon.IssueRequest)
	}{
		"device kind":        {"Kind", func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindDevice }},
		"code kind":          {"Kind", func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindAuthCode }},
		"refresh kind":       {"Kind", func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindRefresh }},
		"unknown kind":       {"Kind", func(r *symbolon.IssueRequest) { r.Kind = "session" }},
		"bad org":            {"OrgID", func(r *symbolon.IssueRequest) { r.OrgID = "ACME" }},
		"bad subject type":   {"SubjectType", func(r *symbolon.IssueRequest) { r.SubjectType = "User" }},
		"bad subject":        {"SubjectID", func(r *symbolon.IssueRequest) { r.SubjectID = "" }},
		"bad created by":     {"CreatedBy", func(r *symbolon.IssueRequest) { r.CreatedBy = "root" }},
		"empty name":         {"Name", func(r *symbolon.IssueRequest) { r.Name = "" }},
		"long name":          {"Name", func(r *symbolon.IssueRequest) { r.Name = strings.Repeat("n", symbolon.MaxNameRunes+1) }},
		"bidi name":          {"Name", func(r *symbolon.IssueRequest) { r.Name = "evil\u202egnp.exe" }},
		"no scopes":          {"Scopes", func(r *symbolon.IssueRequest) { r.Scopes = nil }},
		"unknown scope":      {"Scopes", func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{"admin:all"} }},
		"case-variant scope": {"Scopes", func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{"Items:Read"} }},
		"past expiry":        {"ExpiresAt", func(r *symbolon.IssueRequest) { r.ExpiresAt = now }},
		"zero expiry":        {"ExpiresAt", func(r *symbolon.IssueRequest) { r.ExpiresAt = time.Time{} }},
		"too long":           {"ExpiresAt", func(r *symbolon.IssueRequest) { r.ExpiresAt = now.Add(91 * 24 * time.Hour) }},
		"bad client id":      {"ClientID", func(r *symbolon.IssueRequest) { r.ClientID = "a\nb" }},
		"relative resource":  {"Resource", func(r *symbolon.IssueRequest) { r.Resource = "/api" }},
		"array metadata":     {"Metadata", func(r *symbolon.IssueRequest) { r.Metadata = json.RawMessage(`[]`) }},
	}
	for name, c := range cases {
		req := symbolon.IssueRequest{
			Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
			Name: "n", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: now.Add(time.Hour),
		}
		c.mod(&req)
		_, err := k.Service.Issue(context.Background(), req)
		var re *symbolon.RequestError
		require.ErrorAs(t, err, &re, name)
		assert.Equal(t, c.field, re.Field, name)
		require.ErrorIs(t, err, symbolon.ErrInvalidRequest, name)
	}
}

func TestIssue_ReturnsTheStoredToken(t *testing.T) {
	k, _ := kit(t, nil)
	iss := k.Issue(t, func(r *symbolon.IssueRequest) {
		r.Kind, r.SubjectType, r.CreatedBy = symbolon.KindAccess, "agent", storetest.UserB
		r.ClientID, r.Resource, r.Metadata = "cli", "https://api.example.com/", json.RawMessage(`{"host":"h"}`)
		r.ExpiresAt = k.Clock.Now().Add(symbolon.DefaultAccessLifetime) // access tokens default to an hour
		r.Scopes = []symbolon.Scope{storetest.ScopeWrite, storetest.ScopeRead, storetest.ScopeRead}
	})
	tok := iss.Token
	assert.Regexp(t, `^tok_[0-9A-Za-z]{12}$`, tok.ID)
	assert.Equal(t, symbolon.KindAccess, tok.Kind)
	assert.Equal(t, "https://api.example.com/", tok.Resource)
	assert.Equal(t, symbolon.Scopes{storetest.ScopeRead, storetest.ScopeWrite}, tok.Scopes, "canonical scopes")
	assert.JSONEq(t, `{"host":"h"}`, string(tok.Metadata))
	assert.True(t, tok.CreatedAt.Equal(storetest.Epoch))
	assert.True(t, strings.HasPrefix(iss.Secret.Reveal(), storetest.PrefixAccess+"_"))
	assert.NotContains(t, fmt.Sprintf("%+v", iss), iss.Secret.Reveal(), "printing the result never shows the token")
	js, err := json.Marshal(iss)
	require.NoError(t, err)
	assert.NotContains(t, string(js), iss.Secret.Reveal())

	page, err := k.Service.List(context.Background(), symbolon.ListRequest{OrgID: storetest.OrgA})
	require.NoError(t, err)
	require.Len(t, page.Items, 1)
	assert.Equal(t, tok, page.Items[0], "List returns what Issue returned")
}

// replayReader returns the same bytes for the first n reads of each
// pattern length, so two tokens draw the same id.
type replayReader struct {
	pattern []byte
	left    int
}

func (r *replayReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return rand.Read(p)
	}
	r.left--
	return copy(p, r.pattern[:len(p)]), nil
}

func TestIssue_RetriesAnIDCollision(t *testing.T) {
	pattern := bytes.Repeat([]byte{7}, 64)
	rr := &replayReader{pattern: pattern, left: 4} // two tokens × (id batch + secret batch)
	k, _ := kit(t, func(c *symbolon.Config) { c.Rand = rr })
	first := k.Issue(t, nil)
	second := k.Issue(t, nil)
	assert.NotEqual(t, first.Token.ID, second.Token.ID, "the second draw collided and was retried with a fresh id")

	always := &replayReader{pattern: pattern, left: 1 << 30}
	k2, _ := kit(t, func(c *symbolon.Config) { c.Rand = always })
	k2.Issue(t, nil)
	_, err := k2.Service.Issue(context.Background(), symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "n", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: k2.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "a generator that only repeats is an outage, never an overwrite")
}

func TestAdversarial_TamperedTokensNeverReachTheStore(t *testing.T) {
	k, h := kit(t, nil)
	iss := k.Issue(t, nil)
	raw := iss.Secret.Reveal()
	// A Service over a closed database: any store access would surface as
	// ErrUnavailable, so ErrInvalid proves parsing refused first.
	require.NoError(t, h.Writer.Close())
	body := raw[len(storetest.PrefixPAT)+1:]
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		return string(b)
	}
	cases := map[string]string{
		"id changed":           storetest.PrefixPAT + "_" + flip(body, 0),
		"secret changed":       storetest.PrefixPAT + "_" + flip(body, symbolon.IDLength+3),
		"checksum changed":     storetest.PrefixPAT + "_" + flip(body, symbolon.BodyLength-1),
		"other kind's prefix":  storetest.PrefixAgent + "_" + body,
		"other service prefix": "ghp_" + body,
		"lowercased":           strings.ToLower(raw),
		"truncated":            raw[:len(raw)-1],
		"empty":                "",
	}
	for name, in := range cases {
		_, err := k.Service.Verify(context.Background(), in, symbolon.VerifyRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalid, name)
		assert.Equal(t, symbolon.OutcomeMalformed, k.Observer.Last(), name)
	}
}

func TestAdversarial_WrongSecretRevealsNoRowState(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	wrong := strings.Repeat("Q", symbolon.SecretLength)
	live := k.Issue(t, nil)
	revoked := k.Issue(t, nil)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: revoked.Token.ID, Reason: symbolon.ReasonUser}))
	expiring := k.Issue(t, func(r *symbolon.IssueRequest) { r.ExpiresAt = k.Clock.Now().Add(time.Minute) })
	k.Clock.Advance(time.Hour)

	for name, iss := range map[string]symbolon.Issued{"live": live, "revoked": revoked, "expired": expiring} {
		forged := symbolon.ForgeToken(storetest.PrefixPAT, bare(iss.Token.ID), wrong)
		_, err := k.Service.Verify(ctx, forged, symbolon.VerifyRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalid, name)
		assert.Equal(t, symbolon.OutcomeMismatch, k.Observer.Last(), "%s: a wrong secret is a mismatch, whatever the row says", name)
	}
	unknown := symbolon.ForgeToken(storetest.PrefixPAT, strings.Repeat("Z", symbolon.IDLength), wrong)
	_, err := k.Service.Verify(ctx, unknown, symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	assert.Equal(t, symbolon.OutcomeUnknown, k.Observer.Last())

	_, err = k.Service.Verify(ctx, revoked.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	assert.Equal(t, symbolon.OutcomeRevoked, k.Observer.Last())
	_, err = k.Service.Verify(ctx, expiring.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	assert.Equal(t, symbolon.OutcomeExpired, k.Observer.Last())
}

func TestAdversarial_KindsAreKeptApart(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	access := k.Issue(t, func(r *symbolon.IssueRequest) {
		r.Kind, r.Resource, r.ExpiresAt = symbolon.KindAccess, "https://askur.test/mcp", k.Clock.Now().Add(symbolon.DefaultAccessLifetime)
	})
	agent := k.Issue(t, func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindAgent })

	_, err := k.Service.Verify(ctx, access.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "an access token is not a bearer token on a default route")
	assert.Equal(t, symbolon.OutcomeKindRefused, k.Observer.Last())
	_, err = k.Service.Verify(ctx, agent.Secret.Reveal(), symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindPAT}})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	p, err := k.Service.Verify(ctx, agent.Secret.Reveal(), symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindPAT, symbolon.KindAgent}})
	require.NoError(t, err)
	assert.Equal(t, symbolon.KindAgent, p.Kind)
}

func TestAdversarial_CorruptRowsFailClosed(t *testing.T) {
	cases := map[string]string{
		"unknown hash algorithm": `UPDATE symbolon_tokens SET hash_alg = 2 WHERE id = $1`,
		"stored kind differs":    `UPDATE symbolon_tokens SET kind = 'agent' WHERE id = $1`,
		"stored prefix differs":  `UPDATE symbolon_tokens SET prefix = 'sym_agt' WHERE id = $1`,
		"scope breaks grammar":   `UPDATE symbolon_tokens SET scopes = 'items:read  ITEMS:*' WHERE id = $1`,
	}
	for name, stmt := range cases {
		t.Run(name, func(t *testing.T) {
			k, h := kit(t, nil)
			iss := k.Issue(t, nil)
			_, err := h.Writer.ExecContext(context.Background(), stmt, bare(iss.Token.ID))
			require.NoError(t, err)
			_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
			require.ErrorIs(t, err, symbolon.ErrInvalid)
			assert.Equal(t, symbolon.OutcomeCorrupt, k.Observer.Last())
		})
	}
	t.Run("hash not hex", func(t *testing.T) {
		k, h := kit(t, nil)
		iss := k.Issue(t, nil)
		_, err := h.Writer.ExecContext(context.Background(), `UPDATE symbolon_tokens SET token_hash = 'zz' WHERE id = $1`, bare(iss.Token.ID))
		require.NoError(t, err)
		_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalid)
		assert.Equal(t, symbolon.OutcomeCorrupt, k.Observer.Last())
	})
	t.Run("time in a foreign format", func(t *testing.T) {
		k, h := kit(t, nil)
		iss := k.Issue(t, nil)
		_, err := h.Writer.ExecContext(context.Background(), `UPDATE symbolon_tokens SET expires_at = '2999-01-01T00:00:00Z' WHERE id = $1`, bare(iss.Token.ID))
		require.NoError(t, err)
		_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
		require.ErrorIs(t, err, symbolon.ErrUnavailable, "an unreadable row never authenticates")
	})
}

func TestAdversarial_RemovedScopeStopsMatching(t *testing.T) {
	h := harness(t)
	k := storetest.NewKit(t, h, nil)
	iss := k.Issue(t, func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{storetest.ScopeRead, storetest.ScopeWrite} })
	narrowed := storetest.NewKit(t, h, func(c *symbolon.Config) { c.Scopes = []symbolon.Scope{storetest.ScopeRead, "other:scope"} })
	p, err := narrowed.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err)
	assert.Equal(t, symbolon.Scopes{storetest.ScopeRead}, p.Scopes)
	assert.False(t, p.Satisfies(storetest.ScopeWrite))

	rot, err := narrowed.Service.Rotate(context.Background(), symbolon.RotateRequest{
		OrgID: storetest.OrgA, TokenID: iss.Token.ID, ExpiresAt: narrowed.Clock.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	assert.Equal(t, symbolon.Scopes{storetest.ScopeRead}, rot.Token.Scopes, "rotation narrows to the scopes still granted")

	none := storetest.NewKit(t, h, func(c *symbolon.Config) { c.Scopes = []symbolon.Scope{"other:scope"} })
	_, err = none.Service.Rotate(context.Background(), symbolon.RotateRequest{
		OrgID: storetest.OrgA, TokenID: rot.Token.ID, ExpiresAt: none.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "a token with no scope left is not rotated into an empty one")
}

var errGone = errors.New("test: user left the org")

func TestVerify_CheckSubject(t *testing.T) {
	var answer error
	k, _ := kit(t, func(c *symbolon.Config) {
		c.CheckSubject = func(_ context.Context, p symbolon.Principal) error {
			if p.SubjectID != storetest.UserA {
				return errors.New("unexpected principal")
			}
			return answer
		}
	})
	iss := k.Issue(t, nil)
	_, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err)
	answer = errGone
	_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	require.NotErrorIs(t, err, errGone, "the host's reason is not echoed")
	assert.Equal(t, symbolon.OutcomeSubjectRefused, k.Observer.Last())
	answer = fmt.Errorf("directory down: %w", symbolon.ErrUnavailable)
	_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	assert.Equal(t, symbolon.OutcomeUnavailable, k.Observer.Last())
}

func TestVerify_TouchFailureDoesNotRefuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.db")
	// A long busy timeout: the touch must give up on its own bound, not
	// hold the request for the driver's full wait.
	db := openDB(t, path, 5000)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
	k := storetest.NewKit(t, storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db}, nil)
	iss := k.Issue(t, nil)

	// Another process holds the write lock.
	holder := openDB(t, path, 20)
	conn, err := holder.Conn(context.Background())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`)
	require.NoError(t, err)
	defer func() { _, _ = conn.ExecContext(context.Background(), `ROLLBACK`) }()

	start := time.Now()
	p, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "a busy writer never turns into a refused token")
	assert.Less(t, time.Since(start), 2*time.Second, "nor into a request that waits out the busy timeout")
	assert.Equal(t, iss.Token.ID, p.TokenID)
	assert.Eventually(t, func() bool {
		o := k.Observer.Outcomes()
		return len(o) == 2 && o[0] == symbolon.OutcomeOK && o[1] == symbolon.OutcomeTouchFailed
	}, 10*time.Second, 50*time.Millisecond, "the failed write is still reported when it gives up")
}

func TestRotate_RefusesDeadTokens(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	exp := func() time.Time { return k.Clock.Now().Add(time.Hour) }
	revoked := k.Issue(t, nil)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: revoked.Token.ID, Reason: symbolon.ReasonUser}))
	_, err := k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: revoked.Token.ID, ExpiresAt: exp()})
	require.ErrorIs(t, err, symbolon.ErrRevoked)

	expired := k.Issue(t, func(r *symbolon.IssueRequest) { r.ExpiresAt = k.Clock.Now().Add(time.Minute) })
	k.Clock.Advance(time.Minute)
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: expired.Token.ID, ExpiresAt: exp()})
	require.ErrorIs(t, err, symbolon.ErrRevoked, "an expired token is not brought back by rotation")

	for _, id := range []string{"", "tok_short", "AAAAAAAAAAAA", "tok_AAAAAAAAAAA!", "tok_AAAAAAAAAAAA"} {
		_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: id, ExpiresAt: exp()})
		require.ErrorIs(t, err, symbolon.ErrNotFound, id)
	}
	live := k.Issue(t, nil)
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: live.Token.ID, ExpiresAt: k.Clock.Now()})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: "x", TokenID: live.Token.ID, ExpiresAt: exp()})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
}

func TestManage_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	iss := k.Issue(t, nil)
	err := k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, Reason: symbolon.ReasonRotated})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "rotated is set by Rotate only")
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, Reason: "bored"})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, Reason: symbolon.ReasonUser, Actor: "a\u202eb"})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, SubjectID: "nobody", TokenID: iss.Token.ID, Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: "tok_nope", Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: storetest.OrgA, Reason: symbolon.ReasonRotated})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	_, err = k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: "", Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)

	for name, req := range map[string]symbolon.ListRequest{
		"limit too large": {OrgID: storetest.OrgA, Limit: symbolon.MaxListLimit + 1},
		"negative limit":  {OrgID: storetest.OrgA, Limit: -1},
		"unknown kind":    {OrgID: storetest.OrgA, Kinds: []symbolon.Kind{"session"}},
		"garbage cursor":  {OrgID: storetest.OrgA, Cursor: "!!!"},
		"forged cursor":   {OrgID: storetest.OrgA, Cursor: "MjAyNnx4"},
		"bad org":         {OrgID: "acme"},
	} {
		_, err := k.Service.List(ctx, req)
		require.ErrorIs(t, err, symbolon.ErrInvalidRequest, name)
	}
}

func TestService_EventsCarryTheChange(t *testing.T) {
	var events []symbolon.Event
	k, _ := kit(t, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			events = append(events, e)
			return nil
		}
	})
	ctx := context.Background()
	iss := k.Issue(t, func(r *symbolon.IssueRequest) { r.CreatedBy = storetest.UserB })
	rot, err := k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour), Actor: storetest.UserA})
	require.NoError(t, err)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: rot.Token.ID, Reason: symbolon.ReasonCompromised, Actor: storetest.UserB}))
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: rot.Token.ID, Reason: symbolon.ReasonUser}))
	n, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: storetest.OrgA, Reason: symbolon.ReasonAdmin})
	require.NoError(t, err)
	require.Zero(t, n)

	require.Len(t, events, 4, "a repeated revocation emits nothing")
	assert.Equal(t, symbolon.Event{Type: symbolon.EventIssued, TokenID: iss.Token.ID, Kind: symbolon.KindPAT, OrgID: storetest.OrgA,
		SubjectType: storetest.UserType, SubjectID: storetest.UserA, Actor: storetest.UserB}, events[0])
	assert.Equal(t, symbolon.EventRotated, events[1].Type)
	assert.Equal(t, iss.Token.ID, events[1].TokenID)
	assert.Equal(t, rot.Token.ID, events[1].ReplacedBy)
	assert.Equal(t, symbolon.ReasonRotated, events[1].Reason)
	assert.Equal(t, symbolon.Event{Type: symbolon.EventRevoked, TokenID: rot.Token.ID, Kind: symbolon.KindPAT, OrgID: storetest.OrgA,
		SubjectType: storetest.UserType, SubjectID: storetest.UserA, Actor: storetest.UserB, Reason: symbolon.ReasonCompromised}, events[2])
	assert.Equal(t, symbolon.Event{Type: symbolon.EventRevokedAll, OrgID: storetest.OrgA, Reason: symbolon.ReasonAdmin}, events[3])
}

func TestOutcomes_AreClosedAndUnique(t *testing.T) {
	seen := map[symbolon.Outcome]bool{}
	for _, o := range symbolon.Outcomes() {
		require.False(t, seen[o], o)
		require.Regexp(t, `^[a-z_]+$`, string(o))
		seen[o] = true
	}
	assert.Len(t, seen, 14)
}

var _ io.Reader = (*replayReader)(nil)

func TestVerify_DeadlineIsAnOutage(t *testing.T) {
	k, _ := kit(t, nil)
	iss := k.Issue(t, nil)
	ctx, cancel := context.WithDeadline(context.Background(), storetest.Epoch)
	defer cancel()
	_, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, symbolon.OutcomeUnavailable, k.Observer.Last())
}

func TestVerify_ObserverNeverSeesMadeUpIDs(t *testing.T) {
	k, _ := kit(t, nil)
	var seen []symbolon.VerifyEvent
	k2, _ := kit(t, func(c *symbolon.Config) {
		c.Observer = observerFunc(func(_ context.Context, e symbolon.VerifyEvent) { seen = append(seen, e) })
	})
	_ = k
	agent := k2.Issue(t, func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindAgent })
	unknown := symbolon.ForgeToken(storetest.PrefixPAT, strings.Repeat("Z", symbolon.IDLength), strings.Repeat("Q", symbolon.SecretLength))
	_, _ = k2.Service.Verify(context.Background(), agent.Secret.Reveal(), symbolon.VerifyRequest{})
	_, _ = k2.Service.Verify(context.Background(), unknown, symbolon.VerifyRequest{})
	require.Len(t, seen, 2)
	for _, e := range seen {
		assert.Empty(t, e.TokenID, "%s carries no id", e.Outcome)
	}
	forged := symbolon.ForgeToken(storetest.PrefixAgent, bare(agent.Token.ID), strings.Repeat("Q", symbolon.SecretLength))
	_, _ = k2.Service.Verify(context.Background(), forged, symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAgent}})
	assert.Equal(t, symbolon.OutcomeMismatch, seen[2].Outcome)
	assert.Equal(t, agent.Token.ID, seen[2].TokenID, "an id the store knows is reported")
}

type observerFunc func(context.Context, symbolon.VerifyEvent)

func (f observerFunc) ObserveVerify(ctx context.Context, e symbolon.VerifyEvent) { f(ctx, e) }

func TestVerify_CheckSubjectContextErrorIsNoVerdict(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) {
		c.CheckSubject = func(ctx context.Context, _ symbolon.Principal) error {
			<-ctx.Done() // a directory call that honours the request's context
			return ctx.Err()
		}
	})
	iss := k.Issue(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "a deadline in CheckSubject is an outage, not a refused token")
	assert.Equal(t, symbolon.OutcomeUnavailable, k.Observer.Last())

	cctx, ccancel := context.WithCancel(context.Background())
	go func() { time.Sleep(10 * time.Millisecond); ccancel() }()
	_, err = k.Service.Verify(cctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, symbolon.OutcomeCanceled, k.Observer.Last())
}

func TestRotate_UsesTheConfiguredPrefix(t *testing.T) {
	h := harness(t)
	k := storetest.NewKit(t, h, nil)
	iss := k.Issue(t, nil)
	renamed := storetest.NewKit(t, h, func(c *symbolon.Config) {
		c.Kinds = map[symbolon.Kind]symbolon.Format{symbolon.KindPAT: {Prefix: "new_pat"}}
	})
	rot, err := renamed.Service.Rotate(context.Background(), symbolon.RotateRequest{
		OrgID: storetest.OrgA, TokenID: iss.Token.ID, ExpiresAt: renamed.Clock.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(rot.Secret.Reveal(), "new_pat_"), "the replacement carries today's prefix")
	_, err = renamed.Service.Verify(context.Background(), rot.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "and it verifies")

	dropped := storetest.NewKit(t, h, func(c *symbolon.Config) {
		c.Kinds = map[symbolon.Kind]symbolon.Format{symbolon.KindAgent: {Prefix: "sym_agt"}}
	})
	_, err = dropped.Service.Rotate(context.Background(), symbolon.RotateRequest{
		OrgID: storetest.OrgA, TokenID: rot.Token.ID, ExpiresAt: dropped.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, symbolon.ErrKindNotConfigured, "a kind no longer configured is not renewed")
	require.NotErrorIs(t, err, symbolon.ErrInvalidRequest, "the request itself was fine")
	_, err = renamed.Service.Verify(context.Background(), rot.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "the refused rotation left the token alive")
}

func TestRotate_CorruptScopesAreAStoreProblem(t *testing.T) {
	k, h := kit(t, nil)
	iss := k.Issue(t, nil)
	_, err := h.Writer.ExecContext(context.Background(), `UPDATE symbolon_tokens SET scopes = 'BAD' WHERE id = $1`, bare(iss.Token.ID))
	require.NoError(t, err)
	_, err = k.Service.Rotate(context.Background(), symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	require.NotErrorIs(t, err, symbolon.ErrInvalidRequest, "the caller did nothing wrong")
}

func TestRotate_RetriesAnIDCollisionAndChecksTheSubject(t *testing.T) {
	pattern := bytes.Repeat([]byte{9}, 64)
	rr := &replayReader{pattern: pattern, left: 4}
	k, _ := kit(t, func(c *symbolon.Config) { c.Rand = rr })
	first := k.Issue(t, nil)  // draws id 999… from the replay
	second := k.Issue(t, nil) // collides, retried with a fresh id
	rr.left = 2               // the rotation's first draw collides with first's id
	rot, err := k.Service.Rotate(context.Background(), symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: second.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.NoError(t, err)
	assert.NotEqual(t, first.Token.ID, rot.Token.ID)

	_, err = k.Service.Rotate(context.Background(), symbolon.RotateRequest{OrgID: storetest.OrgA, SubjectID: storetest.UserB, TokenID: rot.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.ErrorIs(t, err, symbolon.ErrNotFound, "another subject's token, when the caller scopes by subject")
}

func TestIssue_EntropyFailureIsAnOutage(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) { c.Rand = bytes.NewReader(nil) })
	_, err := k.Service.Issue(context.Background(), symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "n", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: k.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
}

func TestList_RefusesAnOversizedCursor(t *testing.T) {
	k, _ := kit(t, nil)
	_, err := k.Service.List(context.Background(), symbolon.ListRequest{OrgID: storetest.OrgA, Cursor: strings.Repeat("A", 65)})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
}

func TestVerify_TouchesAreBoundedPerToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hot.db")
	db := openDB(t, path, 5000)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
	k := storetest.NewKit(t, storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db}, nil)
	iss := k.Issue(t, nil)
	holder := openDB(t, path, 20)
	conn, err := holder.Conn(context.Background())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`)
	require.NoError(t, err)

	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, runtime.NumGoroutine()-base, 3, "one background write for the hot token, not one per request")
	_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
}

func TestVerify_PanickingObserverDoesNotCrashTheTouch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic.db")
	db := openDB(t, path, 300)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
	var calls atomic.Int32
	k := storetest.NewKit(t, storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db}, func(c *symbolon.Config) {
		c.Observer = observerFunc(func(_ context.Context, e symbolon.VerifyEvent) {
			if e.Outcome == symbolon.OutcomeTouchFailed {
				calls.Add(1)
				panic("observer bug")
			}
		})
	})
	iss := k.Issue(t, nil)
	holder := openDB(t, path, 20)
	conn, err := holder.Conn(context.Background())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`)
	require.NoError(t, err)
	_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return calls.Load() == 1 }, 5*time.Second, 20*time.Millisecond,
		"the late touch_failed reached the Observer, whose panic was contained")
	_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
}
