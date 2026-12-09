// SPDX-License-Identifier: Apache-2.0

// Package storetest is the conformance suite every symbolon store passes on
// every dialect: the store contract itself, the Service rules that depend
// on the store (atomic rotation, OnEvent rollback, fail-closed lookups),
// and Migrate. It stays internal until a second Store implementation
// exists, so the interface is not frozen by accident.
package storetest

import (
	"context"
	"database/sql"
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
	"github.com/vaudience/symbolon/sqlstore"
)

// Harness is one migrated database.
type Harness struct {
	Dialect sqlstore.Dialect
	// Writer and Reader are the handles the store uses; Reader may equal
	// Writer.
	Writer *sql.DB
	Reader *sql.DB
	// Fresh opens another, empty and unmigrated database of the same kind,
	// for the Migrate tests. The suite closes nothing it did not open.
	Fresh func(t *testing.T) *sql.DB
}

// Fixed test identities: synthetic, canonical UUID v4.
const (
	OrgA     = "11111111-1111-4111-8111-111111111111"
	OrgB     = "22222222-2222-4222-8222-222222222222"
	UserA    = "33333333-3333-4333-8333-333333333333"
	UserB    = "44444444-4444-4444-8444-444444444444"
	UserType = "user"

	PrefixPAT     = "sym_pat"
	PrefixAgent   = "sym_agt"
	PrefixRefresh = "sym_rt"
	PrefixDevice  = "sym_dvc"
	PrefixAccess  = "sym_at"
	PrefixCode    = "sym_cod"

	ScopeRead  symbolon.Scope = "items:read"
	ScopeWrite symbolon.Scope = "items:write"
)

// Epoch is the test clock's start: a fixed instant with sub-millisecond
// digits, so precision bugs show.
var Epoch = time.Date(2026, time.March, 4, 10, 20, 30, 123456000, time.UTC)

// Clock is a settable clock, safe for concurrent use.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock starts at Epoch.
func NewClock() *Clock { return &Clock{now: Epoch} }

// Now returns the current test time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Recorder is an Observer that keeps every event.
type Recorder struct {
	mu     sync.Mutex
	events []symbolon.VerifyEvent
}

// ObserveVerify implements symbolon.Observer.
func (r *Recorder) ObserveVerify(_ context.Context, e symbolon.VerifyEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// Outcomes returns the outcomes seen so far, in order.
func (r *Recorder) Outcomes() []symbolon.Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]symbolon.Outcome, len(r.events))
	for i, e := range r.events {
		out[i] = e.Outcome
	}
	return out
}

// Last returns the most recent outcome, or "".
func (r *Recorder) Last() symbolon.Outcome {
	o := r.Outcomes()
	if len(o) == 0 {
		return ""
	}
	return o[len(o)-1]
}

// Kit is a Service over a store, with its clock and observer.
type Kit struct {
	Service  *symbolon.Service
	Store    *sqlstore.Store
	Clock    *Clock
	Observer *Recorder
}

// NewKit builds a Service over h. tweak may adjust the Config.
func NewKit(t *testing.T, h Harness, tweak func(*symbolon.Config)) Kit {
	t.Helper()
	st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: h.Writer, Reader: h.Reader})
	require.NoError(t, err)
	k := Kit{Store: st, Clock: NewClock(), Observer: &Recorder{}}
	cfg := symbolon.Config{
		Store: st,
		Kinds: map[symbolon.Kind]symbolon.Format{
			symbolon.KindPAT: {Prefix: PrefixPAT}, symbolon.KindAgent: {Prefix: PrefixAgent},
			symbolon.KindRefresh: {Prefix: PrefixRefresh}, symbolon.KindDevice: {Prefix: PrefixDevice},
			symbolon.KindAccess: {Prefix: PrefixAccess}, symbolon.KindAuthCode: {Prefix: PrefixCode},
		},
		Scopes:      []symbolon.Scope{ScopeRead, ScopeWrite},
		MaxLifetime: 90 * 24 * time.Hour,
		RecordIP:    true,
		Observer:    k.Observer,
		Clock:       k.Clock.Now,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	k.Service, err = symbolon.New(cfg)
	require.NoError(t, err)
	return k
}

// Issue issues a PAT for UserA in OrgA.
func (k Kit) Issue(t *testing.T, mod func(*symbolon.IssueRequest)) symbolon.Issued {
	t.Helper()
	req := symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA,
		Name: "laptop", Scopes: []symbolon.Scope{ScopeRead}, ExpiresAt: k.Clock.Now().Add(24 * time.Hour),
	}
	if mod != nil {
		mod(&req)
	}
	iss, err := k.Service.Issue(context.Background(), req)
	require.NoError(t, err)
	return iss
}

// Run runs the suite. open returns a fresh, migrated database per call.
func Run(t *testing.T, open func(t *testing.T) Harness) {
	t.Run("RecordRoundTrip", func(t *testing.T) { testRecordRoundTrip(t, open(t)) })
	t.Run("InsertNeverOverwrites", func(t *testing.T) { testInsertNeverOverwrites(t, open(t)) })
	t.Run("GetMissingIsNotFound", func(t *testing.T) { testGetMissing(t, open(t)) })
	t.Run("TouchWritesOnlyWhenStale", func(t *testing.T) { testTouch(t, open(t)) })
	t.Run("RevokeIsGuarded", func(t *testing.T) { testRevokeGuards(t, open(t)) })
	t.Run("ListPagesByKeyset", func(t *testing.T) { testList(t, open(t)) })
	t.Run("WriteRollsBack", func(t *testing.T) { testWriteRollsBack(t, open(t)) })
	t.Run("Lifecycle", func(t *testing.T) { testLifecycle(t, open(t)) })
	t.Run("ConcurrentRotateHasOneWinner", func(t *testing.T) { testConcurrentRotate(t, open(t)) })
	t.Run("ConcurrentVerifyTouchesOnce", func(t *testing.T) { testConcurrentVerify(t, open(t)) })
	t.Run("OnEventIsAtomic", func(t *testing.T) { testOnEventAtomic(t, open(t)) })
	t.Run("ExpiryAtMicrosecond", func(t *testing.T) { testExpiryPrecision(t, open(t)) })
	t.Run("CrossOrgIsNotFound", func(t *testing.T) { testCrossOrg(t, open(t)) })
	t.Run("ClosedStoreFailsClosed", func(t *testing.T) { testClosedStore(t, open(t)) })
	t.Run("CanceledIsNotAnOutage", func(t *testing.T) { testCanceled(t, open(t)) })
	t.Run("PurgeSubject", func(t *testing.T) { testPurgeSubject(t, open(t)) })
	t.Run("Migrate", func(t *testing.T) { testMigrate(t, open(t)) })
	runDevice(t, open)
	runOAuth(t, open)
}

func fullRecord(id string) symbolon.Record {
	used := Epoch.Add(time.Minute)
	revoked := Epoch.Add(2 * time.Minute)
	return symbolon.Record{
		ID: id, Kind: symbolon.KindAgent, Prefix: PrefixAgent, HashAlg: symbolon.HashAlgSHA256,
		Hash: strings.Repeat("ab", 32), Name: "ünïcode name", SubjectType: "agent", SubjectID: UserB, OrgID: OrgA,
		CreatedBy: UserA, ClientID: "client-1", Resource: "https://api.example.com/", FamilyID: "fam-1",
		Metadata: `{"k":"v"}`, Scopes: "items:read items:write", CreatedAt: Epoch, ExpiresAt: Epoch.Add(time.Hour),
		LastUsedAt: &used, LastUsedIP: "192.0.2.1", RevokedAt: &revoked, RevokedReason: "admin", ReplacedBy: "AAAAAAAAAAAA",
	}
}

func insert(t *testing.T, st *sqlstore.Store, r symbolon.Record) error {
	t.Helper()
	return st.Write(context.Background(), func(ctx context.Context, tx symbolon.StoreTx) error {
		return tx.Insert(ctx, r)
	})
}

func newStore(t *testing.T, h Harness) *sqlstore.Store {
	t.Helper()
	st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: h.Writer, Reader: h.Reader})
	require.NoError(t, err)
	return st
}

func testRecordRoundTrip(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	full := fullRecord("fullfullfull")
	require.NoError(t, insert(t, st, full))
	got, err := st.Get(ctx, full.ID)
	require.NoError(t, err)
	assert.Equal(t, full, got, "every column round-trips, times to the microsecond in UTC")

	sparse := symbolon.Record{
		ID: "sparsesparse", Kind: symbolon.KindPAT, Prefix: PrefixPAT, HashAlg: 1, Hash: strings.Repeat("cd", 32),
		Name: "n", SubjectType: UserType, SubjectID: UserA, OrgID: OrgA, Scopes: "items:read",
		CreatedAt: Epoch, ExpiresAt: Epoch.Add(time.Hour),
	}
	require.NoError(t, insert(t, st, sparse))
	got, err = st.Get(ctx, sparse.ID)
	require.NoError(t, err)
	assert.Equal(t, sparse, got, "optional columns read back empty, nil times stay nil")
}

func testInsertNeverOverwrites(t *testing.T, h Harness) {
	st := newStore(t, h)
	first := fullRecord("dupdupdupdup")
	require.NoError(t, insert(t, st, first))
	second := first
	second.Hash, second.OrgID = strings.Repeat("00", 32), OrgB
	require.ErrorIs(t, insert(t, st, second), symbolon.ErrDuplicateID)
	got, err := st.Get(context.Background(), first.ID)
	require.NoError(t, err)
	assert.Equal(t, first, got, "the first row is untouched")
}

func testGetMissing(t *testing.T, h Harness) {
	st := newStore(t, h)
	_, err := st.Get(context.Background(), "nonexistent0")
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	err = st.Write(context.Background(), func(ctx context.Context, tx symbolon.StoreTx) error {
		_, err := tx.Get(ctx, "nonexistent0")
		return err
	})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
}

// installTouchCounter adds a test-only trigger that counts every row
// update of last_used_at, so throttling is measured in the database rather
// than inferred from timestamps.
func installTouchCounter(t *testing.T, h Harness) func() int {
	t.Helper()
	ctx := context.Background()
	stmts := []string{
		`CREATE TABLE test_touch_writes (n INTEGER NOT NULL)`,
		`INSERT INTO test_touch_writes (n) VALUES (0)`,
	}
	if h.Dialect == sqlstore.DialectPostgres {
		stmts = append(stmts,
			`CREATE FUNCTION test_count_touch() RETURNS trigger AS $$
BEGIN UPDATE test_touch_writes SET n = n + 1; RETURN NULL; END $$ LANGUAGE plpgsql`,
			`CREATE TRIGGER test_count_touch AFTER UPDATE OF last_used_at ON symbolon_tokens
FOR EACH ROW EXECUTE FUNCTION test_count_touch()`)
	} else {
		stmts = append(stmts, `CREATE TRIGGER test_count_touch AFTER UPDATE OF last_used_at ON symbolon_tokens
BEGIN UPDATE test_touch_writes SET n = n + 1; END`)
	}
	for _, s := range stmts {
		_, err := h.Writer.ExecContext(ctx, s)
		require.NoError(t, err)
	}
	return func() int {
		var n int
		require.NoError(t, h.Writer.QueryRowContext(ctx, `SELECT n FROM test_touch_writes`).Scan(&n))
		return n
	}
}

func testTouch(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	writes := installTouchCounter(t, h)
	r := fullRecord("touchtouch01")
	r.LastUsedAt, r.LastUsedIP, r.RevokedAt, r.RevokedReason = nil, "", nil, ""
	require.NoError(t, insert(t, st, r))

	at := Epoch.Add(10 * time.Minute)
	require.NoError(t, st.Touch(ctx, r.ID, at, "198.51.100.7", at.Add(-time.Minute)))
	assert.Equal(t, 1, writes(), "an empty last_used_at is stale")
	got, err := st.Get(ctx, r.ID)
	require.NoError(t, err)
	require.NotNil(t, got.LastUsedAt)
	assert.True(t, got.LastUsedAt.Equal(at))
	assert.Equal(t, "198.51.100.7", got.LastUsedIP)

	require.NoError(t, st.Touch(ctx, r.ID, at.Add(30*time.Second), "", at.Add(-30*time.Second)))
	assert.Equal(t, 1, writes(), "a fresh value is not rewritten")

	later := at.Add(2 * time.Minute)
	require.NoError(t, st.Touch(ctx, r.ID, later, "", later.Add(-time.Minute)))
	assert.Equal(t, 2, writes())
	got, err = st.Get(ctx, r.ID)
	require.NoError(t, err)
	assert.True(t, got.LastUsedAt.Equal(later))
	assert.Empty(t, got.LastUsedIP, "an empty address is stored as NULL")

	require.NoError(t, st.Touch(ctx, "nonexistent0", later, "", later), "touching a missing row is not an error")
}

func testRevokeGuards(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	mk := func(id, org, subject string, expires time.Time) {
		r := fullRecord(id)
		r.OrgID, r.SubjectID, r.ExpiresAt = org, subject, expires
		r.RevokedAt, r.RevokedReason, r.ReplacedBy = nil, "", ""
		require.NoError(t, insert(t, st, r))
	}
	live := Epoch.Add(time.Hour)
	mk("revokeaaaaa1", OrgA, UserA, live)
	mk("revokeaaaaa2", OrgA, UserA, live)
	mk("revokeaaaab1", OrgA, UserB, live)
	mk("revokeaaexp1", OrgA, UserA, Epoch.Add(-time.Second))
	mk("revokebbbbb1", OrgB, UserA, live)

	revoke := func(q symbolon.RevokeQuery) int64 {
		var n int64
		require.NoError(t, st.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
			var err error
			n, err = tx.Revoke(ctx, q)
			return err
		}))
		return n
	}
	at := Epoch
	assert.Equal(t, int64(0), revoke(symbolon.RevokeQuery{OrgID: OrgB, TokenID: "revokeaaaaa1", At: at, Reason: symbolon.ReasonUser}),
		"another org's token is not revoked")
	assert.Equal(t, int64(0), revoke(symbolon.RevokeQuery{OrgID: OrgA, SubjectID: UserB, TokenID: "revokeaaaaa1", At: at, Reason: symbolon.ReasonUser}),
		"another subject's token is not revoked")
	assert.Equal(t, int64(1), revoke(symbolon.RevokeQuery{OrgID: OrgA, SubjectID: UserA, TokenID: "revokeaaaaa1", At: at, Reason: symbolon.ReasonUser}))
	assert.Equal(t, int64(0), revoke(symbolon.RevokeQuery{OrgID: OrgA, TokenID: "revokeaaaaa1", At: at.Add(time.Hour), Reason: symbolon.ReasonAdmin}),
		"a second revocation changes nothing")
	got, err := st.Get(ctx, "revokeaaaaa1")
	require.NoError(t, err)
	require.NotNil(t, got.RevokedAt)
	assert.True(t, got.RevokedAt.Equal(at), "the first revocation is kept")
	assert.Equal(t, string(symbolon.ReasonUser), got.RevokedReason)

	now := Epoch
	assert.Equal(t, int64(0), revoke(symbolon.RevokeQuery{OrgID: OrgA, TokenID: "revokeaaexp1", At: at, Reason: symbolon.ReasonRotated, NotExpiredAt: &now}),
		"the expiry bound excludes expired tokens")
	assert.Equal(t, int64(1), revoke(symbolon.RevokeQuery{OrgID: OrgA, TokenID: "revokeaaaaa2", At: at, Reason: symbolon.ReasonRotated, ReplacedBy: "replacement1", NotExpiredAt: &now}))
	got, err = st.Get(ctx, "revokeaaaaa2")
	require.NoError(t, err)
	assert.Equal(t, "replacement1", got.ReplacedBy)

	assert.Equal(t, int64(2), revoke(symbolon.RevokeQuery{OrgID: OrgA, At: at, Reason: symbolon.ReasonOffboarded}),
		"revoke-all takes the remaining live and expired tokens of the org, nothing of org B")
	got, err = st.Get(ctx, "revokebbbbb1")
	require.NoError(t, err)
	assert.Nil(t, got.RevokedAt)
}

func testList(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	// Three tokens share one created_at, so the id breaks the tie.
	type row struct {
		id      string
		kind    symbolon.Kind
		subject string
		org     string
		at      time.Duration
		revoked bool
	}
	rows := []row{
		{"listaaaaaaa3", symbolon.KindPAT, UserA, OrgA, 0, false},
		{"listaaaaaaa1", symbolon.KindPAT, UserA, OrgA, 0, false},
		{"listaaaaaaa2", symbolon.KindAgent, UserB, OrgA, 0, false},
		{"listaaaaaaa4", symbolon.KindPAT, UserA, OrgA, time.Microsecond, true},
		{"listaaaaaaa5", symbolon.KindRefresh, UserA, OrgA, time.Second, false},
		{"listbbbbbbb1", symbolon.KindPAT, UserA, OrgB, 0, false},
	}
	for _, r := range rows {
		rec := fullRecord(r.id)
		rec.Kind, rec.SubjectID, rec.OrgID, rec.CreatedAt = r.kind, r.subject, r.org, Epoch.Add(r.at)
		rec.RevokedAt, rec.RevokedReason = nil, ""
		if r.revoked {
			at := Epoch
			rec.RevokedAt, rec.RevokedReason = &at, "user"
		}
		require.NoError(t, insert(t, st, rec))
	}
	ids := func(q symbolon.ListQuery) []string {
		recs, err := st.List(ctx, q)
		require.NoError(t, err)
		out := make([]string, len(recs))
		for i, r := range recs {
			out[i] = r.ID
		}
		return out
	}
	assert.Equal(t, []string{"listaaaaaaa1", "listaaaaaaa2", "listaaaaaaa3", "listaaaaaaa5"},
		ids(symbolon.ListQuery{OrgID: OrgA, Limit: 10}), "revoked tokens are hidden, order is (created_at, id)")
	assert.Equal(t, []string{"listaaaaaaa1", "listaaaaaaa2", "listaaaaaaa3", "listaaaaaaa4", "listaaaaaaa5"},
		ids(symbolon.ListQuery{OrgID: OrgA, IncludeRevoked: true, Limit: 10}))
	assert.Equal(t, []string{"listaaaaaaa1", "listaaaaaaa3", "listaaaaaaa5"},
		ids(symbolon.ListQuery{OrgID: OrgA, SubjectID: UserA, Limit: 10}))
	assert.Equal(t, []string{"listaaaaaaa2", "listaaaaaaa5"},
		ids(symbolon.ListQuery{OrgID: OrgA, Kinds: []symbolon.Kind{symbolon.KindAgent, symbolon.KindRefresh}, Limit: 10}))
	assert.Equal(t, []string{"listaaaaaaa1", "listaaaaaaa2"}, ids(symbolon.ListQuery{OrgID: OrgA, Limit: 2}))
	assert.Equal(t, []string{"listaaaaaaa3", "listaaaaaaa4"},
		ids(symbolon.ListQuery{OrgID: OrgA, IncludeRevoked: true, Limit: 2, AfterCreatedAt: Epoch, AfterID: "listaaaaaaa2"}),
		"the keyset continues inside a shared created_at")
	assert.Equal(t, []string{"listbbbbbbb1"}, ids(symbolon.ListQuery{OrgID: OrgB, Limit: 10}))
	assert.Empty(t, ids(symbolon.ListQuery{OrgID: OrgA, Kinds: []symbolon.Kind{symbolon.KindDevice}, Limit: 10}))
}

var errTest = errors.New("test: fn failed")

func testWriteRollsBack(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	r := fullRecord("rollback0001")
	err := st.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		require.NoError(t, tx.Insert(ctx, r))
		return errTest
	})
	require.ErrorIs(t, err, errTest)
	_, err = st.Get(ctx, r.ID)
	require.ErrorIs(t, err, symbolon.ErrNotFound, "an error rolls the insert back")

	require.Panics(t, func() {
		_ = st.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
			require.NoError(t, tx.Insert(ctx, r))
			panic("test panic")
		})
	})
	_, err = st.Get(ctx, r.ID)
	require.ErrorIs(t, err, symbolon.ErrNotFound, "a panic rolls the insert back")

	cctx, cancel := context.WithCancel(ctx)
	err = st.Write(cctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		require.NoError(t, tx.Insert(ctx, r))
		cancel()
		return ctx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	_, err = st.Get(ctx, r.ID)
	require.ErrorIs(t, err, symbolon.ErrNotFound, "a cancellation rolls the insert back")
	// The connection went back to the pool clean: the next write works.
	require.NoError(t, insert(t, st, r))
}

func testLifecycle(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	ctx := context.Background()
	iss := k.Issue(t, func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{ScopeWrite, ScopeRead} })
	raw := iss.Secret.Reveal()
	require.True(t, strings.HasPrefix(raw, PrefixPAT+"_"))

	p, err := k.Service.Verify(ctx, raw, symbolon.VerifyRequest{ClientIP: "::ffff:192.0.2.9"})
	require.NoError(t, err)
	assert.Equal(t, iss.Token.ID, p.TokenID)
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, p.Scopes)
	// The last-used write may finish after Verify returned.
	assert.Eventually(t, func() bool {
		tok, err := k.Store.Get(ctx, strings.TrimPrefix(iss.Token.ID, symbolon.TokenIDPrefix))
		return err == nil && tok.LastUsedIP == "192.0.2.9"
	}, 5*time.Second, 10*time.Millisecond, "a v4-mapped address is stored unmapped")

	k.Clock.Advance(time.Hour)
	rot, err := k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: OrgA, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.NoError(t, err)
	_, err = k.Service.Verify(ctx, raw, symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)
	assert.Equal(t, symbolon.OutcomeRevoked, k.Observer.Last())
	old, err := k.Store.Get(ctx, strings.TrimPrefix(iss.Token.ID, symbolon.TokenIDPrefix))
	require.NoError(t, err)
	assert.Equal(t, strings.TrimPrefix(rot.Token.ID, symbolon.TokenIDPrefix), old.ReplacedBy)
	assert.Equal(t, string(symbolon.ReasonRotated), old.RevokedReason)

	_, err = k.Service.Verify(ctx, rot.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err)
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, TokenID: rot.Token.ID, Reason: symbolon.ReasonUser}))
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, TokenID: rot.Token.ID, Reason: symbolon.ReasonAdmin}),
		"revoking twice is idempotent")
	_, err = k.Service.Verify(ctx, rot.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid)

	a := k.Issue(t, nil)
	b := k.Issue(t, nil)
	other := k.Issue(t, func(r *symbolon.IssueRequest) { r.SubjectID = UserB })
	n, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, SubjectID: UserA, Reason: symbolon.ReasonOffboarded})
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	for _, iss := range []symbolon.Issued{a, b} {
		_, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
		require.ErrorIs(t, err, symbolon.ErrInvalid)
	}
	_, err = k.Service.Verify(ctx, other.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "another subject's token survives an offboarding")

	page, err := k.Service.List(ctx, symbolon.ListRequest{OrgID: OrgA, IncludeRevoked: true, Limit: 2})
	require.NoError(t, err)
	require.Len(t, page.Items, 2)
	require.NotEmpty(t, page.NextCursor)
	seen := len(page.Items)
	for page.NextCursor != "" {
		page, err = k.Service.List(ctx, symbolon.ListRequest{OrgID: OrgA, IncludeRevoked: true, Limit: 2, Cursor: page.NextCursor})
		require.NoError(t, err)
		seen += len(page.Items)
	}
	assert.Equal(t, 5, seen, "paging visits every token once")
}

func testConcurrentRotate(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	iss := k.Issue(t, nil)
	const callers = 12
	var wins, revoked atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := k.Service.Rotate(context.Background(), symbolon.RotateRequest{
				OrgID: OrgA, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour),
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, symbolon.ErrRevoked):
				revoked.Add(1)
			default:
				t.Errorf("unexpected rotate error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load(), "exactly one rotation wins")
	assert.Equal(t, int32(callers-1), revoked.Load())
	page, err := k.Service.List(context.Background(), symbolon.ListRequest{OrgID: OrgA})
	require.NoError(t, err)
	assert.Len(t, page.Items, 1, "one live replacement exists")
}

func testConcurrentVerify(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	writes := installTouchCounter(t, h)
	iss := k.Issue(t, nil)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, writes(), "concurrent verifications write last-used once per interval")
	k.Clock.Advance(symbolon.DefaultLastUsedInterval + time.Microsecond)
	_, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err)
	assert.Equal(t, 2, writes())
}

func testOnEventAtomic(t *testing.T, h Harness) {
	ctx := context.Background()
	_, err := h.Writer.ExecContext(ctx, `CREATE TABLE test_audit (token_id TEXT NOT NULL, event TEXT NOT NULL)`)
	require.NoError(t, err)
	var fail atomic.Bool
	k := NewKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(ctx context.Context, ex symbolon.Executor, e symbolon.Event) error {
			if _, err := ex.ExecContext(ctx, `INSERT INTO test_audit (token_id, event) VALUES ($1, $2)`, e.TokenID, string(e.Type)); err != nil {
				return err
			}
			if fail.Load() {
				return errTest
			}
			return nil
		}
	})
	audit := func() int {
		var n int
		require.NoError(t, h.Writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM test_audit`).Scan(&n))
		return n
	}
	iss := k.Issue(t, nil)
	assert.Equal(t, 1, audit(), "the audit row commits with the token")

	fail.Store(true)
	_, err = k.Service.Issue(ctx, symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, Name: "x",
		Scopes: []symbolon.Scope{ScopeRead}, ExpiresAt: k.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, errTest, "the host's own error comes back")
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: OrgA, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.ErrorIs(t, err, errTest)
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, TokenID: iss.Token.ID, Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, errTest)
	_, err = k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgA, Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, errTest)
	assert.Equal(t, 1, audit(), "no audit row survives a rejected change")

	_, err = k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "every rejected change was rolled back: the token is live and unrotated")
	page, err := k.Service.List(ctx, symbolon.ListRequest{OrgID: OrgA, IncludeRevoked: true})
	require.NoError(t, err)
	assert.Len(t, page.Items, 1, "the rejected Issue and Rotate left no row")
}

func testExpiryPrecision(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	exp := k.Clock.Now().Add(time.Hour)
	iss := k.Issue(t, func(r *symbolon.IssueRequest) { r.ExpiresAt = exp.Add(789 * time.Nanosecond) })
	assert.True(t, iss.Token.ExpiresAt.Equal(exp), "expiry is truncated to the microsecond the database keeps")
	k.Clock.Advance(time.Hour - time.Microsecond)
	_, err := k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "one microsecond before expiry")
	k.Clock.Advance(time.Microsecond)
	_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "at expires_at the token is expired")
	assert.Equal(t, symbolon.OutcomeExpired, k.Observer.Last())
}

func testCrossOrg(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	ctx := context.Background()
	iss := k.Issue(t, nil)
	err := k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgB, TokenID: iss.Token.ID, Reason: symbolon.ReasonAdmin})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	err = k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: OrgA, SubjectID: UserB, TokenID: iss.Token.ID, Reason: symbolon.ReasonUser})
	require.ErrorIs(t, err, symbolon.ErrNotFound, "another subject's token, when the caller scopes by subject")
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: OrgB, TokenID: iss.Token.ID, ExpiresAt: k.Clock.Now().Add(time.Hour)})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	page, err := k.Service.List(ctx, symbolon.ListRequest{OrgID: OrgB, IncludeRevoked: true})
	require.NoError(t, err)
	assert.Empty(t, page.Items)
	n, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: OrgB, Reason: symbolon.ReasonAdmin})
	require.NoError(t, err)
	assert.Zero(t, n)
	_, err = k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "nothing org B did reached org A's token")
}

func testClosedStore(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	iss := k.Issue(t, nil)
	// A store whose handles are closed: every call fails as an outage.
	db := h.Fresh(t)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, h.Dialect))
	require.NoError(t, db.Close())
	dead := NewKit(t, Harness{Dialect: h.Dialect, Writer: db, Reader: db}, nil)
	_, err := dead.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "an unreadable store never authenticates")
	assert.Equal(t, symbolon.OutcomeUnavailable, dead.Observer.Last())
	_, err = dead.Service.Issue(context.Background(), symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, Name: "x",
		Scopes: []symbolon.Scope{ScopeRead}, ExpiresAt: dead.Clock.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	err = dead.Store.Check(context.Background())
	require.Error(t, err)
	require.NotErrorIs(t, err, symbolon.ErrSchemaOutdated, "an outage is not reported as an old schema")
}

func testCanceled(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	iss := k.Issue(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, symbolon.ErrUnavailable, "a client that left is not an outage")
	assert.Equal(t, symbolon.OutcomeCanceled, k.Observer.Last())
}

func testMigrate(t *testing.T, h Harness) {
	ctx := context.Background()
	t.Run("Concurrent", func(t *testing.T) {
		db := h.Fresh(t)
		v, err := sqlstore.SchemaVersion(ctx, db, h.Dialect)
		require.NoError(t, err)
		assert.Zero(t, v, "an untouched database is version 0")
		st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: db})
		require.NoError(t, err)
		require.ErrorIs(t, st.Check(ctx), symbolon.ErrSchemaOutdated)

		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- sqlstore.Migrate(ctx, db, h.Dialect)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		v, err = sqlstore.SchemaVersion(ctx, db, h.Dialect)
		require.NoError(t, err)
		assert.Equal(t, sqlstore.SchemaVersionLatest, v)
		require.NoError(t, st.Check(ctx))
		var rows int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM symbolon_schema_version`).Scan(&rows))
		assert.Equal(t, sqlstore.SchemaVersionLatest, rows, "each version is recorded once")
	})
	t.Run("BesideHostTables", func(t *testing.T) {
		db := h.Fresh(t)
		_, err := db.ExecContext(ctx, `CREATE TABLE host_things (id TEXT PRIMARY KEY)`)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `INSERT INTO host_things (id) VALUES ('a')`)
		require.NoError(t, err)
		require.NoError(t, sqlstore.Migrate(ctx, db, h.Dialect))
		require.NoError(t, sqlstore.Migrate(ctx, db, h.Dialect), "Migrate is idempotent")
		var n int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_things`).Scan(&n))
		assert.Equal(t, 1, n, "host tables are untouched")
	})
	t.Run("NewerDatabaseIsNotMigrated", func(t *testing.T) {
		db := h.Fresh(t)
		require.NoError(t, sqlstore.Migrate(ctx, db, h.Dialect))
		_, err := db.ExecContext(ctx, `INSERT INTO symbolon_schema_version (version, applied_at) VALUES ($1, $2)`,
			sqlstore.SchemaVersionLatest+1, Epoch.Format("2006-01-02T15:04:05.000000Z"))
		require.NoError(t, err)
		require.ErrorIs(t, sqlstore.Migrate(ctx, db, h.Dialect), sqlstore.ErrSchemaNewer)
		st, err := sqlstore.New(sqlstore.Options{Dialect: h.Dialect, Writer: db})
		require.NoError(t, err)
		require.NoError(t, st.Check(ctx), "a newer schema still serves: migrations only add")
	})
	t.Run("InvalidOptions", func(t *testing.T) {
		require.ErrorIs(t, sqlstore.Migrate(ctx, nil, h.Dialect), symbolon.ErrInvalidConfig)
		require.ErrorIs(t, sqlstore.Migrate(ctx, h.Writer, "oracle"), symbolon.ErrInvalidConfig)
		_, err := sqlstore.SchemaVersion(ctx, nil, h.Dialect)
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
	})
}

// Describe names a harness variant in test output.
func Describe(d sqlstore.Dialect, variant string) string { return fmt.Sprintf("%s/%s", d, variant) }
