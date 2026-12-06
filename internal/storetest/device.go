// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/sqlstore"
)

func runDevice(t *testing.T, open func(t *testing.T) Harness) {
	t.Run("DeviceRecordRoundTrip", func(t *testing.T) { testDeviceRoundTrip(t, open(t)) })
	t.Run("DeviceUserCodeUniqueWhilePending", func(t *testing.T) { testDeviceUserCodeUnique(t, open(t)) })
	t.Run("DeviceDecisionIsGuarded", func(t *testing.T) { testDeviceDecideGuards(t, open(t)) })
	t.Run("DevicePollIsGuarded", func(t *testing.T) { testDevicePollGuards(t, open(t)) })
	t.Run("DeviceLifecycle", func(t *testing.T) { testDeviceLifecycle(t, open(t)) })
	t.Run("DeviceConcurrentDecisionHasOneWinner", func(t *testing.T) { testDeviceConcurrentDecide(t, open(t)) })
	t.Run("DeviceConcurrentPollsMintOnce", func(t *testing.T) { testDeviceConcurrentPoll(t, open(t)) })
	t.Run("DeviceOnEventIsAtomic", func(t *testing.T) { testDeviceOnEventAtomic(t, open(t)) })
	t.Run("DevicePurge", func(t *testing.T) { testDevicePurge(t, open(t)) })
	t.Run("DevicePendingPerSource", func(t *testing.T) { testDevicePendingPerSource(t, open(t)) })
}

// testDevicePendingPerSource: the per-source count sees only pending,
// unexpired grants of that exact source.
func testDevicePendingPerSource(t *testing.T, h Harness) {
	st := newStore(t, h)
	live := Epoch.Add(10 * time.Minute)
	rows := []symbolon.DeviceRecord{
		pendingDevice("src1", strings.Repeat("01", 32), live),
		pendingDevice("src2", strings.Repeat("02", 32), live),
		pendingDevice("src3", strings.Repeat("03", 32), Epoch.Add(-time.Minute)), // expired
		pendingDevice("src4", strings.Repeat("04", 32), live),
		pendingDevice("src5", strings.Repeat("05", 32), live),
	}
	sources := []string{"2001:db8::/64", "2001:db8::/64", "2001:db8::/64", "192.0.2.1", ""}
	for i := range rows {
		rows[i].RequestSource = sources[i]
	}
	rows[1].Status = symbolon.DeviceStatusDenied
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		for _, r := range rows {
			if err := tx.InsertDevice(ctx, r); err != nil {
				return err
			}
		}
		return nil
	}))
	count := func(src string) int64 {
		var n int64
		require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
			var err error
			n, err = tx.CountPendingDevicesFrom(ctx, src, Epoch)
			return err
		}))
		return n
	}
	assert.Equal(t, int64(1), count("2001:db8::/64"), "denied and expired grants do not count")
	assert.Equal(t, int64(1), count("192.0.2.1"))
	assert.Equal(t, int64(1), count(""), "the no-address source is a source")
	assert.Equal(t, int64(0), count("198.51.100.1"))
}

func deviceTx(t *testing.T, st *sqlstore.Store, fn func(ctx context.Context, tx symbolon.DeviceStoreTx) error) error {
	t.Helper()
	return st.Write(context.Background(), func(ctx context.Context, tx symbolon.StoreTx) error {
		dtx, ok := tx.(symbolon.DeviceStoreTx)
		require.True(t, ok, "sqlstore transactions implement the device contract")
		return fn(ctx, dtx)
	})
}

func fullDevice(id string) symbolon.DeviceRecord {
	tokExp := Epoch.Add(24 * time.Hour)
	decided := Epoch.Add(time.Minute)
	polled := Epoch.Add(2 * time.Minute)
	return symbolon.DeviceRecord{
		ID: id, HashAlg: symbolon.HashAlgSHA256, DeviceCodeHash: strings.Repeat("ab", 32),
		UserCodeHash: strings.Repeat("cd", 32), Status: symbolon.DeviceStatusConsumed, ClientID: "cli",
		ScopesRequested: "items:read items:write", NameHint: "ünïcode-host", RequestIP: "192.0.2.9", RequestSource: "192.0.2.9",
		OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, DecidedBy: UserA, ScopesApproved: "items:read",
		TokenName: "laptop", TokenExpiresAt: &tokExp, DecidedAt: &decided, IntervalS: 10, LastPollAt: &polled,
		CreatedAt: Epoch, ExpiresAt: Epoch.Add(10 * time.Minute), TokenID: "AAAAAAAAAAAA",
	}
}

func pendingDevice(id, userCodeHash string, expires time.Time) symbolon.DeviceRecord {
	return symbolon.DeviceRecord{
		ID: id, HashAlg: symbolon.HashAlgSHA256, DeviceCodeHash: strings.Repeat("ef", 32), UserCodeHash: userCodeHash,
		Status: symbolon.DeviceStatusPending, ClientID: "cli", ScopesRequested: "items:read",
		IntervalS: 5, CreatedAt: Epoch, ExpiresAt: expires,
	}
}

func testDeviceRoundTrip(t *testing.T, h Harness) {
	st := newStore(t, h)
	full := fullDevice("devicefull01")
	sparse := pendingDevice("devicesparse", strings.Repeat("01", 32), Epoch.Add(time.Hour))
	var gotFull, gotSparse symbolon.DeviceRecord
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		if err := tx.InsertDevice(ctx, full); err != nil {
			return err
		}
		if err := tx.InsertDevice(ctx, sparse); err != nil {
			return err
		}
		var err error
		if gotFull, err = tx.GetDevice(ctx, full.ID); err != nil {
			return err
		}
		gotSparse, err = tx.GetDevice(ctx, sparse.ID)
		return err
	}))
	assert.Equal(t, full, gotFull, "every column round-trips")
	assert.Equal(t, sparse, gotSparse, "optional columns read back empty, nil times stay nil")

	err := deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		_, err := tx.GetDevice(ctx, "nonexistent0")
		return err
	})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = st.DeviceByUserCode(context.Background(), strings.Repeat("99", 32), Epoch)
	require.ErrorIs(t, err, symbolon.ErrNotFound)
}

func testDeviceUserCodeUnique(t *testing.T, h Harness) {
	st := newStore(t, h)
	ctx := context.Background()
	code := strings.Repeat("aa", 32)
	ins := func(r symbolon.DeviceRecord) error {
		return deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error { return tx.InsertDevice(ctx, r) })
	}
	require.NoError(t, ins(pendingDevice("uniquecode01", code, Epoch.Add(time.Hour))))
	require.ErrorIs(t, ins(pendingDevice("uniquecode02", code, Epoch.Add(time.Hour))), symbolon.ErrDuplicateID,
		"a second pending grant with the same user code is refused")
	require.ErrorIs(t, ins(pendingDevice("uniquecode01", strings.Repeat("bb", 32), Epoch.Add(time.Hour))), symbolon.ErrDuplicateID,
		"an existing id is refused")

	got, err := st.DeviceByUserCode(ctx, code, Epoch)
	require.NoError(t, err)
	assert.Equal(t, "uniquecode01", got.ID)
	_, err = st.DeviceByUserCode(ctx, code, Epoch.Add(time.Hour))
	require.ErrorIs(t, err, symbolon.ErrNotFound, "an expired grant is not found")

	// Once decided, the code is free for a new pending grant.
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		_, err := tx.DecideDevice(ctx, symbolon.DeviceDecision{ID: "uniquecode01", Status: symbolon.DeviceStatusDenied, At: Epoch})
		return err
	}))
	require.NoError(t, ins(pendingDevice("uniquecode03", code, Epoch.Add(time.Hour))))
}

func testDeviceDecideGuards(t *testing.T, h Harness) {
	st := newStore(t, h)
	exp := Epoch.Add(time.Hour)
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		if err := tx.InsertDevice(ctx, pendingDevice("decidelive01", strings.Repeat("11", 32), exp)); err != nil {
			return err
		}
		return tx.InsertDevice(ctx, pendingDevice("decideexpd01", strings.Repeat("12", 32), Epoch.Add(time.Second)))
	}))
	approve := symbolon.DeviceDecision{
		Status: symbolon.DeviceStatusApproved, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA, DecidedBy: UserA,
		ScopesApproved: "items:read", TokenName: "n", TokenExpiresAt: &exp, At: Epoch,
	}
	decide := func(id string, d symbolon.DeviceDecision) int64 {
		var n int64
		require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
			d.ID = id
			var err error
			n, err = tx.DecideDevice(ctx, d)
			return err
		}))
		return n
	}
	late := approve
	late.At = Epoch.Add(time.Second)
	assert.Equal(t, int64(0), decide("decideexpd01", late), "an expired grant cannot be decided (at the microsecond)")
	assert.Equal(t, int64(1), decide("decidelive01", approve))
	deny := symbolon.DeviceDecision{Status: symbolon.DeviceStatusDenied, At: Epoch}
	assert.Equal(t, int64(0), decide("decidelive01", deny), "a decided grant is never decided again")

	var got symbolon.DeviceRecord
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		var err error
		got, err = tx.GetDevice(ctx, "decidelive01")
		return err
	}))
	assert.Equal(t, symbolon.DeviceStatusApproved, got.Status)
	assert.Equal(t, UserA, got.SubjectID)
	require.NotNil(t, got.TokenExpiresAt)
	assert.True(t, got.TokenExpiresAt.Equal(exp))
}

func testDevicePollGuards(t *testing.T, h Harness) {
	st := newStore(t, h)
	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		return tx.InsertDevice(ctx, pendingDevice("pollguard001", strings.Repeat("21", 32), Epoch.Add(time.Hour)))
	}))
	poll := func(interval int, notAfter, at time.Time) int64 {
		var n int64
		require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
			var err error
			n, err = tx.PollDevice(ctx, "pollguard001", interval, notAfter, at)
			return err
		}))
		return n
	}
	t0 := Epoch.Add(time.Minute)
	assert.Equal(t, int64(1), poll(5, t0.Add(-5*time.Second), t0), "the first poll is recorded")
	assert.Equal(t, int64(0), poll(5, t0.Add(-time.Microsecond), t0.Add(time.Second)), "a poll inside the interval is not")
	assert.Equal(t, int64(1), poll(5, t0, t0.Add(5*time.Second)), "a poll exactly one interval later is")
	assert.Equal(t, int64(0), poll(9, t0.Add(time.Hour), t0.Add(time.Hour)), "a stale interval never matches")

	require.NoError(t, deviceTx(t, st, func(ctx context.Context, tx symbolon.DeviceStoreTx) error {
		for range 20 {
			if err := tx.SlowDownDevice(ctx, "pollguard001", 5, 60, t0.Add(6*time.Second)); err != nil {
				return err
			}
		}
		g, err := tx.GetDevice(ctx, "pollguard001")
		if err != nil {
			return err
		}
		assert.Equal(t, 60, g.IntervalS, "slow_down is capped")
		require.NotNil(t, g.LastPollAt)
		assert.True(t, g.LastPollAt.Equal(t0.Add(6*time.Second)), "slow_down records the poll")
		if err := tx.SlowDownDevice(ctx, "pollguard001", 5, 60, t0.Add(time.Second)); err != nil {
			return err
		}
		g, err = tx.GetDevice(ctx, "pollguard001")
		if err != nil {
			return err
		}
		assert.True(t, g.LastPollAt.Equal(t0.Add(6*time.Second)), "a stale slow_down never moves the last poll back")
		return nil
	}))
}

// DeviceKit runs the device flow on a Kit.
type deviceFlow struct {
	k    Kit
	auth symbolon.DeviceAuthorization
}

func startDevice(t *testing.T, k Kit, mod func(*symbolon.StartDeviceRequest)) deviceFlow {
	t.Helper()
	req := symbolon.StartDeviceRequest{
		ClientID: "askur-cli", Scopes: []symbolon.Scope{ScopeRead, ScopeWrite}, NameHint: "build-box",
		RequestIP: "::ffff:198.51.100.4",
	}
	if mod != nil {
		mod(&req)
	}
	auth, err := k.Service.StartDevice(context.Background(), req)
	require.NoError(t, err)
	return deviceFlow{k: k, auth: auth}
}

func (f deviceFlow) approve(t *testing.T, mod func(*symbolon.ApproveDeviceRequest)) (symbolon.DeviceRequest, error) {
	t.Helper()
	req := symbolon.ApproveDeviceRequest{
		UserCode: f.auth.UserCode, GrantID: f.auth.GrantID, OrgID: OrgA, SubjectType: UserType, SubjectID: UserA,
		Actor: UserA, Name: "build-box", Scopes: []symbolon.Scope{ScopeRead}, ExpiresAt: f.k.Clock.Now().Add(30 * 24 * time.Hour),
	}
	if mod != nil {
		mod(&req)
	}
	return f.k.Service.ApproveDevice(context.Background(), req)
}

func (f deviceFlow) poll() (symbolon.Issued, error) {
	return f.k.Service.PollDevice(context.Background(), f.auth.DeviceCode.Reveal(), "askur-cli")
}

func testDeviceLifecycle(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	ctx := context.Background()
	f := startDevice(t, k, nil)
	assert.Regexp(t, `^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`, f.auth.UserCode)
	assert.True(t, strings.HasPrefix(f.auth.DeviceCode.Reveal(), PrefixDevice+"_"))
	assert.Equal(t, symbolon.DefaultDeviceInterval, f.auth.Interval)
	assert.True(t, f.auth.ExpiresAt.Equal(Epoch.Truncate(time.Microsecond).Add(symbolon.DefaultDeviceCodeLifetime)))

	_, err := f.poll()
	require.ErrorIs(t, err, symbolon.ErrAuthorizationPending)
	_, err = f.poll()
	require.ErrorIs(t, err, symbolon.ErrSlowDown, "a poll inside the interval")
	k.Clock.Advance(5 * time.Second)
	_, err = f.poll()
	require.ErrorIs(t, err, symbolon.ErrSlowDown, "the interval grew to 10 s")
	k.Clock.Advance(15 * time.Second)
	_, err = f.poll()
	require.ErrorIs(t, err, symbolon.ErrAuthorizationPending)

	// The page sees the request as the device sent it, typed sloppily.
	got, err := k.Service.LookupUserCode(ctx, " "+strings.ToLower(strings.ReplaceAll(f.auth.UserCode, "-", ""))+" ")
	require.NoError(t, err)
	assert.Equal(t, f.auth.GrantID, got.GrantID)
	assert.Equal(t, "askur-cli", got.ClientID)
	assert.Equal(t, symbolon.Scopes{ScopeRead, ScopeWrite}, got.Scopes)
	assert.Equal(t, "build-box", got.NameHint)
	assert.Equal(t, "198.51.100.4", got.RequestIP, "the address is stored normalised")

	_, err = f.approve(t, func(r *symbolon.ApproveDeviceRequest) {
		r.Scopes = []symbolon.Scope{ScopeRead, "items:answer"}
	})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "a scope the service does not grant")
	_, err = f.approve(t, nil)
	require.NoError(t, err)
	_, err = f.approve(t, nil)
	require.ErrorIs(t, err, symbolon.ErrNotFound, "an approved grant is no longer pending")
	_, err = k.Service.LookupUserCode(ctx, f.auth.UserCode)
	require.ErrorIs(t, err, symbolon.ErrNotFound)

	k.Clock.Advance(15 * time.Second)
	iss, err := f.poll()
	require.NoError(t, err)
	assert.Equal(t, symbolon.KindAgent, iss.Token.Kind)
	assert.Equal(t, UserA, iss.Token.SubjectID)
	assert.Equal(t, UserA, iss.Token.CreatedBy)
	assert.Equal(t, "askur-cli", iss.Token.ClientID)
	assert.Equal(t, symbolon.Scopes{ScopeRead}, iss.Token.Scopes, "only what the approver granted")
	assert.True(t, strings.HasPrefix(iss.Secret.Reveal(), PrefixAgent+"_"))

	p, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{AcceptKinds: []symbolon.Kind{symbolon.KindAgent}})
	require.NoError(t, err)
	assert.Equal(t, iss.Token.ID, p.TokenID)

	k.Clock.Advance(time.Minute)
	_, err = f.poll()
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a replayed device code never yields a second token")

	_, err = k.Service.Verify(ctx, f.auth.DeviceCode.Reveal(), symbolon.VerifyRequest{
		AcceptKinds: []symbolon.Kind{symbolon.KindDevice, symbolon.KindAgent},
	})
	require.ErrorIs(t, err, symbolon.ErrInvalid, "a device code is never a bearer token")
}

func testDeviceConcurrentDecide(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	f := startDevice(t, k, nil)
	const n = 8
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				_, results[i] = f.approve(t, nil)
				return
			}
			_, results[i] = k.Service.DenyDevice(context.Background(), symbolon.DenyDeviceRequest{
				UserCode: f.auth.UserCode, GrantID: f.auth.GrantID, OrgID: OrgA, SubjectID: UserA, Actor: UserA,
			})
		}()
	}
	wg.Wait()
	wins := 0
	for _, err := range results {
		if err == nil {
			wins++
			continue
		}
		require.ErrorIs(t, err, symbolon.ErrNotFound)
	}
	assert.Equal(t, 1, wins, "exactly one decision wins")
}

func testDeviceConcurrentPoll(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	f := startDevice(t, k, nil)
	_, err := f.approve(t, nil)
	require.NoError(t, err)
	const n = 8
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = f.poll()
		}()
	}
	wg.Wait()
	minted := 0
	for _, err := range results {
		if err == nil {
			minted++
			continue
		}
		if !errors.Is(err, symbolon.ErrSlowDown) && !errors.Is(err, symbolon.ErrInvalidGrant) {
			t.Fatalf("unexpected poll result: %v", err)
		}
	}
	assert.Equal(t, 1, minted, "concurrent polls of one approved grant mint exactly one token")
	page, err := k.Service.List(context.Background(), symbolon.ListRequest{OrgID: OrgA, Kinds: []symbolon.Kind{symbolon.KindAgent}})
	require.NoError(t, err)
	assert.Len(t, page.Items, 1, "and store exactly one")
}

func testDeviceOnEventAtomic(t *testing.T, h Harness) {
	var mu sync.Mutex
	var events []symbolon.Event
	reject := symbolon.EventType("")
	k := NewKit(t, h, func(c *symbolon.Config) {
		c.OnEvent = func(_ context.Context, _ symbolon.Executor, e symbolon.Event) error {
			mu.Lock()
			defer mu.Unlock()
			if e.Type == reject {
				return errors.New("host refused")
			}
			events = append(events, e)
			return nil
		}
	})
	f := startDevice(t, k, nil)

	reject = symbolon.EventDeviceApproved
	_, err := f.approve(t, nil)
	require.Error(t, err)
	_, err = k.Service.LookupUserCode(context.Background(), f.auth.UserCode)
	require.NoError(t, err, "a refused approval leaves the grant pending")

	reject = symbolon.EventIssued
	_, err = f.approve(t, nil)
	require.NoError(t, err)
	_, err = f.poll()
	require.Error(t, err)
	page, err := k.Service.List(context.Background(), symbolon.ListRequest{OrgID: OrgA})
	require.NoError(t, err)
	assert.Empty(t, page.Items, "a refused issue stores no token")

	reject = ""
	k.Clock.Advance(time.Minute)
	iss, err := f.poll()
	require.NoError(t, err, "the grant is still approved and exchangeable")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, events, 2)
	assert.Equal(t, symbolon.EventDeviceApproved, events[0].Type)
	assert.Equal(t, f.auth.GrantID, events[0].GrantID)
	assert.Equal(t, "askur-cli", events[0].ClientID)
	assert.Equal(t, symbolon.Scopes{ScopeRead}, events[0].Scopes)
	assert.Equal(t, symbolon.EventIssued, events[1].Type)
	assert.Equal(t, iss.Token.ID, events[1].TokenID)
	assert.Equal(t, f.auth.GrantID, events[1].GrantID)
	assert.Equal(t, UserA, events[1].Actor)
}

func testDevicePurge(t *testing.T, h Harness) {
	k := NewKit(t, h, nil)
	ctx := context.Background()
	old := startDevice(t, k, nil)
	k.Clock.Advance(time.Hour)
	fresh := startDevice(t, k, nil)

	n, err := k.Service.PurgeDeviceGrants(ctx, k.Clock.Now())
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "only the expired grant goes")
	_, err = old.poll()
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant, "a purged grant is unknown")
	_, err = fresh.poll()
	require.ErrorIs(t, err, symbolon.ErrAuthorizationPending)
}
