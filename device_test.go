// SPDX-License-Identifier: Apache-2.0

package symbolon_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/sqlstore"
)

func deviceStart(ctx context.Context, s *symbolon.Service, scopes ...symbolon.Scope) (symbolon.DeviceAuthorization, error) {
	if len(scopes) == 0 {
		scopes = []symbolon.Scope{storetest.ScopeRead, storetest.ScopeWrite}
	}
	return s.StartDevice(ctx, symbolon.StartDeviceRequest{ClientID: "askur-cli", Scopes: scopes})
}

func approveReq(k storetest.Kit, code string) symbolon.ApproveDeviceRequest {
	return symbolon.ApproveDeviceRequest{
		UserCode: code, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Actor: storetest.UserA, Name: "box", Scopes: []symbolon.Scope{storetest.ScopeRead},
		ExpiresAt: k.Clock.Now().Add(24 * time.Hour),
	}
}

func TestNew_RefusesUnusableDeviceAndLifetimeConfig(t *testing.T) {
	cases := map[string]func(*symbolon.Config){
		"unknown kind lifetime":   func(c *symbolon.Config) { c.KindLifetimes = map[symbolon.Kind]time.Duration{"nope": time.Hour} },
		"zero kind lifetime":      func(c *symbolon.Config) { c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAgent: 0} },
		"fractional interval":     func(c *symbolon.Config) { c.Device.Interval = 1500 * time.Millisecond },
		"interval above the cap":  func(c *symbolon.Config) { c.Device.Interval = 2 * time.Minute },
		"code lifetime too short": func(c *symbolon.Config) { c.Device.CodeLifetime = 30 * time.Second },
		"code lifetime too long":  func(c *symbolon.Config) { c.Device.CodeLifetime = 2 * time.Hour },
		"negative pending cap":    func(c *symbolon.Config) { c.Device.MaxPending = -1 },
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

// storeOnly hides the device methods of a store.
type storeOnly struct{ symbolon.Store }

func TestDevice_NeedsDeviceFormatsAndADeviceStore(t *testing.T) {
	ctx := context.Background()
	k, _ := kit(t, func(c *symbolon.Config) { delete(c.Kinds, symbolon.KindDevice) })
	_, err := deviceStart(ctx, k.Service)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "no device code format")
	_, err = k.Service.PollDevice(ctx, "x")
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)

	k, _ = kit(t, func(c *symbolon.Config) { c.Store = storeOnly{c.Store} })
	_, err = deviceStart(ctx, k.Service)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "a store without the device contract")
	_, err = k.Service.LookupUserCode(ctx, "BCDF-GHJK")
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
	_, err = k.Service.PurgeDeviceGrants(ctx, time.Now())
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
}

func TestStartDevice_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	cases := map[string]symbolon.StartDeviceRequest{
		"no client":         {Scopes: []symbolon.Scope{storetest.ScopeRead}},
		"no scopes":         {ClientID: "c"},
		"unknown scope":     {ClientID: "c", Scopes: []symbolon.Scope{"items:answer"}},
		"control in hint":   {ClientID: "c", Scopes: []symbolon.Scope{storetest.ScopeRead}, NameHint: "a\x1bb"},
		"bidi in hint":      {ClientID: "c", Scopes: []symbolon.Scope{storetest.ScopeRead}, NameHint: "a\u202eb"},
		"hint too long":     {ClientID: "c", Scopes: []symbolon.Scope{storetest.ScopeRead}, NameHint: strings.Repeat("h", 65)},
		"control in client": {ClientID: "c\n", Scopes: []symbolon.Scope{storetest.ScopeRead}},
	}
	for name, req := range cases {
		_, err := k.Service.StartDevice(ctx, req)
		require.ErrorIs(t, err, symbolon.ErrInvalidRequest, name)
	}
	auth, err := k.Service.StartDevice(ctx, symbolon.StartDeviceRequest{
		ClientID: "c", Scopes: []symbolon.Scope{storetest.ScopeRead}, RequestIP: "not an address",
	})
	require.NoError(t, err)
	got, err := k.Service.LookupUserCode(ctx, auth.UserCode)
	require.NoError(t, err)
	assert.Empty(t, got.RequestIP, "an unparseable address is not stored")
}

func TestStartDevice_PendingCap(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) { c.Device.MaxPending = 2 })
	ctx := context.Background()
	first, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	_, err = deviceStart(ctx, k.Service)
	require.NoError(t, err)
	_, err = deviceStart(ctx, k.Service)
	require.ErrorIs(t, err, symbolon.ErrTooManyPending)

	// A decided grant no longer counts, and neither does an expired one.
	_, err = k.Service.DenyDevice(ctx, symbolon.DenyDeviceRequest{UserCode: first.UserCode, OrgID: storetest.OrgA})
	require.NoError(t, err)
	_, err = deviceStart(ctx, k.Service)
	require.NoError(t, err)
	k.Clock.Advance(symbolon.DefaultDeviceCodeLifetime)
	_, err = deviceStart(ctx, k.Service)
	require.NoError(t, err)
}

// scriptReader serves one scripted batch per read; a nil batch is fresh
// randomness, and an exhausted script is too.
type scriptReader struct{ steps [][]byte }

func (r *scriptReader) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return rand.Read(p)
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	if step == nil {
		return rand.Read(p)
	}
	return copy(p, step[:len(p)]), nil
}

func TestStartDevice_RedrawsACollidingUserCode(t *testing.T) {
	codeBatch := bytes.Repeat([]byte{3}, 64)
	// Each start reads an id batch, a secret batch and a user code batch.
	// The second start draws a fresh id but the first one's user code, so
	// only the partial unique index can catch it.
	sr := &scriptReader{steps: [][]byte{nil, nil, codeBatch, nil, nil, codeBatch}}
	k, _ := kit(t, func(c *symbolon.Config) { c.Rand = sr })
	ctx := context.Background()
	first, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	second, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	assert.NotEqual(t, first.UserCode, second.UserCode, "the colliding code was redrawn")
	for _, a := range []symbolon.DeviceAuthorization{first, second} {
		got, err := k.Service.LookupUserCode(ctx, a.UserCode)
		require.NoError(t, err)
		assert.Equal(t, a.GrantID, got.GrantID, "each code finds its own grant")
	}

	always := &replayReader{pattern: codeBatch, left: 1 << 30}
	k2, _ := kit(t, func(c *symbolon.Config) { c.Rand = always })
	_, err = deviceStart(ctx, k2.Service)
	require.NoError(t, err)
	_, err = deviceStart(ctx, k2.Service)
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "a generator that only repeats is an outage, never a shared code")

	k3, _ := kit(t, func(c *symbolon.Config) { c.Rand = bytes.NewReader(nil) })
	_, err = deviceStart(ctx, k3.Service)
	require.ErrorIs(t, err, symbolon.ErrUnavailable, "no entropy, no grant")
}

func TestApproveDevice_RefusesBadRequests(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) {
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAgent: 48 * time.Hour}
	})
	ctx := context.Background()
	auth, err := deviceStart(ctx, k.Service, storetest.ScopeRead)
	require.NoError(t, err)
	cases := map[string]func(*symbolon.ApproveDeviceRequest){
		"bad org":            func(r *symbolon.ApproveDeviceRequest) { r.OrgID = "org" },
		"no subject":         func(r *symbolon.ApproveDeviceRequest) { r.SubjectID = "" },
		"bad subject type":   func(r *symbolon.ApproveDeviceRequest) { r.SubjectType = "User" },
		"bad actor":          func(r *symbolon.ApproveDeviceRequest) { r.Actor = "nope" },
		"no name":            func(r *symbolon.ApproveDeviceRequest) { r.Name = "" },
		"no scopes":          func(r *symbolon.ApproveDeviceRequest) { r.Scopes = nil },
		"beyond the request": func(r *symbolon.ApproveDeviceRequest) { r.Scopes = []symbolon.Scope{storetest.ScopeWrite} },
		"past expiry":        func(r *symbolon.ApproveDeviceRequest) { r.ExpiresAt = k.Clock.Now() },
		"beyond agent lifetime": func(r *symbolon.ApproveDeviceRequest) {
			r.ExpiresAt = k.Clock.Now().Add(49 * time.Hour)
		},
	}
	for name, mod := range cases {
		req := approveReq(k, auth.UserCode)
		mod(&req)
		_, err := k.Service.ApproveDevice(ctx, req)
		require.ErrorIs(t, err, symbolon.ErrInvalidRequest, name)
	}
	for _, code := range []string{"", "BCDF-GHJA", "BCDF-GHJK"} {
		_, err := k.Service.ApproveDevice(ctx, approveReq(k, code))
		require.ErrorIs(t, err, symbolon.ErrNotFound, "%q", code)
	}
	_, err = k.Service.LookupUserCode(ctx, auth.UserCode)
	require.NoError(t, err, "no refused approval decided the grant")
	req := approveReq(k, auth.UserCode)
	req.ExpiresAt = k.Clock.Now().Add(47 * time.Hour)
	_, err = k.Service.ApproveDevice(ctx, req)
	require.NoError(t, err, "the agent kind's own lifetime applies, not MaxLifetime")
}

func TestDevice_ExpiryEndsEveryPath(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()

	late, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	approvedLate, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	_, err = k.Service.ApproveDevice(ctx, approveReq(k, approvedLate.UserCode))
	require.NoError(t, err)

	k.Clock.Advance(symbolon.DefaultDeviceCodeLifetime)
	_, err = k.Service.LookupUserCode(ctx, late.UserCode)
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = k.Service.ApproveDevice(ctx, approveReq(k, late.UserCode))
	require.ErrorIs(t, err, symbolon.ErrNotFound, "an expired grant cannot be approved")
	_, err = k.Service.PollDevice(ctx, late.DeviceCode.Reveal())
	require.ErrorIs(t, err, symbolon.ErrExpiredToken)
	_, err = k.Service.PollDevice(ctx, approvedLate.DeviceCode.Reveal())
	require.ErrorIs(t, err, symbolon.ErrExpiredToken, "an approval not exchanged in time expires too")

	// The approved token's own expiry can pass before the device polls.
	short, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	req := approveReq(k, short.UserCode)
	req.ExpiresAt = k.Clock.Now().Add(time.Minute)
	_, err = k.Service.ApproveDevice(ctx, req)
	require.NoError(t, err)
	k.Clock.Advance(2 * time.Minute)
	_, err = k.Service.PollDevice(ctx, short.DeviceCode.Reveal())
	require.ErrorIs(t, err, symbolon.ErrExpiredToken, "never mint a token that is already expired")
}

func TestDevice_DenialIsFinal(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	auth, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	_, err = k.Service.DenyDevice(ctx, symbolon.DenyDeviceRequest{UserCode: "bad", OrgID: storetest.OrgA})
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = k.Service.DenyDevice(ctx, symbolon.DenyDeviceRequest{UserCode: auth.UserCode, OrgID: "x"})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest)
	got, err := k.Service.DenyDevice(ctx, symbolon.DenyDeviceRequest{
		UserCode: auth.UserCode, OrgID: storetest.OrgA, SubjectID: storetest.UserA, Actor: storetest.UserA,
	})
	require.NoError(t, err)
	assert.Equal(t, auth.GrantID, got.GrantID)
	_, err = k.Service.ApproveDevice(ctx, approveReq(k, auth.UserCode))
	require.ErrorIs(t, err, symbolon.ErrNotFound, "a denied grant cannot be approved")
	for range 3 {
		_, err = k.Service.PollDevice(ctx, auth.DeviceCode.Reveal())
		require.ErrorIs(t, err, symbolon.ErrAccessDenied, "every poll after a denial, without slow_down")
	}
}

func TestAdversarial_PollRefusesForeignCodes(t *testing.T) {
	k, _ := kit(t, nil)
	ctx := context.Background()
	auth, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	raw := auth.DeviceCode.Reveal()
	pat := k.Issue(t, nil)
	id := raw[len(storetest.PrefixDevice)+1 : len(storetest.PrefixDevice)+1+symbolon.IDLength]
	forged := symbolon.ForgeToken(storetest.PrefixDevice, id, strings.Repeat("A", symbolon.SecretLength))
	for name, code := range map[string]string{
		"empty":        "",
		"malformed":    raw[:len(raw)-1],
		"a PAT":        pat.Secret.Reveal(),
		"wrong secret": forged,
		"unknown id":   symbolon.ForgeToken(storetest.PrefixDevice, "zzzzzzzzzzzz", strings.Repeat("A", symbolon.SecretLength)),
	} {
		_, err := k.Service.PollDevice(ctx, code)
		require.ErrorIs(t, err, symbolon.ErrInvalidGrant, name)
	}
	_, err = k.Service.PollDevice(ctx, raw)
	require.ErrorIs(t, err, symbolon.ErrAuthorizationPending, "refused codes recorded no poll on the real grant")
}

func TestPollDevice_ClosedStoreFailsClosed(t *testing.T) {
	k, h := kit(t, nil)
	ctx := context.Background()
	auth, err := deviceStart(ctx, k.Service)
	require.NoError(t, err)
	_, err = k.Service.ApproveDevice(ctx, approveReq(k, auth.UserCode))
	require.NoError(t, err)
	require.NoError(t, h.Writer.Close())
	_, err = k.Service.PollDevice(ctx, auth.DeviceCode.Reveal())
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	_, err = k.Service.LookupUserCode(ctx, auth.UserCode)
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	_, err = deviceStart(ctx, k.Service)
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	_, err = k.Service.PurgeDeviceGrants(ctx, time.Now())
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
}

func TestKindLifetimes_BoundIssueAndRotate(t *testing.T) {
	k, _ := kit(t, func(c *symbolon.Config) {
		c.MaxLifetime = 24 * time.Hour
		c.KindLifetimes = map[symbolon.Kind]time.Duration{symbolon.KindAgent: 72 * time.Hour}
	})
	ctx := context.Background()
	long := k.Clock.Now().Add(48 * time.Hour)
	_, err := k.Service.Issue(ctx, symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "n", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: long,
	})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "a PAT keeps MaxLifetime")
	agent := k.Issue(t, func(r *symbolon.IssueRequest) { r.Kind, r.ExpiresAt = symbolon.KindAgent, long })
	pat := k.Issue(t, nil)

	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: pat.Token.ID, ExpiresAt: long})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "rotation bounds by the token's kind")
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: agent.Token.ID, ExpiresAt: long})
	require.NoError(t, err)
	_, err = k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: pat.Token.ID, ExpiresAt: k.Clock.Now()})
	require.ErrorIs(t, err, symbolon.ErrInvalidRequest, "a past expiry is refused before any lookup")
}
