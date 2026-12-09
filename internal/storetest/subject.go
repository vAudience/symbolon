// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
)

// testPurgeSubject seeds every credential kind for UserA (two orgs, an
// OAuth grant with its consumed code, an open code, a device grant and the
// token it minted, a revoked PAT) and a PAT for UserB, purges UserA and
// checks that every UserA row is gone and UserB's token still verifies.
func testPurgeSubject(t *testing.T, h Harness) {
	k := OAuthKit(t, h, nil)
	ctx := context.Background()

	patA := k.Issue(t, nil)
	patAOther := k.Issue(t, func(r *symbolon.IssueRequest) { r.OrgID = OrgB })
	revoked := k.Issue(t, func(r *symbolon.IssueRequest) { r.Name = "old" })
	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{
		OrgID: OrgA, TokenID: revoked.Token.ID, Actor: UserA, Reason: symbolon.ReasonUser,
	}))
	patB := k.Issue(t, func(r *symbolon.IssueRequest) { r.SubjectID = UserB })
	pair := k.exchange(t)
	open := k.IssueCode(t, nil)
	f := startDevice(t, k, nil)
	_, err := f.approve(t, nil)
	require.NoError(t, err)
	k.Clock.Advance(10 * time.Second)
	agent, err := f.poll()
	require.NoError(t, err)

	n, err := k.Service.PurgeSubject(ctx, UserA)
	require.NoError(t, err)
	assert.Equal(t, symbolon.SubjectPurged{Codes: 2, Devices: 1, Grants: 1, Tokens: 6}, n,
		"both codes, the device grant, the grant family, and three PATs, the agent token, access and refresh")

	for _, id := range []string{patA.Token.ID, patAOther.Token.ID, revoked.Token.ID, agent.Token.ID,
		pair.Access.Token.ID, pair.Refresh.Token.ID} {
		_, err := k.Store.Get(ctx, bareID(id))
		require.ErrorIs(t, err, symbolon.ErrNotFound)
	}
	_, err = k.Store.GetAuthCode(ctx, strings.TrimPrefix(open.ID, symbolon.AuthCodeIDPrefix))
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = k.Store.GetDevice(ctx, strings.TrimPrefix(f.auth.GrantID, symbolon.DeviceIDPrefix))
	require.ErrorIs(t, err, symbolon.ErrNotFound)
	_, err = k.Service.Verify(ctx, patA.Secret.Reveal(), symbolon.VerifyRequest{})
	require.Error(t, err, "a purged token authenticates nothing")
	_, err = k.refresh(pair.Refresh.Secret.Reveal())
	require.ErrorIs(t, err, symbolon.ErrInvalidGrant)

	_, err = k.Service.Verify(ctx, patB.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "another subject's token is kept")

	n, err = k.Service.PurgeSubject(ctx, UserA)
	require.NoError(t, err)
	assert.Equal(t, symbolon.SubjectPurged{}, n, "a second purge finds nothing")

	_, err = k.Service.PurgeSubject(ctx, "not-an-id")
	var re *symbolon.RequestError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, "SubjectID", re.Field)
}
