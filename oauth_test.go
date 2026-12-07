// SPDX-License-Identifier: Apache-2.0

package symbolon_test

import (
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
		"negative leeway":          func(c *symbolon.Config) { c.OAuth.RefreshReuseLeeway = -time.Second },
		"negative grant cap":       func(c *symbolon.Config) { c.OAuth.MaxFamiliesPerSubject = -1 },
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
		require.ErrorIs(t, kt.Service.RevokeOAuthToken(ctx, "x", "c"), symbolon.ErrInvalidConfig)
	}
	kt, _ := kit(t, func(c *symbolon.Config) { c.Store = storeOnly{c.Store} })
	_, err := kt.Service.IssueAuthCode(ctx, symbolon.AuthCodeRequest{})
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig, "a store without the OAuth contract")
	_, err = kt.Service.ListGrants(ctx, storetest.OrgA, storetest.UserA)
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
	_, err = kt.Service.PurgeOAuth(ctx, time.Now())
	require.ErrorIs(t, err, symbolon.ErrInvalidConfig)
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
