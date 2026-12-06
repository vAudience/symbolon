//go:build e2e

// SPDX-License-Identifier: Apache-2.0

// Package e2e drives a real http.Server on loopback through the token
// lifecycle, on PostgreSQL and on SQLite, with a real HTTP client.
package e2e

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/middleware"
	"github.com/vaudience/symbolon/sqlstore"
	"github.com/vaudience/symbolon/tests/pgtest"
)

var pg *pgtest.Postgres

func TestMain(m *testing.M) {
	var err error
	pg, err = pgtest.Start(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	pg.Terminate()
	os.Exit(code)
}

// server is a minimal host: a read route and a write route behind the
// middleware, served on a loopback listener.
func server(t *testing.T, svc *symbolon.Service) string {
	t.Helper()
	m, err := middleware.New(middleware.Options{
		Verifier: svc, Realm: "e2e", ResourceMetadata: "https://api.example.com/.well-known/oauth-protected-resource",
		ClientIP: func(r *http.Request) string { host, _, _ := net.SplitHostPort(r.RemoteAddr); return host },
	})
	require.NoError(t, err)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := middleware.PrincipalFrom(r.Context())
		_, _ = io.WriteString(w, p.SubjectID)
	})
	mux := http.NewServeMux()
	mux.Handle("GET /items", m.Authenticate(m.RequireScopes(storetest.ScopeRead)(ok)))
	mux.Handle("POST /items", m.Authenticate(m.RequireScopes(storetest.ScopeWrite)(ok)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return "http://" + ln.Addr().String()
}

func call(t *testing.T, method, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url+"/items", nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

func lifecycle(t *testing.T, h storetest.Harness) {
	k := storetest.NewKit(t, h, func(c *symbolon.Config) { c.Clock = nil })
	ctx := context.Background()
	url := server(t, k.Service)
	exp := time.Now().Add(time.Hour)

	iss, err := k.Service.Issue(ctx, symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "e2e", Scopes: []symbolon.Scope{storetest.ScopeRead}, ExpiresAt: exp,
	})
	require.NoError(t, err)
	tok := iss.Secret.Reveal()

	status, _ := call(t, http.MethodGet, url, tok)
	assert.Equal(t, http.StatusOK, status, "1. the token calls the read route")
	status, ch := call(t, http.MethodPost, url, tok)
	assert.Equal(t, http.StatusForbidden, status, "2. but not the write route")
	assert.Contains(t, ch, `error="insufficient_scope", scope="items:write"`)
	status, ch = call(t, http.MethodGet, url, "")
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, `Bearer realm="e2e", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`, ch)

	rot, err := k.Service.Rotate(ctx, symbolon.RotateRequest{OrgID: storetest.OrgA, TokenID: iss.Token.ID, ExpiresAt: exp})
	require.NoError(t, err)
	status, ch = call(t, http.MethodGet, url, tok)
	assert.Equal(t, http.StatusUnauthorized, status, "3. the rotated-out token is dead")
	assert.Contains(t, ch, `error="invalid_token"`)
	status, _ = call(t, http.MethodGet, url, rot.Secret.Reveal())
	assert.Equal(t, http.StatusOK, status, "4. its replacement works")

	require.NoError(t, k.Service.Revoke(ctx, symbolon.RevokeRequest{OrgID: storetest.OrgA, TokenID: rot.Token.ID, Reason: symbolon.ReasonUser}))
	status, _ = call(t, http.MethodGet, url, rot.Secret.Reveal())
	assert.Equal(t, http.StatusUnauthorized, status, "5. a revoked token is dead")

	more, err := k.Service.Issue(ctx, symbolon.IssueRequest{
		Kind: symbolon.KindPAT, OrgID: storetest.OrgA, SubjectType: storetest.UserType, SubjectID: storetest.UserA,
		Name: "e2e-2", Scopes: []symbolon.Scope{storetest.ScopeRead, storetest.ScopeWrite}, ExpiresAt: exp,
	})
	require.NoError(t, err)
	status, _ = call(t, http.MethodPost, url, more.Secret.Reveal())
	assert.Equal(t, http.StatusOK, status)
	n, err := k.Service.RevokeAll(ctx, symbolon.RevokeAllRequest{OrgID: storetest.OrgA, SubjectID: storetest.UserA, Reason: symbolon.ReasonOffboarded})
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	status, _ = call(t, http.MethodPost, url, more.Secret.Reveal())
	assert.Equal(t, http.StatusUnauthorized, status, "6. offboarding kills every token of the subject")

	assert.Eventually(t, func() bool {
		rec, err := k.Store.Get(ctx, more.Token.ID[len(symbolon.TokenIDPrefix):])
		return err == nil && rec.LastUsedIP == "127.0.0.1"
	}, 5*time.Second, 10*time.Millisecond, "the loopback client address was recorded")
}

func TestE2E_Postgres(t *testing.T) {
	db := pg.Fresh(t)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectPostgres))
	lifecycle(t, storetest.Harness{Dialect: sqlstore.DialectPostgres, Writer: db, Reader: db})
}

func TestE2E_SQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e2e.db")
	w, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	require.NoError(t, err)
	w.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = w.Close() })
	require.NoError(t, sqlstore.Migrate(context.Background(), w, sqlstore.DialectSQLite))
	r, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	lifecycle(t, storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: w, Reader: r})
}
