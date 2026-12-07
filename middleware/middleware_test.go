// SPDX-License-Identifier: Apache-2.0

package middleware_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/middleware"
	"github.com/vaudience/symbolon/sqlstore"
)

const (
	realm    = "askur"
	metadata = "https://api.example.com/.well-known/oauth-protected-resource"
)

type env struct {
	kit     storetest.Kit
	db      *sql.DB
	handler http.Handler
	reached *bool
}

func newEnv(t *testing.T, mod func(*middleware.Options)) env {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db")+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
	k := storetest.NewKit(t, storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db}, nil)
	o := middleware.Options{Verifier: k.Service, Realm: realm, ResourceMetadata: metadata, Observer: k.Observer,
		ClientIP: func(r *http.Request) string { return r.RemoteAddr }}
	if mod != nil {
		mod(&o)
	}
	m, err := middleware.New(o)
	require.NoError(t, err)
	reached := false
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := middleware.PrincipalFrom(r.Context())
		require.True(t, ok)
		reached = true
		_, _ = w.Write([]byte(p.TokenID))
	})
	return env{kit: k, db: db, reached: &reached,
		handler: m.Authenticate(m.RequireScopes(storetest.ScopeRead)(final))}
}

func (e env) do(t *testing.T, mut func(r *http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	*e.reached = false
	r := httptest.NewRequest(http.MethodGet, "/items", nil)
	r.RemoteAddr = "192.0.2.10"
	if mut != nil {
		mut(r)
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	return w
}

func bearer(v string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", v) }
}

func TestAuthenticate_ResponseTable(t *testing.T) {
	e := newEnv(t, nil)
	read := e.kit.Issue(t, nil).Secret.Reveal()
	writeOnly := e.kit.Issue(t, func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{storetest.ScopeWrite} }).Secret.Reveal()
	agent := e.kit.Issue(t, func(r *symbolon.IssueRequest) { r.Kind = symbolon.KindAgent }).Secret.Reveal()

	challenge := `Bearer realm="askur"`
	withMeta := `, resource_metadata="` + metadata + `"`
	cases := []struct {
		name      string
		mut       func(*http.Request)
		status    int
		challenge string
	}{
		{"valid", bearer("Bearer " + read), http.StatusOK, ""},
		{"scheme case folds", bearer("bEaReR " + read), http.StatusOK, ""},
		{"missing", nil, http.StatusUnauthorized, challenge + withMeta},
		{"empty header", bearer(""), http.StatusUnauthorized, challenge + withMeta},
		{"basic scheme", bearer("Basic dXNlcjpwYXNz"), http.StatusUnauthorized, challenge + withMeta},
		{"kelvin sign is not k", bearer("Bearer\u212a " + read), http.StatusUnauthorized, challenge + withMeta},
		{"bearer without token", bearer("Bearer"), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"bearer and space", bearer("Bearer "), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"two spaces", bearer("Bearer  " + read), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"tab", bearer("Bearer\t" + read), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"long other scheme", bearer("Negotiate " + strings.Repeat("a", 2*middleware.MaxHeaderBytes)), http.StatusUnauthorized, challenge + withMeta},
		{"trailing space", bearer("Bearer " + read + " "), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"two tokens", bearer("Bearer " + read + " " + read), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"oversized", bearer("Bearer " + strings.Repeat("a", middleware.MaxHeaderBytes)), http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"repeated header", func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+read)
			r.Header.Add("Authorization", "Bearer "+read)
		}, http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"token in query", func(r *http.Request) {
			r.URL.RawQuery = "access_token=" + read
			r.Header.Set("Authorization", "Bearer "+read)
		}, http.StatusBadRequest, challenge + `, error="invalid_request"`},
		{"garbage token", bearer("Bearer abc.def"), http.StatusUnauthorized, challenge + `, error="invalid_token"` + withMeta},
		{"agent token on a PAT route", bearer("Bearer " + agent), http.StatusUnauthorized, challenge + `, error="invalid_token"` + withMeta},
		{"insufficient scope", bearer("Bearer " + writeOnly), http.StatusForbidden,
			challenge + `, error="insufficient_scope", scope="items:read"` + withMeta},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := e.do(t, c.mut)
			assert.Equal(t, c.status, w.Code)
			assert.Equal(t, c.challenge, w.Header().Get("WWW-Authenticate"))
			assert.Equal(t, c.status == http.StatusOK, *e.reached, "the handler runs only for an accepted request")
			if c.status != http.StatusOK {
				assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
				assert.Empty(t, w.Body.String(), "the default writer sends no body")
			}
		})
	}
	assert.Contains(t, e.kit.Observer.Outcomes(), symbolon.OutcomeInsufficientScope)
}

func TestAuthenticate_OutageAndCancellation(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.kit.Issue(t, nil).Secret.Reveal()
	require.NoError(t, e.db.Close())
	w := e.do(t, bearer("Bearer "+tok))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, "5", w.Header().Get("Retry-After"))
	assert.Empty(t, w.Header().Get("WWW-Authenticate"), "an outage is not a credentials problem")

	e2 := newEnv(t, nil)
	tok2 := e2.kit.Issue(t, nil).Secret.Reveal()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w = e2.do(t, func(r *http.Request) {
		*r = *r.WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+tok2)
	})
	assert.False(t, *e2.reached)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, "a canceled request never falls through to an implicit 200")
	assert.Equal(t, symbolon.OutcomeCanceled, e2.kit.Observer.Last(), "but it is not counted as an outage")
}

func TestAuthenticate_RecordsTheClientIP(t *testing.T) {
	e := newEnv(t, nil)
	iss := e.kit.Issue(t, nil)
	w := e.do(t, bearer("Bearer "+iss.Secret.Reveal()))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, iss.Token.ID, w.Body.String())
	assert.Eventually(t, func() bool {
		rec, err := e.kit.Store.Get(context.Background(), strings.TrimPrefix(iss.Token.ID, symbolon.TokenIDPrefix))
		return err == nil && rec.LastUsedIP == "192.0.2.10"
	}, 5*time.Second, 10*time.Millisecond)
}

func TestAuthenticate_CustomErrorWriter(t *testing.T) {
	var got middleware.Failure
	e := newEnv(t, func(o *middleware.Options) {
		o.ResourceMetadata = ""
		o.ErrorWriter = func(w http.ResponseWriter, _ *http.Request, f middleware.Failure) {
			got = f
			w.WriteHeader(f.Status)
			_, _ = w.Write([]byte(`{"error":{"code":"` + f.Code + `"}}`))
		}
	})
	tok := e.kit.Issue(t, func(r *symbolon.IssueRequest) { r.Scopes = []symbolon.Scope{storetest.ScopeWrite} }).Secret.Reveal()
	w := e.do(t, bearer("Bearer "+tok))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, middleware.Failure{Status: http.StatusForbidden, Code: middleware.CodeInsufficientScope, Scope: "items:read"}, got)
	assert.Equal(t, `Bearer realm="askur", error="insufficient_scope", scope="items:read"`, w.Header().Get("WWW-Authenticate"),
		"no resource_metadata when none is configured")
	assert.JSONEq(t, `{"error":{"code":"insufficient_scope"}}`, w.Body.String())
}

func TestRequireScopes_WithoutAuthenticateIsAWiringError(t *testing.T) {
	e := newEnv(t, nil)
	m, err := middleware.New(middleware.Options{Verifier: e.kit.Service, Realm: realm})
	require.NoError(t, err)
	h := m.RequireScopes(storetest.ScopeRead)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler must not run")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestNew_ValidatesOptions(t *testing.T) {
	e := newEnv(t, nil)
	bad := map[string]middleware.Options{
		"no verifier":        {Realm: realm},
		"no realm":           {Verifier: e.kit.Service},
		"quote in realm":     {Verifier: e.kit.Service, Realm: `a"b`},
		"backslash in realm": {Verifier: e.kit.Service, Realm: `a\b`},
		"newline in realm":   {Verifier: e.kit.Service, Realm: "a\nb"},
		"long realm":         {Verifier: e.kit.Service, Realm: strings.Repeat("r", 129)},
		"http metadata":      {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "http://api.example.com/m"},
		"relative metadata":  {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "/m"},
		"quoted metadata":    {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: `https://x/"m`},
		"crlf metadata":      {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "https://x/\r\nSet-Cookie: a=b"},
		"userinfo metadata":  {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "https://u:p@x/m"},
		"fragment metadata":  {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "https://x/m#f"},
		"http lookalike":     {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "http://127.0.0.1.example.com/m"},
		"http localhost sub": {Verifier: e.kit.Service, Realm: realm, ResourceMetadata: "http://localhost.example.com/m"},
	}
	for name, o := range bad {
		_, err := middleware.New(o)
		require.ErrorIs(t, err, symbolon.ErrInvalidConfig, name)
	}
	for _, ok := range []string{"http://localhost:8080/.well-known/oauth-protected-resource/mcp", "http://127.0.0.1/m", "http://[::1]:9/m"} {
		_, err := middleware.New(middleware.Options{Verifier: e.kit.Service, Realm: realm, ResourceMetadata: ok})
		require.NoError(t, err, ok)
	}
}

func TestAuthenticate_DeadlineIsAnOutageNotSilence(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.kit.Issue(t, nil).Secret.Reveal()
	ctx, cancel := context.WithDeadline(context.Background(), storetest.Epoch)
	defer cancel()
	w := e.do(t, func(r *http.Request) {
		*r = *r.WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+tok)
	})
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, "a server-side deadline must never fall through to an empty 200")
	assert.Equal(t, symbolon.OutcomeUnavailable, e.kit.Observer.Last())
}

func TestAuthenticate_ErrorWriterWithoutWriteHeaderKeepsTheStatus(t *testing.T) {
	e := newEnv(t, func(o *middleware.Options) {
		o.ErrorWriter = func(w http.ResponseWriter, _ *http.Request, _ middleware.Failure) {
			_, _ = w.Write([]byte("denied"))
		}
	})
	w := e.do(t, bearer("Bearer abc.def"))
	assert.Equal(t, http.StatusUnauthorized, w.Code, "a body written first still goes out with the refusal status")
	assert.Equal(t, "denied", w.Body.String())

	silent := newEnv(t, func(o *middleware.Options) {
		o.ErrorWriter = func(http.ResponseWriter, *http.Request, middleware.Failure) {}
	})
	w = silent.do(t, nil)
	assert.Equal(t, http.StatusUnauthorized, w.Code, "a writer that writes nothing still sends the status")
}

func TestRequireScopes_PanicsOnMisuse(t *testing.T) {
	e := newEnv(t, nil)
	m, err := middleware.New(middleware.Options{Verifier: e.kit.Service, Realm: realm})
	require.NoError(t, err)
	assert.Panics(t, func() { m.RequireScopes() }, "no scope would be a gate that lets everyone through")
	assert.Panics(t, func() { m.RequireScopes(`items:read" x="y`) }, "a malformed scope would end up in a header")
	assert.NotPanics(t, func() { m.RequireScopes("b:x", "a:y", "b:x") })
}

func TestAuthenticate_EarlyHintsDoNotReplaceTheRefusal(t *testing.T) {
	e := newEnv(t, func(o *middleware.Options) {
		o.ErrorWriter = func(w http.ResponseWriter, _ *http.Request, f middleware.Failure) {
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(f.Status)
		}
	})
	srv := httptest.NewServer(e.handler)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/items")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
