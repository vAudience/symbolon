// SPDX-License-Identifier: Apache-2.0

// Package middleware authenticates net/http requests with symbolon bearer
// tokens (RFC 6750) and enforces scopes. Responses follow one fixed table,
// documented in docs/middleware.md:
//
//	no Authorization, or another scheme    401, challenge without error code
//	malformed or repeated header,          400 invalid_request
//	  or access_token in the query
//	token refused                          401 invalid_token
//	scope missing                          403 insufficient_scope
//	store unavailable, too slow for the    503 with Retry-After
//	  request's deadline, or the request
//	  canceled
//
// Rate-limit by client IP before Authenticate: every well-formed token
// costs one store read, whether it exists or not.
package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/vaudience/symbolon"
)

// Verifier is what Authenticate checks tokens with; *symbolon.Service
// implements it.
type Verifier interface {
	Verify(ctx context.Context, raw string, req symbolon.VerifyRequest) (symbolon.Principal, error)
}

// Error codes in the WWW-Authenticate challenge (RFC 6750 §3.1).
const (
	CodeInvalidRequest    = "invalid_request"
	CodeInvalidToken      = "invalid_token"
	CodeInsufficientScope = "insufficient_scope"
)

// Limits and fixed header values.
const (
	// MaxHeaderBytes caps the Authorization header. A symbolon token is at
	// most symbolon.MaxTokenLength bytes; anything far longer is refused
	// before any parsing.
	MaxHeaderBytes = 512
	// RetryAfterSeconds is sent with every 503.
	RetryAfterSeconds = 5
	maxRealmLen       = 128

	headerAuthorization   = "Authorization"
	headerWWWAuthenticate = "WWW-Authenticate"
	headerRetryAfter      = "Retry-After"
	headerCacheControl    = "Cache-Control"
	cacheNoStore          = "no-store"
	schemeBearer          = "Bearer"
	queryAccessToken      = "access_token"
	schemeHTTPS           = "https"
	schemeHTTP            = "http"
)

// Option field names in symbolon.ConfigError.
const (
	fieldVerifier         = "Verifier"
	fieldRealm            = "Realm"
	fieldResourceMetadata = "ResourceMetadata"
)

// Failure describes a refused request to an ErrorWriter. The status line
// and headers are already decided; the writer only adds the body.
type Failure struct {
	// Status is 400, 401, 403, 500 or 503.
	Status int
	// Code is one of the Code* constants, or "" (missing credentials, an
	// outage, a wiring error).
	Code string
	// Scope lists the scopes required, for insufficient_scope.
	Scope string
}

// ErrorWriter writes the body of a refusal. WWW-Authenticate, Retry-After
// and Cache-Control are set before it runs. The refusal goes out with
// f.Status whether or not it calls WriteHeader; a different final status
// it sets wins. Reach Flush or Hijack through http.NewResponseController.
type ErrorWriter func(w http.ResponseWriter, r *http.Request, f Failure)

// Options configures a Middleware.
type Options struct {
	// Verifier checks tokens; pass the *symbolon.Service. Required.
	Verifier Verifier
	// Realm names the protected space in every challenge. Required:
	// printable ASCII without '"' or '\', at most 128 bytes.
	Realm string
	// ResourceMetadata is the RFC 9728 protected resource metadata URL,
	// added to 401 and 403 challenges when set. It must be an absolute
	// https URL (http only on 127.0.0.1, [::1] or localhost, for a server
	// developed or tested on its own machine) without '"', '\' or control
	// characters.
	ResourceMetadata string
	// AcceptKinds is passed to Verify; empty means personal access tokens
	// only. A refresh token is never a bearer token: leave it out.
	AcceptKinds []symbolon.Kind
	// Audience is passed to Verify: the resource this route serves. Empty
	// refuses every resource-bound (OAuth access) token.
	Audience string
	// ClientIP extracts the client address for last-used tracking. symbolon
	// cannot know which proxies a host trusts, so it never reads
	// X-Forwarded-For itself. Nil records no address.
	ClientIP func(r *http.Request) string
	// ErrorWriter writes refusal bodies; nil writes the status alone.
	ErrorWriter ErrorWriter
	// Observer receives OutcomeInsufficientScope from RequireScopes; pass
	// the one given to symbolon.Config. Verify reports every other outcome.
	Observer symbolon.Observer
}

// Middleware authenticates requests. It is safe for concurrent use.
type Middleware struct {
	o         Options
	challenge string
}

// New validates the options.
func New(o Options) (*Middleware, error) {
	if o.Verifier == nil {
		return nil, &symbolon.ConfigError{Field: fieldVerifier}
	}
	if !validQuoted(o.Realm, maxRealmLen) {
		return nil, &symbolon.ConfigError{Field: fieldRealm}
	}
	if o.ResourceMetadata != "" && !validMetadataURL(o.ResourceMetadata) {
		return nil, &symbolon.ConfigError{Field: fieldResourceMetadata}
	}
	if o.ErrorWriter == nil {
		o.ErrorWriter = func(w http.ResponseWriter, _ *http.Request, f Failure) { w.WriteHeader(f.Status) }
	}
	return &Middleware{o: o, challenge: schemeBearer + ` realm="` + o.Realm + `"`}, nil
}

// validQuoted: non-empty printable ASCII that can sit inside a
// quoted-string without escaping.
func validQuoted(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func validMetadataURL(s string) bool {
	if !validQuoted(s, symbolon.MaxResourceLen) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return false
	}
	// http only on a loopback host: a server developed or tested on its
	// own machine (RFC 8252 §7.3's hosts), never across a network.
	return u.Scheme == schemeHTTPS || (u.Scheme == schemeHTTP && loopbackHosts[u.Hostname()])
}

// loopbackHosts are the host names an http metadata URL may use.
var loopbackHosts = map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}

var errRequireScopes = errors.New("middleware: RequireScopes needs at least one valid scope")

type principalKey struct{}

// PrincipalFrom returns the principal Authenticate stored in the context.
func PrincipalFrom(ctx context.Context) (symbolon.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(symbolon.Principal)
	return p, ok
}

// headerResult is what the Authorization header says.
type headerResult int

const (
	headerToken     headerResult = iota // one well-formed bearer token
	headerAbsent                        // no credentials for this scheme
	headerMalformed                     // invalid_request
)

// bearerToken parses the Authorization header values strictly: exactly one
// header; the scheme (up to the first space or tab) folded in ASCII only;
// for Bearer, at most MaxHeaderBytes, exactly one space, then a token68 with
// nothing after it.
func bearerToken(values []string) (string, headerResult) {
	switch {
	case len(values) == 0:
		return "", headerAbsent
	case len(values) > 1:
		return "", headerMalformed
	}
	v := values[0]
	end := strings.IndexAny(v, " \t")
	if end < 0 {
		end = len(v)
	}
	if !asciiEqualFold(v[:end], schemeBearer) {
		// Another scheme (Basic, Negotiate, …) is not ours to judge, at any
		// length; an empty header carries no credentials at all.
		return "", headerAbsent
	}
	if len(v) > MaxHeaderBytes || end == len(v) || v[end] != ' ' || !isToken68(v[end+1:]) {
		return "", headerMalformed
	}
	return v[end+1:], headerToken
}

// asciiEqualFold compares case-insensitively in ASCII only.
// strings.EqualFold applies Unicode folding, under which other code
// points also fold to ASCII letters (U+212A KELVIN SIGN folds to 'k').
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// isToken68 implements RFC 7235's token68:
// 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=".
func isToken68(s string) bool {
	i := 0
	for i < len(s) && isToken68Char(s[i]) {
		i++
	}
	if i == 0 {
		return false
	}
	for i < len(s) && s[i] == '=' {
		i++
	}
	return i == len(s)
}

func isToken68Char(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/'
}

// Authenticate verifies the bearer token and stores the principal in the
// request context. It never calls next for a refused request.
func (m *Middleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has(queryAccessToken) {
			// RFC 6750 §2.3 tokens end up in access logs and browser
			// history; refuse them instead of ignoring them, so the client
			// learns the token is burnt.
			m.refuse(w, r, Failure{Status: http.StatusBadRequest, Code: CodeInvalidRequest})
			return
		}
		raw, res := bearerToken(r.Header.Values(headerAuthorization))
		switch res {
		case headerAbsent:
			m.refuse(w, r, Failure{Status: http.StatusUnauthorized})
			return
		case headerMalformed:
			m.refuse(w, r, Failure{Status: http.StatusBadRequest, Code: CodeInvalidRequest})
			return
		}
		ip := ""
		if m.o.ClientIP != nil {
			ip = m.o.ClientIP(r)
		}
		p, err := m.o.Verifier.Verify(r.Context(), raw, symbolon.VerifyRequest{AcceptKinds: m.o.AcceptKinds, Audience: m.o.Audience, ClientIP: ip})
		switch {
		case err == nil:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
		case errors.Is(err, symbolon.ErrInvalid):
			m.refuse(w, r, Failure{Status: http.StatusUnauthorized, Code: CodeInvalidToken})
		default:
			// An outage, a deadline, or a canceled request. A canceled
			// request still gets a status: returning without one would make
			// net/http send an empty 200, and the cancellation may have come
			// from a proxy or the host rather than a client that left.
			m.refuse(w, r, Failure{Status: http.StatusServiceUnavailable})
		}
	})
}

// RequireScopes refuses a request whose principal lacks any of the scopes.
// It must run after Authenticate; without a principal it answers 500,
// because that is a wiring error, not a client error. It panics when given
// no scope or a scope that breaks the grammar: both are programming errors,
// found at start-up, and a malformed scope would end up in a header.
func (m *Middleware) RequireScopes(scopes ...symbolon.Scope) func(http.Handler) http.Handler {
	canonical := make(symbolon.Scopes, 0, len(scopes))
	for _, sc := range scopes {
		if _, ok := symbolon.ParseScope(string(sc)); !ok {
			panic(errRequireScopes)
		}
		if !canonical.Has(sc) {
			canonical = append(canonical, sc)
		}
	}
	if len(canonical) == 0 {
		panic(errRequireScopes)
	}
	slices.Sort(canonical)
	scopes = canonical
	required := canonical.String()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				m.refuse(w, r, Failure{Status: http.StatusInternalServerError})
				return
			}
			if !p.Satisfies(scopes...) {
				if m.o.Observer != nil {
					m.o.Observer.ObserveVerify(r.Context(), symbolon.VerifyEvent{
						Outcome: symbolon.OutcomeInsufficientScope, Kind: p.Kind, TokenID: p.TokenID,
					})
				}
				m.refuse(w, r, Failure{Status: http.StatusForbidden, Code: CodeInsufficientScope, Scope: required})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// refuse sets the headers the table prescribes and hands the body to the
// ErrorWriter. No error_description is ever sent: the code says enough,
// and a description is one more place for detail to leak.
func (m *Middleware) refuse(w http.ResponseWriter, r *http.Request, f Failure) {
	h := w.Header()
	h.Set(headerCacheControl, cacheNoStore)
	switch f.Status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		c := m.challenge
		if f.Code != "" {
			c += `, error="` + f.Code + `"`
		}
		if f.Scope != "" {
			c += `, scope="` + f.Scope + `"`
		}
		if m.o.ResourceMetadata != "" && f.Status != http.StatusBadRequest {
			c += `, resource_metadata="` + m.o.ResourceMetadata + `"`
		}
		h.Set(headerWWWAuthenticate, c)
	case http.StatusServiceUnavailable:
		h.Set(headerRetryAfter, strconv.Itoa(RetryAfterSeconds))
	}
	sw := &statusWriter{ResponseWriter: w, status: f.Status}
	m.o.ErrorWriter(sw, r, f)
	if !sw.wrote {
		sw.WriteHeader(f.Status)
	}
}

// statusWriter makes a refusal carry its status even when an ErrorWriter
// forgets WriteHeader: a body written first would otherwise go out as
// 200 OK, which a cache or client could take for success.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if s.wrote {
		return
	}
	// Informational responses (103 Early Hints) precede the final status;
	// they must not count as it.
	if code >= http.StatusContinue && code < http.StatusOK && code != http.StatusSwitchingProtocols {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	s.wrote = true
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(s.status)
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer
// (Flush, Hijack, deadlines). A direct type assertion such as
// w.(http.Flusher) inside an ErrorWriter does not see through the wrapper;
// use http.NewResponseController(w) instead.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
