// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// Service defaults and limits.
const (
	DefaultLastUsedInterval = time.Minute
	DefaultListLimit        = 50
	MaxListLimit            = 200
	// TokenIDPrefix is how a token id is shown to hosts and users (tok_…).
	// The token string and the store hold the bare id.
	TokenIDPrefix = "tok_"
	// issueAttempts bounds retries on an id collision (71 bits: never in
	// practice, but an insert is never an overwrite).
	issueAttempts = 3
	cursorSep     = "|"
	timePrecision = time.Microsecond
	// cursorTimeForm matches sqlstore's stored time form; a cursor is opaque
	// to callers, so the two only need to agree on precision.
	cursorTimeForm = "2006-01-02T15:04:05.000000Z"
	// maxCursorLen bounds a cursor before it is decoded: base64 of a time,
	// the separator and an id is 52 bytes.
	maxCursorLen = 64
	// touchTimeout is how long Verify waits for the last-used write before
	// returning without it.
	touchTimeout = 250 * time.Millisecond
	// touchWriteTimeout bounds the write itself, which may outlive the
	// request; drivers that ignore cancellation are bounded by their own
	// busy timeout instead.
	touchWriteTimeout = 5 * time.Second
	// maxTouchesInFlight bounds the background last-used writes. When all
	// slots are taken the write is skipped and reported as touch_failed:
	// last-used is best effort, memory is not.
	maxTouchesInFlight = 64
)

// Config field names in ConfigError.
const (
	cfgStore            = "Store"
	cfgKinds            = "Kinds"
	cfgKindsPrefix      = "Kinds.Prefix"
	cfgScopes           = "Scopes"
	cfgMaxLifetime      = "MaxLifetime"
	cfgLastUsedInterval = "LastUsedInterval"
	cfgKindLifetimes    = "KindLifetimes"
	cfgDevice           = "Device"
	cfgDeviceStore      = "Store.Device"
	cfgDeviceScopes     = "Device.Scopes"
)

// Config configures a Service.
type Config struct {
	// Store holds the tokens (sqlstore.New). Required.
	Store Store
	// Kinds maps each kind the service issues to its visible prefix.
	// Required. No prefix may extend another (askur vs askur_pat).
	Kinds map[Kind]Format
	// Scopes is the closed set of scopes the service grants. Issue refuses
	// any other; Verify ignores stored scopes that are no longer listed.
	Scopes []Scope
	// MaxLifetime bounds ExpiresAt - now at Issue and Rotate. Required.
	MaxLifetime time.Duration
	// KindLifetimes overrides MaxLifetime for the kinds it lists, so a
	// device-paired agent token can live longer (or shorter) than a PAT.
	KindLifetimes map[Kind]time.Duration
	// Device configures the device authorization grant (RFC 8628). The
	// flow needs a Store that implements DeviceStore and formats for
	// KindDevice (the device code) and KindAgent (the issued token).
	Device DeviceConfig
	// OAuth configures the authorization code grant (OAuth 2.1). The grant
	// needs a Store that implements OAuthStore and formats for
	// KindAuthCode, KindAccess and KindRefresh.
	OAuth OAuthConfig
	// LastUsedInterval is the minimum time between last-used writes for one
	// token. Zero means DefaultLastUsedInterval.
	LastUsedInterval time.Duration
	// RecordIP stores the client address with last-used. Off by default:
	// an IP address is personal data.
	RecordIP bool
	// ValidateOwner checks OrgID, SubjectID, CreatedBy and Actor. Nil means
	// DefaultValidateOwner.
	ValidateOwner func(id string) bool
	// CheckSubject, when set, runs on every Verify after the token itself
	// checked out, so a host can refuse tokens of a user who left the org
	// or a deleted org. It also runs before an authorization code exchange
	// (with the code's subject, Kind KindAuthCode and its scopes) and
	// before a refresh (the refresh token's principal). Return an error
	// wrapping ErrUnavailable for an outage; any other error refuses.
	CheckSubject func(ctx context.Context, p Principal) error
	// OnEvent, when set, runs inside the write transaction of every token
	// change. An error rolls the change back.
	OnEvent func(ctx context.Context, ex Executor, e Event) error
	// Observer, when set, receives every verification outcome.
	Observer Observer
	// Clock returns the current time. Nil means time.Now.
	Clock func() time.Time
	// Rand is the randomness source for ids and secrets. Nil means
	// crypto/rand.Reader. Never set it in production: it exists so tests
	// can force id collisions and entropy failures.
	Rand io.Reader
}

// Service issues, verifies, rotates and revokes tokens. It is safe for
// concurrent use.
type Service struct {
	cfg     Config
	formats formatSet
	allowed map[Scope]bool
	// deviceScopes is what a device may request (DeviceConfig.Scopes).
	deviceScopes map[Scope]bool
	// touching holds the ids whose last-used write is in flight, so a hot
	// token behind a slow writer gets one write, not one per request.
	touching sync.Map
	// touchSlots bounds the last-used writes in flight across all tokens.
	touchSlots chan struct{}
}

// New validates cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, invalidConfig(cfgStore)
	}
	fs, err := newFormatSet(cfg.Kinds)
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) == 0 {
		return nil, invalidConfig(cfgScopes)
	}
	allowed := make(map[Scope]bool, len(cfg.Scopes))
	for _, s := range cfg.Scopes {
		if _, ok := ParseScope(string(s)); !ok {
			return nil, invalidConfig(cfgScopes)
		}
		allowed[s] = true
	}
	if cfg.MaxLifetime <= 0 {
		return nil, invalidConfig(cfgMaxLifetime)
	}
	for k, d := range cfg.KindLifetimes {
		if !knownKinds[k] || k == KindDevice || k == KindAuthCode || d <= 0 {
			return nil, invalidConfig(cfgKindLifetimes)
		}
	}
	if err := cfg.Device.normalise(); err != nil {
		return nil, err
	}
	if err := cfg.OAuth.normalise(); err != nil {
		return nil, err
	}
	if cfg.LastUsedInterval < 0 {
		return nil, invalidConfig(cfgLastUsedInterval)
	}
	if cfg.LastUsedInterval == 0 {
		cfg.LastUsedInterval = DefaultLastUsedInterval
	}
	if cfg.ValidateOwner == nil {
		cfg.ValidateOwner = DefaultValidateOwner
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	devScopes, err := deviceScopes(cfg.Device, allowed)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, formats: fs, allowed: allowed, deviceScopes: devScopes,
		touchSlots: make(chan struct{}, maxTouchesInFlight)}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock().UTC().Truncate(timePrecision) }

func (s *Service) observe(ctx context.Context, o Outcome, k Kind, id string) {
	if s.cfg.Observer != nil {
		s.cfg.Observer.ObserveVerify(ctx, VerifyEvent{Outcome: o, Kind: k, TokenID: id})
	}
}

// VerifyRequest narrows what Verify accepts.
type VerifyRequest struct {
	// AcceptKinds lists the kinds this caller takes. Empty means KindPAT
	// only. Refresh tokens, device codes and authorization codes never
	// verify, whatever the list says: they are redeemed, not presented.
	AcceptKinds []Kind
	// Audience is the resource (RFC 8707) this caller serves. A token bound
	// to a resource verifies only where Audience equals it exactly, and a
	// non-empty Audience accepts only tokens bound to it: an OAuth access
	// token is never accepted on a route that does not name its audience,
	// and a PAT never on one that does.
	Audience string
	// ClientIP is recorded with last-used when Config.RecordIP is set.
	ClientIP string
}

// Verify checks a presented token and returns its principal. Every refusal
// is ErrInvalid; an unreadable store is ErrUnavailable (never success); a
// canceled context returns the context's error. The precise outcome goes to
// the Observer. Verify does not check scopes: use Principal.Satisfies or
// the middleware.
func (s *Service) Verify(ctx context.Context, raw string, req VerifyRequest) (Principal, error) {
	pt, ok := s.formats.parse(raw)
	if !ok {
		s.observe(ctx, OutcomeMalformed, "", "")
		return Principal{}, ErrInvalid
	}
	tokenID := TokenIDPrefix + pt.id
	// Until a row confirms the id, it is whatever the sender typed: an
	// Observer that labels by it would grow without bound, so the id is
	// only reported once the store knows it.
	if neverBearer[pt.kind] || !acceptsKind(req.AcceptKinds, pt.kind) {
		s.observe(ctx, OutcomeKindRefused, pt.kind, "")
		return Principal{}, ErrInvalid
	}
	rec, err := s.cfg.Store.Get(ctx, pt.id)
	switch {
	case errors.Is(err, ErrNotFound):
		s.observe(ctx, OutcomeUnknown, pt.kind, "")
		return Principal{}, ErrInvalid
	case err != nil:
		return Principal{}, s.storeFailure(ctx, pt.kind, tokenID)
	}
	// Nothing about the row's state is revealed until the secret matched:
	// a wrong secret on a revoked or expired token is a mismatch.
	stored, err := hex.DecodeString(rec.Hash)
	if err != nil || rec.HashAlg != HashAlgSHA256 || len(stored) != sha256.Size {
		s.observe(ctx, OutcomeCorrupt, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	presented, _ := hex.DecodeString(hashToken(pt.raw))
	if subtle.ConstantTimeCompare(stored, presented) != 1 {
		s.observe(ctx, OutcomeMismatch, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	scopes, scopesOK := parseStoredScopes(rec.Scopes)
	if rec.Kind != pt.kind || rec.Prefix != pt.prefix || !scopesOK {
		s.observe(ctx, OutcomeCorrupt, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	now := s.now()
	if rec.RevokedAt != nil {
		s.observe(ctx, OutcomeRevoked, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	if !now.Before(rec.ExpiresAt) {
		s.observe(ctx, OutcomeExpired, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	if subtle.ConstantTimeCompare([]byte(rec.Resource), []byte(req.Audience)) != 1 {
		s.observe(ctx, OutcomeAudienceRefused, pt.kind, tokenID)
		return Principal{}, ErrInvalid
	}
	p := Principal{
		TokenID: tokenID, Kind: rec.Kind, SubjectType: rec.SubjectType, SubjectID: rec.SubjectID,
		OrgID: rec.OrgID, CreatedBy: rec.CreatedBy, ClientID: rec.ClientID, Resource: rec.Resource,
		Scopes: scopes.intersect(s.allowed), ExpiresAt: rec.ExpiresAt,
	}
	if s.cfg.CheckSubject != nil {
		if err := s.cfg.CheckSubject(ctx, p); err != nil {
			// A check that failed because the request's context ended, or
			// because the host's directory is down, is no verdict on the
			// subject: it must not read as a refused token.
			if errors.Is(err, ErrUnavailable) || ctx.Err() != nil {
				return Principal{}, s.storeFailure(ctx, pt.kind, tokenID)
			}
			s.observe(ctx, OutcomeSubjectRefused, pt.kind, tokenID)
			return Principal{}, ErrInvalid
		}
	}
	s.observe(ctx, OutcomeOK, pt.kind, tokenID)
	s.touch(ctx, rec, now, req.ClientIP, tokenID)
	return p, nil
}

// storeFailure separates a caller that went away from a store outage: only
// the latter should page anyone. A deadline is an outage: the caller is
// still waiting for an answer, and a store too slow for the deadline is
// exactly what an alert on OutcomeUnavailable should see. The error then
// wraps both ErrUnavailable and context.DeadlineExceeded.
func (s *Service) storeFailure(ctx context.Context, k Kind, tokenID string) error {
	switch ctxErr := ctx.Err(); {
	case errors.Is(ctxErr, context.Canceled):
		s.observe(ctx, OutcomeCanceled, k, tokenID)
		return ctxErr
	case ctxErr != nil:
		s.observe(ctx, OutcomeUnavailable, k, tokenID)
		return fmt.Errorf("%w: %w", ErrUnavailable, ctxErr)
	}
	s.observe(ctx, OutcomeUnavailable, k, tokenID)
	return ErrUnavailable
}

// touch writes last-used when the stored value is stale. It never decides
// the request, and it never holds it for long: the write runs on its own
// goroutine under a context the request's cancellation cannot end, and
// Verify waits for it at most touchTimeout (or until the request ends). A
// driver busy-waiting on a locked SQLite file does not honour cancellation,
// so a timeout on the call alone would not bound the request. A write that
// fails after Verify returned still reports OutcomeTouchFailed.
//
// At most one write per token is in flight, and at most maxTouchesInFlight
// in total, so a slow writer under load costs a bounded number of
// goroutines rather than one per request.
func (s *Service) touch(ctx context.Context, rec Record, now time.Time, clientIP, tokenID string) {
	staleBefore := now.Add(-s.cfg.LastUsedInterval)
	if rec.LastUsedAt != nil && rec.LastUsedAt.After(staleBefore) {
		return
	}
	if _, busy := s.touching.LoadOrStore(rec.ID, struct{}{}); busy {
		return // the write already in flight records this use too
	}
	select {
	case s.touchSlots <- struct{}{}:
	default:
		s.touching.Delete(rec.ID)
		s.observe(ctx, OutcomeTouchFailed, rec.Kind, tokenID)
		return
	}
	ip := ""
	if s.cfg.RecordIP {
		ip = normaliseIP(clientIP)
	}
	bg := context.WithoutCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { <-s.touchSlots }()
		defer s.touching.Delete(rec.ID)
		// An Observer that panics must not take the process down from a
		// goroutine no HTTP server recovers.
		defer func() { _ = recover() }()
		tctx, cancel := context.WithTimeout(bg, touchWriteTimeout)
		defer cancel()
		if err := s.cfg.Store.Touch(tctx, rec.ID, now, ip, staleBefore); err != nil {
			s.observe(bg, OutcomeTouchFailed, rec.Kind, tokenID)
		}
	}()
	wait := time.NewTimer(touchTimeout)
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
	case <-ctx.Done():
	}
}

// neverBearer are the kinds Verify refuses whatever the caller accepts.
var neverBearer = map[Kind]bool{KindRefresh: true, KindDevice: true, KindAuthCode: true}

func acceptsKind(accept []Kind, k Kind) bool {
	if len(accept) == 0 {
		return k == KindPAT
	}
	for _, a := range accept {
		if a == k {
			return true
		}
	}
	return false
}

// IssueRequest describes a new token.
type IssueRequest struct {
	Kind        Kind
	OrgID       string
	SubjectType string
	SubjectID   string
	// CreatedBy is who minted the token when that is not the subject (a
	// user creating an agent token). Optional.
	CreatedBy string
	Name      string
	Scopes    []Scope
	ExpiresAt time.Time
	// ClientID and Resource bind OAuth tokens to a client and an audience
	// (RFC 8707). Optional.
	ClientID string
	Resource string
	// Metadata is a JSON object of at most MaxMetadataBytes. Optional.
	Metadata json.RawMessage
}

// Token is a stored token as a host sees it. It never holds the secret or
// its hash.
type Token struct {
	ID            string
	Kind          Kind
	Name          string
	SubjectType   string
	SubjectID     string
	OrgID         string
	CreatedBy     string
	ClientID      string
	Resource      string
	Metadata      json.RawMessage
	Scopes        Scopes
	CreatedAt     time.Time
	ExpiresAt     time.Time
	LastUsedAt    *time.Time
	LastUsedIP    string
	RevokedAt     *time.Time
	RevokedReason RevokeReason
	ReplacedBy    string
}

// Issued is a new token: its metadata and the plaintext, shown once.
type Issued struct {
	Token  Token
	Secret Secret
}

// Issue creates a token.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (Issued, error) {
	prefix, ok := s.formats.prefixOf(req.Kind)
	// Device codes, authorization codes and refresh tokens are minted by
	// their grants only: issued here they would have no grant behind them.
	if !ok || req.Kind == KindDevice || req.Kind == KindAuthCode || req.Kind == KindRefresh {
		return Issued{}, invalidField(fieldKind)
	}
	now := s.now()
	scopes, err := s.checkIssue(req, now)
	if err != nil {
		return Issued{}, err
	}
	rec := Record{
		Kind: req.Kind, Prefix: prefix, HashAlg: HashAlgSHA256, Name: req.Name,
		SubjectType: req.SubjectType, SubjectID: req.SubjectID, OrgID: req.OrgID, CreatedBy: req.CreatedBy,
		ClientID: req.ClientID, Resource: req.Resource, Metadata: string(req.Metadata),
		Scopes: scopes.String(), CreatedAt: now, ExpiresAt: req.ExpiresAt.UTC().Truncate(timePrecision),
	}
	var secret string
	err = s.withFreshID(ctx, prefix, &rec, &secret, func(ctx context.Context, tx StoreTx) error {
		if err := tx.Insert(ctx, rec); err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{
			Type: EventIssued, TokenID: TokenIDPrefix + rec.ID, Kind: rec.Kind, OrgID: rec.OrgID,
			SubjectType: rec.SubjectType, SubjectID: rec.SubjectID, Actor: actorOr(req.CreatedBy, req.SubjectID),
		})
	})
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: tokenOf(rec), Secret: Secret{value: secret}}, nil
}

// withFreshID mints a token into rec/secret and runs fn in a write
// transaction, retrying with a new id when the id already exists.
func (s *Service) withFreshID(ctx context.Context, prefix string, rec *Record, secret *string,
	fn func(ctx context.Context, tx StoreTx) error) error {
	for attempt := 0; ; attempt++ {
		id, raw, err := newToken(s.cfg.Rand, prefix)
		if err != nil {
			return s.writeErr(ctx, err)
		}
		rec.ID, rec.Hash, *secret = id, hashToken(raw), raw
		err = s.cfg.Store.Write(ctx, fn)
		if !errors.Is(err, ErrDuplicateID) || attempt+1 >= issueAttempts {
			return s.writeErr(ctx, err)
		}
	}
}

// writeErr keeps request errors and the caller's own sentinels, and turns
// everything else from the store into ErrUnavailable (or the context's
// error).
func (s *Service) writeErr(ctx context.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrNotFound), errors.Is(err, ErrRevoked),
		errors.Is(err, ErrKindNotConfigured), errors.Is(err, ErrTooManyPending), errors.Is(err, ErrInvalidConfig),
		errors.Is(err, ErrTooManyGrants), errors.Is(err, ErrInvalidGrant), errors.Is(err, ErrInvalidScope):
		return err
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errEventRejected):
		return err
	default:
		return ErrUnavailable
	}
}

// errCorruptRow marks a stored row that cannot be used. Like any other
// store failure it reaches the caller as ErrUnavailable.
var errCorruptRow = errors.New("symbolon: corrupt token row")

// errEventRejected wraps an OnEvent error so it is returned as the host's
// own error, not as a store outage.
var errEventRejected = errors.New("symbolon: OnEvent rejected the change")

type eventError struct{ err error }

func (e *eventError) Error() string   { return errEventRejected.Error() + ": " + e.err.Error() }
func (e *eventError) Unwrap() []error { return []error{errEventRejected, e.err} }

func (s *Service) emit(ctx context.Context, tx StoreTx, e Event) error {
	if s.cfg.OnEvent == nil {
		return nil
	}
	if err := s.cfg.OnEvent(ctx, tx.Executor(), e); err != nil {
		return &eventError{err: err}
	}
	return nil
}

func actorOr(actor, fallback string) string {
	if actor != "" {
		return actor
	}
	return fallback
}

func (s *Service) checkIssue(req IssueRequest, now time.Time) (Scopes, error) {
	if !s.cfg.ValidateOwner(req.OrgID) {
		return nil, invalidField(fieldOrgID)
	}
	if !subjectTypePattern.MatchString(req.SubjectType) {
		return nil, invalidField(fieldSubjectType)
	}
	if !s.cfg.ValidateOwner(req.SubjectID) {
		return nil, invalidField(fieldSubjectID)
	}
	if req.CreatedBy != "" && !s.cfg.ValidateOwner(req.CreatedBy) {
		return nil, invalidField(fieldCreatedBy)
	}
	if !validText(req.Name, 1, MaxNameRunes) {
		return nil, invalidField(fieldName)
	}
	scopes, err := s.checkScopes(req.Scopes)
	if err != nil {
		return nil, err
	}
	if err := s.checkExpiry(req.Kind, req.ExpiresAt, now); err != nil {
		return nil, err
	}
	if req.ClientID != "" && !validText(req.ClientID, 1, MaxClientIDLen) {
		return nil, invalidField(fieldClientID)
	}
	// A resource binds an access token to an audience; on any other kind
	// it would mean nothing to Verify.
	if !validResource(req.Resource) || (req.Resource != "" && req.Kind != KindAccess) {
		return nil, invalidField(fieldResource)
	}
	if !validMetadata(req.Metadata) {
		return nil, invalidField(fieldMetadata)
	}
	return scopes, nil
}

func (s *Service) checkScopes(in []Scope) (Scopes, error) {
	scopes, ok := canonicalScopes(in)
	if !ok || len(scopes) == 0 || len(scopes) > MaxScopesPerToken {
		return nil, invalidField(fieldScopes)
	}
	for _, sc := range scopes {
		if !s.allowed[sc] {
			return nil, invalidField(fieldScopes)
		}
	}
	return scopes, nil
}

// checkExpiry bounds a token's expiry by its kind's lifetime.
func (s *Service) checkExpiry(k Kind, exp, now time.Time) error {
	exp = exp.UTC().Truncate(timePrecision)
	if !exp.After(now) || exp.Sub(now) > s.maxLifetime(k) {
		return invalidField(fieldExpiresAt)
	}
	return nil
}

func (s *Service) maxLifetime(k Kind) time.Duration {
	if d, ok := s.cfg.KindLifetimes[k]; ok {
		return d
	}
	var def time.Duration
	switch k {
	case KindAccess:
		def = DefaultAccessLifetime
	case KindRefresh:
		def = DefaultRefreshLifetime
	default:
		return s.cfg.MaxLifetime
	}
	return min(def, s.cfg.MaxLifetime)
}

func tokenOf(r Record) Token {
	scopes, _ := parseStoredScopes(r.Scopes)
	t := Token{
		ID: TokenIDPrefix + r.ID, Kind: r.Kind, Name: r.Name, SubjectType: r.SubjectType, SubjectID: r.SubjectID,
		OrgID: r.OrgID, CreatedBy: r.CreatedBy, ClientID: r.ClientID, Resource: r.Resource, Scopes: scopes,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, LastUsedAt: r.LastUsedAt, LastUsedIP: r.LastUsedIP,
		RevokedAt: r.RevokedAt, RevokedReason: RevokeReason(r.RevokedReason),
	}
	if r.Metadata != "" {
		t.Metadata = json.RawMessage(r.Metadata)
	}
	if r.ReplacedBy != "" {
		t.ReplacedBy = TokenIDPrefix + r.ReplacedBy
	}
	return t
}

// bareID turns a tok_… id into the stored id. A malformed id can match
// nothing, so it is reported as not found.
func bareID(tokenID string) (string, bool) {
	id, ok := strings.CutPrefix(tokenID, TokenIDPrefix)
	return id, ok && len(id) == IDLength && isBase62(id)
}

// RevokeRequest revokes one token.
type RevokeRequest struct {
	OrgID string
	// SubjectID, when set, also requires the token to belong to this
	// subject: the safe default for "a user revokes their own token".
	SubjectID string
	TokenID   string
	Reason    RevokeReason
	Actor     string
}

// Revoke revokes a token. Revoking an already revoked token succeeds and
// keeps the first revocation. A token of an OAuth grant ends the whole
// grant, even when that token was already revoked. A token of another org
// (or subject) is ErrNotFound.
func (s *Service) Revoke(ctx context.Context, req RevokeRequest) error {
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return err
	}
	if !callerReasons[req.Reason] {
		return invalidField(fieldReason)
	}
	id, ok := bareID(req.TokenID)
	if !ok {
		return ErrNotFound
	}
	err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		now := s.now()
		rec, err := tx.Get(ctx, id)
		if errors.Is(err, ErrNotFound) || (err == nil && !owns(rec, req.OrgID, req.SubjectID)) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if rec.FamilyID != "" {
			return s.revokeGrantToken(ctx, tx, rec, req, now)
		}
		n, err := tx.Revoke(ctx, RevokeQuery{OrgID: req.OrgID, SubjectID: req.SubjectID, TokenID: id, At: now, Reason: req.Reason})
		if err != nil || n == 0 {
			return err // already revoked: idempotent, no second event
		}
		return s.emit(ctx, tx, Event{
			Type: EventRevoked, TokenID: TokenIDPrefix + id, Kind: rec.Kind, OrgID: rec.OrgID,
			SubjectType: rec.SubjectType, SubjectID: rec.SubjectID, Actor: req.Actor, Reason: req.Reason,
		})
	})
	return s.writeErr(ctx, err)
}

// revokeGrantToken revokes a token of an OAuth grant by ending the grant:
// a sibling refresh token could otherwise mint new tokens. The family row
// is locked first (the global order is codes, families, tokens), and the
// grant ends even when this token was already revoked (a rotated refresh
// token), which is how a host stops a grant it knows only one token id of.
// Events are reported only when the grant changed.
func (s *Service) revokeGrantToken(ctx context.Context, tx StoreTx, rec Record, req RevokeRequest, now time.Time) error {
	otx, err := oauthTx(tx)
	if err != nil {
		return err
	}
	actor := actorOr(req.Actor, req.SubjectID)
	changed, err := s.revokeFamily(ctx, tx, otx, rec.FamilyID, req.Reason, actor, now)
	if err != nil || !changed {
		return err
	}
	return s.emit(ctx, tx, Event{
		Type: EventRevoked, TokenID: TokenIDPrefix + rec.ID, Kind: rec.Kind, OrgID: rec.OrgID,
		SubjectType: rec.SubjectType, SubjectID: rec.SubjectID, Actor: actor, Reason: req.Reason,
		FamilyID: FamilyIDPrefix + rec.FamilyID, ClientID: rec.ClientID,
	})
}

func owns(r Record, orgID, subjectID string) bool {
	return r.OrgID == orgID && (subjectID == "" || r.SubjectID == subjectID)
}

func (s *Service) checkManage(orgID, subjectID, actor string) error {
	if !s.cfg.ValidateOwner(orgID) {
		return invalidField(fieldOrgID)
	}
	if subjectID != "" && !s.cfg.ValidateOwner(subjectID) {
		return invalidField(fieldSubjectID)
	}
	if actor != "" && (!validText(actor, 1, MaxActorLen) || !s.cfg.ValidateOwner(actor)) {
		return invalidField(fieldActor)
	}
	return nil
}

// RevokeAllRequest revokes every token of an org, or of one subject in it
// (offboarding).
type RevokeAllRequest struct {
	OrgID     string
	SubjectID string
	Reason    RevokeReason
	Actor     string
}

// RevokeAll revokes every unrevoked, unexpired token selected by req and
// returns how many it revoked.
func (s *Service) RevokeAll(ctx context.Context, req RevokeAllRequest) (int64, error) {
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return 0, err
	}
	if !callerReasons[req.Reason] {
		return 0, invalidField(fieldReason)
	}
	var n int64
	err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		now := s.now()
		// The global lock order is codes, families, tokens: unconsumed
		// codes first (one issued before the offboarding cannot start a
		// grant after it, and an exchange holding its code finishes before
		// the families are read), then the grants (a refresh holding its
		// family finishes before the tokens are read), then every token.
		if otx, ok := tx.(OAuthStoreTx); ok {
			if _, err := otx.InvalidateAuthCodes(ctx, req.OrgID, req.SubjectID, now, now.Add(-codeInvalidateSlack)); err != nil {
				return err
			}
			if _, err := otx.RevokeFamilies(ctx, req.OrgID, req.SubjectID, now, req.Reason); err != nil {
				return err
			}
		}
		var err error
		// Expired tokens are skipped: they authenticate nothing, and the
		// purge deletes them (in an order RevokeAll's scan cannot match).
		n, err = tx.Revoke(ctx, RevokeQuery{OrgID: req.OrgID, SubjectID: req.SubjectID, At: now, Reason: req.Reason, NotExpiredAt: &now})
		if err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{
			Type: EventRevokedAll, OrgID: req.OrgID, SubjectID: req.SubjectID, Actor: req.Actor,
			Reason: req.Reason, Count: n,
		})
	})
	if err != nil {
		return 0, s.writeErr(ctx, err)
	}
	return n, nil
}

// RotateRequest replaces a token with a new one.
type RotateRequest struct {
	OrgID     string
	SubjectID string
	TokenID   string
	ExpiresAt time.Time
	Actor     string
}

// Rotate issues a replacement for a live token (same owner, kind, name,
// client, resource and metadata; scopes narrowed to those still granted)
// and revokes the old one, atomically. Of concurrent rotations of one token
// exactly one succeeds; the others get ErrRevoked. A revoked or expired
// token is ErrRevoked; another org's token is ErrNotFound.
func (s *Service) Rotate(ctx context.Context, req RotateRequest) (Issued, error) {
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return Issued{}, err
	}
	oldID, ok := bareID(req.TokenID)
	if !ok {
		return Issued{}, ErrNotFound
	}
	now := s.now()
	// The kind's own bound is checked once the token is read; an expiry
	// in the past is refused before any storage work.
	if !req.ExpiresAt.UTC().Truncate(timePrecision).After(now) {
		return Issued{}, invalidField(fieldExpiresAt)
	}
	return s.rotate(ctx, req, oldID, now)
}

func (s *Service) rotate(ctx context.Context, req RotateRequest, oldID string, now time.Time) (Issued, error) {
	var out Record
	var secret string
	for attempt := 0; ; attempt++ {
		err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
			old, err := tx.Get(ctx, oldID)
			if errors.Is(err, ErrNotFound) || (err == nil && !owns(old, req.OrgID, req.SubjectID)) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if old.RevokedAt != nil || !now.Before(old.ExpiresAt) {
				return ErrRevoked
			}
			// An OAuth token is renewed by RefreshTokens, within its grant.
			if old.FamilyID != "" {
				return invalidField(fieldKind)
			}
			if err := s.checkExpiry(old.Kind, req.ExpiresAt, now); err != nil {
				return err
			}
			// The replacement carries the prefix configured for the kind
			// today: a renamed prefix must not mint a token Verify can no
			// longer parse, and a kind no longer configured is not renewed.
			prefix, ok := s.formats.prefixOf(old.Kind)
			if !ok {
				return ErrKindNotConfigured
			}
			stored, ok := parseStoredScopes(old.Scopes)
			if !ok {
				return errCorruptRow
			}
			scopes := stored.intersect(s.allowed)
			if len(scopes) == 0 {
				return invalidField(fieldScopes)
			}
			id, raw, err := newToken(s.cfg.Rand, prefix)
			if err != nil {
				return err
			}
			// The guarded UPDATE is the arbiter between concurrent
			// rotations: only one sees the row unrevoked.
			n, err := tx.Revoke(ctx, RevokeQuery{
				OrgID: req.OrgID, SubjectID: req.SubjectID, TokenID: oldID, At: now,
				Reason: ReasonRotated, ReplacedBy: id, NotExpiredAt: &now,
			})
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrRevoked
			}
			out = old
			out.ID, out.Prefix, out.Hash, out.HashAlg, out.Scopes = id, prefix, hashToken(raw), HashAlgSHA256, scopes.String()
			out.CreatedAt, out.ExpiresAt = now, req.ExpiresAt.UTC().Truncate(timePrecision)
			out.LastUsedAt, out.LastUsedIP, out.RevokedAt, out.RevokedReason, out.ReplacedBy = nil, "", nil, "", ""
			secret = raw
			if err := tx.Insert(ctx, out); err != nil {
				return err
			}
			return s.emit(ctx, tx, Event{
				Type: EventRotated, TokenID: TokenIDPrefix + oldID, Kind: old.Kind, OrgID: old.OrgID,
				SubjectType: old.SubjectType, SubjectID: old.SubjectID, Actor: req.Actor,
				Reason: ReasonRotated, ReplacedBy: TokenIDPrefix + id,
			})
		})
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		if err != nil {
			return Issued{}, s.writeErr(ctx, err)
		}
		return Issued{Token: tokenOf(out), Secret: Secret{value: secret}}, nil
	}
}

// ListRequest selects tokens of an org (and subject). Expired tokens are
// listed; revoked ones only with IncludeRevoked.
type ListRequest struct {
	OrgID          string
	SubjectID      string
	Kinds          []Kind
	IncludeRevoked bool
	// Limit is the page size, 1 to MaxListLimit. Zero means
	// DefaultListLimit.
	Limit int
	// Cursor is ListPage.NextCursor of the previous page.
	Cursor string
}

// ListPage is one page of tokens, oldest first.
type ListPage struct {
	Items      []Token
	NextCursor string
}

// List returns one page of tokens.
func (s *Service) List(ctx context.Context, req ListRequest) (ListPage, error) {
	if err := s.checkManage(req.OrgID, req.SubjectID, ""); err != nil {
		return ListPage{}, err
	}
	limit := req.Limit
	if limit == 0 {
		limit = DefaultListLimit
	}
	if limit < 1 || limit > MaxListLimit {
		return ListPage{}, invalidField(fieldLimit)
	}
	for _, k := range req.Kinds {
		if !knownKinds[k] {
			return ListPage{}, invalidField(fieldKinds)
		}
	}
	q := ListQuery{OrgID: req.OrgID, SubjectID: req.SubjectID, Kinds: req.Kinds, IncludeRevoked: req.IncludeRevoked, Limit: limit + 1}
	if req.Cursor != "" {
		at, id, ok := decodeCursor(req.Cursor)
		if !ok {
			return ListPage{}, invalidField(fieldCursor)
		}
		q.AfterCreatedAt, q.AfterID = at, id
	}
	recs, err := s.cfg.Store.List(ctx, q)
	if err != nil {
		if ctx.Err() != nil {
			return ListPage{}, ctx.Err()
		}
		return ListPage{}, ErrUnavailable
	}
	page := ListPage{Items: make([]Token, 0, min(len(recs), limit))}
	for i, r := range recs {
		if i == limit {
			last := recs[limit-1]
			page.NextCursor = encodeCursor(last.CreatedAt, last.ID)
			break
		}
		page.Items = append(page.Items, tokenOf(r))
	}
	return page, nil
}

// The cursor is opaque to callers: base64url of "<created_at>|<id>".
func encodeCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(cursorTimeForm) + cursorSep + id))
}

func decodeCursor(c string) (time.Time, string, bool) {
	if len(c) > maxCursorLen {
		return time.Time{}, "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", false
	}
	ts, id, ok := strings.Cut(string(b), cursorSep)
	if !ok || len(id) != IDLength || !isBase62(id) {
		return time.Time{}, "", false
	}
	at, err := time.Parse(cursorTimeForm, ts)
	if err != nil {
		return time.Time{}, "", false
	}
	return at, id, true
}
