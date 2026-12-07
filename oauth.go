// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"
)

// OAuth 2.1 authorization code grant defaults and limits. docs/oauth.md is
// the spec.
const (
	DefaultAuthCodeLifetime = time.Minute
	MinAuthCodeLifetime     = time.Second
	MaxAuthCodeLifetime     = 10 * time.Minute
	// MinFamilyLifetime bounds OAuthConfig.FamilyLifetime from below.
	MinFamilyLifetime = time.Minute
	// DefaultAccessLifetime and DefaultRefreshLifetime apply when
	// Config.KindLifetimes names no lifetime for the kind (capped by
	// MaxLifetime): a bearer access token is short-lived unless the host
	// says otherwise, never MaxLifetime (the PAT bound) by accident.
	DefaultAccessLifetime  = time.Hour
	DefaultRefreshLifetime = 30 * 24 * time.Hour
	// DefaultFamilyLifetime caps a consented grant: however often its
	// refresh token rotates, no token of it outlives this.
	DefaultFamilyLifetime = 90 * 24 * time.Hour
	// DefaultRefreshReuseLeeway forgives a client that presents the
	// refresh token it just rotated (a lost response, two sessions
	// refreshing at once): within it the old token is refused without
	// revoking the grant.
	DefaultRefreshReuseLeeway = 10 * time.Second
	MaxRefreshReuseLeeway     = time.Minute
	// DefaultMaxFamiliesPerSubject bounds the live grants of one subject;
	// MaxFamiliesPerSubjectLimit bounds the setting (and ListGrants).
	DefaultMaxFamiliesPerSubject = 20
	MaxFamiliesPerSubjectLimit   = 200
	// DefaultMaxRefreshesPerFamily bounds how often one grant's refresh
	// token rotates. Rotated refresh rows are kept until the grant is
	// purged (reuse detection), so this bounds a grant's rows: at most
	// MaxFamiliesPerSubject × MaxRefreshesPerFamily refresh rows per
	// subject. One refresh an hour (the default access lifetime) needs
	// 2160 over the default 90-day grant; a client refreshing faster runs
	// out sooner and asks the subject again.
	// MaxRefreshesPerFamilyLimit bounds the setting.
	DefaultMaxRefreshesPerFamily = 3000
	MaxRefreshesPerFamilyLimit   = 1000000
	// AuthCodeIDPrefix is how a code id is shown (cod_…), FamilyIDPrefix
	// how a grant is (fam_…).
	AuthCodeIDPrefix = "cod_"
	FamilyIDPrefix   = "fam_"
	// MaxRedirectURILen bounds a redirect URI.
	MaxRedirectURILen = 2048
	// CodeChallengeMethodS256 is the only PKCE method (OAuth 2.1).
	CodeChallengeMethodS256 = "S256"

	schemeHTTPS  = "https"
	schemeHTTP   = "http"
	loopbackV4   = "127.0.0.1"
	loopbackV6   = "::1"
	loopbackName = "localhost"

	// codeChallengeLen is base64url without padding of a SHA-256.
	codeChallengeLen = 43
	minVerifierLen   = 43
	maxVerifierLen   = 128
	// maxListGrants bounds ListGrants: MaxFamiliesPerSubject is the real
	// bound, this one holds when the cap was lowered later.
	maxListGrants = MaxFamiliesPerSubjectLimit
	// MaxPurgeBatch bounds PurgeOAuth's limit.
	MaxPurgeBatch = 10000
	// PurgeMinAge is how long past its expiry a grant or code must be
	// before PurgeOAuth deletes it, whatever before says. Revocations
	// touch only grants that have not expired and codes that expired less
	// than codeInvalidateSlack ago, so the rows a purge locks and the rows
	// a revocation locks are disjoint and the two never deadlock, even
	// when their clocks were read a little apart.
	PurgeMinAge = time.Minute
	// codeInvalidateSlack: RevokeAll invalidates codes that expired this
	// recently too (an exchange's clock may trail RevokeAll's).
	codeInvalidateSlack = 30 * time.Second
)

// Request field names in RequestError.
const (
	fieldRedirectURI   = "RedirectURI"
	fieldCodeChallenge = "CodeChallenge"
	fieldChallengeAlg  = "CodeChallengeMethod"
)

// Config field names in ConfigError.
const (
	cfgOAuth      = "OAuth"
	cfgOAuthStore = "Store.OAuth"
)

// OAuthConfig configures the authorization code grant. Zero values take
// the defaults; a negative RefreshReuseLeeway means none (every reuse of a
// rotated token revokes the grant). The access token's lifetime is the
// KindAccess lifetime (Config.KindLifetimes, else DefaultAccessLifetime);
// the refresh token's is the KindRefresh lifetime (else
// DefaultRefreshLifetime), an idle limit renewed by each rotation; both
// are capped by MaxLifetime and the family's expiry.
//
// MaxRefreshesPerFamily bounds a grant's rotations: past it a refresh is
// refused with ErrInvalidGrant and the client asks the subject again.
type OAuthConfig struct {
	CodeLifetime          time.Duration
	FamilyLifetime        time.Duration
	RefreshReuseLeeway    time.Duration
	MaxFamiliesPerSubject int
	MaxRefreshesPerFamily int
}

func (o *OAuthConfig) normalise() error {
	if o.CodeLifetime == 0 {
		o.CodeLifetime = DefaultAuthCodeLifetime
	}
	if o.FamilyLifetime == 0 {
		o.FamilyLifetime = DefaultFamilyLifetime
	}
	switch {
	case o.RefreshReuseLeeway == 0:
		o.RefreshReuseLeeway = DefaultRefreshReuseLeeway
	case o.RefreshReuseLeeway < 0:
		o.RefreshReuseLeeway = 0
	}
	if o.MaxFamiliesPerSubject == 0 {
		o.MaxFamiliesPerSubject = DefaultMaxFamiliesPerSubject
	}
	if o.MaxRefreshesPerFamily == 0 {
		o.MaxRefreshesPerFamily = DefaultMaxRefreshesPerFamily
	}
	if o.CodeLifetime < MinAuthCodeLifetime || o.CodeLifetime > MaxAuthCodeLifetime || o.FamilyLifetime < MinFamilyLifetime ||
		o.RefreshReuseLeeway > MaxRefreshReuseLeeway || o.MaxFamiliesPerSubject < 1 ||
		o.MaxFamiliesPerSubject > MaxFamiliesPerSubjectLimit || o.MaxRefreshesPerFamily < 1 ||
		o.MaxRefreshesPerFamily > MaxRefreshesPerFamilyLimit {
		return invalidConfig(cfgOAuth)
	}
	return nil
}

// AuthCodeRequest issues a code after the subject consented. The host has
// already authenticated the subject and validated the client and its
// redirect URI; symbolon binds the code to them.
type AuthCodeRequest struct {
	ClientID    string
	RedirectURI string
	// CodeChallenge is the client's PKCE challenge; CodeChallengeMethod
	// must be "S256".
	CodeChallenge       string
	CodeChallengeMethod string
	// Resource is the audience (RFC 8707) of the tokens. Required.
	Resource    string
	Scopes      []Scope
	OrgID       string
	SubjectType string
	SubjectID   string
	// Actor is who consented (usually the subject).
	Actor string
	// Name names the grant and its tokens (the client's name).
	Name string
}

// AuthCode is an issued code, shown once.
type AuthCode struct {
	ID        string
	Code      Secret
	ExpiresAt time.Time
}

// ExchangeRequest is the client's token request for a code. Every field is
// untrusted.
type ExchangeRequest struct {
	Code         string
	ClientID     string
	RedirectURI  string
	CodeVerifier string
	// Resource, when set, must equal the code's; empty means the code's.
	Resource string
}

// RefreshRequest is the client's refresh_token request.
type RefreshRequest struct {
	Token    string
	ClientID string
	// Resource, when set, must equal the grant's.
	Resource string
	// Scopes, when set, narrow the new tokens; they must be granted.
	Scopes []Scope
}

// TokenPair is what an exchange or a refresh returns.
type TokenPair struct {
	GrantID string
	Access  Issued
	Refresh Issued
}

// Grant is a live family as a host lists it.
type Grant struct {
	ID              string
	ClientID        string
	Resource        string
	Name            string
	Scopes          Scopes
	CreatedAt       time.Time
	ExpiresAt       time.Time
	LastRefreshedAt *time.Time
	// RefreshCount is how many times the grant's refresh token rotated
	// (OAuthConfig.MaxRefreshesPerFamily bounds it).
	RefreshCount int
}

// RevokeOAuthTokenRequest is the client's RFC 7009 revocation request.
// Both fields are untrusted.
type RevokeOAuthTokenRequest struct {
	Token    string
	ClientID string
}

// RevokeGrantRequest revokes one grant of a subject.
type RevokeGrantRequest struct {
	OrgID     string
	SubjectID string
	GrantID   string
	Reason    RevokeReason
	Actor     string
}

// errRefreshRaced: a concurrent refresh rotated the token first. The
// transaction rolls back and the retry applies the reuse rules.
var errRefreshRaced = errors.New("symbolon: refresh token rotated concurrently")

func (s *Service) oauthStore() (OAuthStore, error) {
	st, ok := s.cfg.Store.(OAuthStore)
	if !ok {
		return nil, invalidConfig(cfgOAuthStore)
	}
	return st, nil
}

func oauthTx(tx StoreTx) (OAuthStoreTx, error) {
	otx, ok := tx.(OAuthStoreTx)
	if !ok {
		return nil, invalidConfig(cfgOAuthStore)
	}
	return otx, nil
}

// oauthPrefixes returns the code, access and refresh prefixes; the grant
// cannot run without all three.
func (s *Service) oauthPrefixes() (code, access, refresh string, err error) {
	code, okC := s.formats.prefixOf(KindAuthCode)
	access, okA := s.formats.prefixOf(KindAccess)
	refresh, okR := s.formats.prefixOf(KindRefresh)
	if !okC || !okA || !okR {
		return "", "", "", invalidConfig(cfgKinds)
	}
	return code, access, refresh, nil
}

func (s *Service) oauthReady() (OAuthStore, string, string, string, error) {
	st, err := s.oauthStore()
	if err != nil {
		return nil, "", "", "", err
	}
	c, a, r, err := s.oauthPrefixes()
	return st, c, a, r, err
}

// IssueAuthCode issues an authorization code bound to the client, redirect
// URI, PKCE challenge, resource, scopes and subject. Call it only after the
// subject consented, as that subject.
func (s *Service) IssueAuthCode(ctx context.Context, req AuthCodeRequest) (AuthCode, error) {
	_, codePrefix, _, _, err := s.oauthReady()
	if err != nil {
		return AuthCode{}, err
	}
	if !validText(req.ClientID, 1, MaxClientIDLen) {
		return AuthCode{}, invalidField(fieldClientID)
	}
	if !validRedirectURI(req.RedirectURI) {
		return AuthCode{}, invalidField(fieldRedirectURI)
	}
	if req.CodeChallengeMethod != CodeChallengeMethodS256 {
		return AuthCode{}, invalidField(fieldChallengeAlg)
	}
	if !validChallenge(req.CodeChallenge) {
		return AuthCode{}, invalidField(fieldCodeChallenge)
	}
	if req.Resource == "" || !validResource(req.Resource) {
		return AuthCode{}, invalidField(fieldResource)
	}
	if !subjectTypePattern.MatchString(req.SubjectType) {
		return AuthCode{}, invalidField(fieldSubjectType)
	}
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return AuthCode{}, err
	}
	if req.SubjectID == "" {
		return AuthCode{}, invalidField(fieldSubjectID)
	}
	if !validText(req.Name, 1, MaxNameRunes) {
		return AuthCode{}, invalidField(fieldName)
	}
	scopes, err := s.checkScopes(req.Scopes)
	if err != nil {
		return AuthCode{}, err
	}
	now := s.now()
	rec := AuthCodeRecord{
		HashAlg: HashAlgSHA256, ClientID: req.ClientID, RedirectURI: req.RedirectURI, CodeChallenge: req.CodeChallenge,
		Resource: req.Resource, Scopes: scopes.String(), OrgID: req.OrgID, SubjectType: req.SubjectType,
		SubjectID: req.SubjectID, CreatedBy: actorOr(req.Actor, req.SubjectID), TokenName: req.Name,
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.OAuth.CodeLifetime),
	}
	for attempt := 0; ; attempt++ {
		id, raw, err := newToken(s.cfg.Rand, codePrefix)
		if err != nil {
			return AuthCode{}, s.writeErr(ctx, err)
		}
		fam, err := randomBase62(s.cfg.Rand, IDLength)
		if err != nil {
			return AuthCode{}, s.writeErr(ctx, err)
		}
		rec.ID, rec.CodeHash, rec.FamilyID = id, hashToken(raw), fam
		err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
			otx, err := oauthTx(tx)
			if err != nil {
				return err
			}
			if err := otx.InsertAuthCode(ctx, rec); err != nil {
				return err
			}
			return s.emit(ctx, tx, Event{
				Type: EventCodeIssued, OrgID: rec.OrgID, SubjectType: rec.SubjectType, SubjectID: rec.SubjectID,
				Actor: rec.CreatedBy, CodeID: AuthCodeIDPrefix + rec.ID, FamilyID: FamilyIDPrefix + rec.FamilyID,
				ClientID: rec.ClientID, Scopes: scopes,
			})
		})
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		if err != nil {
			return AuthCode{}, s.writeErr(ctx, err)
		}
		return AuthCode{ID: AuthCodeIDPrefix + id, Code: Secret{value: raw}, ExpiresAt: rec.ExpiresAt}, nil
	}
}

// ExchangeAuthCode redeems a code for an access and a refresh token. The
// client, redirect URI, resource and PKCE verifier must all match before
// anything is written, so a code seen without its verifier can neither be
// used nor burnt. A second redemption of a matching code is a replay: it
// revokes the grant the first one created (RFC 9700 §4.5). Every refusal
// is ErrInvalidGrant (ErrTooManyGrants at the subject's cap).
func (s *Service) ExchangeAuthCode(ctx context.Context, req ExchangeRequest) (TokenPair, error) {
	st, _, accessPrefix, refreshPrefix, err := s.oauthReady()
	if err != nil {
		return TokenPair{}, err
	}
	pt, ok := s.formats.parse(req.Code)
	if !ok || pt.kind != KindAuthCode || !validVerifier(req.CodeVerifier) {
		return TokenPair{}, ErrInvalidGrant
	}
	// The read path proves the code and the binding first: a guessed or
	// stolen code never takes the write lock.
	pre, err := st.GetAuthCode(ctx, pt.id)
	switch {
	case errors.Is(err, ErrNotFound):
		return TokenPair{}, ErrInvalidGrant
	case err != nil:
		return TokenPair{}, s.writeErr(ctx, err)
	}
	if matched, err := codeBound(pre, pt.raw, req); err != nil || !matched {
		if err != nil {
			return TokenPair{}, ErrUnavailable
		}
		return TokenPair{}, ErrInvalidGrant
	}
	// The host's subject check runs before the transaction (it may query
	// the host's tables on another connection): a subject disabled after
	// consenting cannot start the grant.
	if pre.ConsumedAt == nil {
		if err := s.checkCodeSubject(ctx, pre); err != nil {
			return TokenPair{}, err
		}
	}
	var (
		out     TokenPair
		outcome error
	)
	for attempt := 0; ; attempt++ {
		err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
			// The time is read once the transaction has begun: waiting for
			// the connection or an earlier attempt does not count.
			now := s.now()
			outcome = nil
			otx, err := oauthTx(tx)
			if err != nil {
				return err
			}
			c, err := otx.GetAuthCode(ctx, pt.id)
			if errors.Is(err, ErrNotFound) {
				outcome = ErrInvalidGrant
				return nil
			}
			if err != nil {
				return err
			}
			if matched, err := codeBound(c, pt.raw, req); err != nil || !matched {
				if err != nil {
					return err
				}
				outcome = ErrInvalidGrant
				return nil
			}
			if c.ConsumedAt != nil {
				outcome = ErrInvalidGrant
				_, err := s.revokeFamily(ctx, tx, otx, c.FamilyID, ReasonReplayed, "", now)
				return err
			}
			if !now.Before(c.ExpiresAt) {
				outcome = ErrInvalidGrant
				return nil
			}
			n, err := otx.ConsumeAuthCode(ctx, c.ID, now)
			if err != nil {
				return err
			}
			if n != 1 {
				// Another exchange consumed it between our read and our
				// write (PostgreSQL); that is a replay too.
				outcome = ErrInvalidGrant
				_, err := s.revokeFamily(ctx, tx, otx, c.FamilyID, ReasonReplayed, "", now)
				return err
			}
			pair, err := s.mintFamily(ctx, tx, otx, c, accessPrefix, refreshPrefix, now)
			if err != nil {
				return err
			}
			out = pair
			return s.emit(ctx, tx, Event{
				Type: EventCodeExchanged, Kind: KindAccess, OrgID: c.OrgID, SubjectType: c.SubjectType,
				SubjectID: c.SubjectID, Actor: c.CreatedBy, CodeID: AuthCodeIDPrefix + c.ID, FamilyID: pair.GrantID,
				AccessTokenID: pair.Access.Token.ID, RefreshTokenID: pair.Refresh.Token.ID, ClientID: c.ClientID,
				Scopes: pair.Access.Token.Scopes,
			})
		})
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		break
	}
	switch {
	case errors.Is(err, ErrInvalidGrant):
		return TokenPair{}, ErrInvalidGrant
	case err != nil:
		return TokenPair{}, s.writeErr(ctx, err)
	case outcome != nil:
		return TokenPair{}, outcome
	}
	return out, nil
}

// mintFamily creates the family of a consumed code and its first pair.
func (s *Service) mintFamily(ctx context.Context, tx StoreTx, otx OAuthStoreTx, c AuthCodeRecord,
	accessPrefix, refreshPrefix string, now time.Time) (TokenPair, error) {
	granted, ok := parseStoredScopes(c.Scopes)
	if !ok {
		return TokenPair{}, errCorruptRow
	}
	// A scope the service no longer grants is dropped, as Verify would.
	scopes := granted.intersect(s.allowed)
	if len(scopes) == 0 {
		return TokenPair{}, ErrInvalidGrant
	}
	// The count is exact on SQLite (one writer); on PostgreSQL two
	// concurrent exchanges of one subject may both pass it, so the cap can
	// be exceeded by the number of exchanges in flight (docs/oauth.md).
	live, err := otx.CountLiveFamilies(ctx, c.OrgID, c.SubjectID, now)
	if err != nil {
		return TokenPair{}, err
	}
	if live >= int64(s.cfg.OAuth.MaxFamiliesPerSubject) {
		return TokenPair{}, ErrTooManyGrants
	}
	fam := FamilyRecord{
		ID: c.FamilyID, OrgID: c.OrgID, SubjectType: c.SubjectType, SubjectID: c.SubjectID, ClientID: c.ClientID,
		Resource: c.Resource, Scopes: scopes.String(), Name: c.TokenName, CreatedBy: c.CreatedBy,
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.OAuth.FamilyLifetime),
	}
	if err := otx.InsertFamily(ctx, fam); err != nil {
		if errors.Is(err, ErrDuplicateID) {
			// The family id was drawn with the code; a collision cannot be
			// redrawn here without breaking replay revocation.
			return TokenPair{}, errCorruptRow
		}
		return TokenPair{}, err
	}
	return s.mintPair(ctx, tx, fam, scopes, scopes, accessPrefix, refreshPrefix, now)
}

// mintPair inserts a new access and refresh token of a family. The access
// token may carry fewer scopes than the refresh token (RFC 6749 §6: a
// refresh may narrow the access token, never the refresh token).
func (s *Service) mintPair(ctx context.Context, tx StoreTx, fam FamilyRecord, accessScopes, refreshScopes Scopes,
	accessPrefix, refreshPrefix string, now time.Time) (TokenPair, error) {
	base := Record{
		HashAlg: HashAlgSHA256, Name: fam.Name, SubjectType: fam.SubjectType, SubjectID: fam.SubjectID,
		OrgID: fam.OrgID, CreatedBy: fam.CreatedBy, ClientID: fam.ClientID, Resource: fam.Resource,
		FamilyID: fam.ID, CreatedAt: now,
	}
	pair := TokenPair{GrantID: FamilyIDPrefix + fam.ID}
	for i, k := range []Kind{KindAccess, KindRefresh} {
		prefix, scopes := accessPrefix, accessScopes
		if k == KindRefresh {
			prefix, scopes = refreshPrefix, refreshScopes
		}
		rec := base
		rec.Kind, rec.Prefix, rec.Scopes = k, prefix, scopes.String()
		rec.ExpiresAt = now.Add(s.maxLifetime(k))
		if rec.ExpiresAt.After(fam.ExpiresAt) {
			rec.ExpiresAt = fam.ExpiresAt
		}
		id, raw, err := newToken(s.cfg.Rand, prefix)
		if err != nil {
			return TokenPair{}, err
		}
		rec.ID, rec.Hash = id, hashToken(raw)
		// A duplicate id rolls the whole transaction back; the caller
		// retries with fresh ids.
		if err := tx.Insert(ctx, rec); err != nil {
			return TokenPair{}, err
		}
		iss := Issued{Token: tokenOf(rec), Secret: Secret{value: raw}}
		if i == 0 {
			pair.Access = iss
		} else {
			pair.Refresh = iss
		}
	}
	return pair, nil
}

// RefreshTokens rotates a refresh token: the presented one is retired and a
// new access and refresh token of the same grant are returned. The client
// must be the one the grant was issued to. A rotated token presented again
// within OAuthConfig.RefreshReuseLeeway is refused and nothing else
// happens; later, it revokes the whole grant (reuse detection, RFC 9700
// §4.14). Refusals are ErrInvalidGrant, or ErrInvalidScope for scopes
// beyond the grant.
func (s *Service) RefreshTokens(ctx context.Context, req RefreshRequest) (TokenPair, error) {
	_, _, accessPrefix, refreshPrefix, err := s.oauthReady()
	if err != nil {
		return TokenPair{}, err
	}
	pt, ok := s.formats.parse(req.Token)
	if !ok || pt.kind != KindRefresh {
		return TokenPair{}, ErrInvalidGrant
	}
	var want Scopes
	if len(req.Scopes) > 0 {
		sc, ok := canonicalScopes(req.Scopes)
		if !ok {
			return TokenPair{}, ErrInvalidScope
		}
		want = sc
	}
	pre, err := s.cfg.Store.Get(ctx, pt.id)
	switch {
	case errors.Is(err, ErrNotFound):
		return TokenPair{}, ErrInvalidGrant
	case err != nil:
		return TokenPair{}, s.writeErr(ctx, err)
	}
	if matched, err := tokenMatches(pre, pt); err != nil || !matched {
		if err != nil {
			return TokenPair{}, ErrUnavailable
		}
		return TokenPair{}, ErrInvalidGrant
	}
	if pre.ClientID != req.ClientID || pre.FamilyID == "" || (req.Resource != "" && req.Resource != pre.Resource) {
		return TokenPair{}, ErrInvalidGrant
	}
	// The host's subject check runs before the transaction: it may query
	// the host's own tables on another connection.
	if pre.RevokedAt == nil && s.cfg.CheckSubject != nil {
		stored, ok := parseStoredScopes(pre.Scopes)
		if !ok {
			return TokenPair{}, ErrUnavailable
		}
		p := Principal{
			TokenID: TokenIDPrefix + pre.ID, Kind: pre.Kind, SubjectType: pre.SubjectType, SubjectID: pre.SubjectID,
			OrgID: pre.OrgID, CreatedBy: pre.CreatedBy, ClientID: pre.ClientID, Resource: pre.Resource,
			Scopes: stored.intersect(s.allowed), ExpiresAt: pre.ExpiresAt,
		}
		if err := s.subjectAllowed(ctx, p); err != nil {
			return TokenPair{}, err
		}
	}
	var (
		out     TokenPair
		outcome error
	)
	for attempt := 0; ; attempt++ {
		err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
			// The time is read once the transaction has begun: waiting for
			// the connection or an earlier attempt does not count.
			now := s.now()
			outcome = nil
			otx, err := oauthTx(tx)
			if err != nil {
				return err
			}
			old, err := tx.Get(ctx, pt.id)
			if errors.Is(err, ErrNotFound) {
				outcome = ErrInvalidGrant // purged with its grant meanwhile
				return nil
			}
			if err != nil {
				return err
			}
			if refused, err := s.refreshRefusal(ctx, tx, otx, old, now); refused || err != nil {
				if refused {
					outcome = ErrInvalidGrant
				}
				return err
			}
			// The scopes are decided from the presented token alone, before
			// anything is written: a refused refresh writes nothing.
			stored, ok := parseStoredScopes(old.Scopes)
			if !ok {
				return errCorruptRow
			}
			held := stored.intersect(s.allowed)
			if len(held) == 0 {
				outcome = ErrInvalidGrant
				return nil
			}
			access := held
			if len(want) > 0 {
				for _, sc := range want {
					if !held.Has(sc) {
						outcome = ErrInvalidScope
						return nil
					}
				}
				access = want
			}
			// The family row is the refresh's first lock (the global order
			// is codes, families, tokens), and the guard refuses a grant
			// revoked or expired meanwhile.
			touched, err := otx.TouchFamily(ctx, old.FamilyID, now, s.cfg.OAuth.MaxRefreshesPerFamily)
			if err != nil {
				return err
			}
			if touched != 1 {
				outcome = ErrInvalidGrant
				return nil
			}
			fam, err := otx.GetFamily(ctx, old.FamilyID)
			if err != nil {
				return err // the row just touched exists
			}
			pair, err := s.mintPair(ctx, tx, fam, access, held, accessPrefix, refreshPrefix, now)
			if err != nil {
				return err
			}
			// The guarded UPDATE is the arbiter between concurrent
			// refreshes: only one sees the old token unrevoked.
			newRefresh, _ := bareID(pair.Refresh.Token.ID)
			n, err := tx.Revoke(ctx, RevokeQuery{
				OrgID: old.OrgID, TokenID: old.ID, At: now, Reason: ReasonRotated, ReplacedBy: newRefresh, NotExpiredAt: &now,
			})
			if err != nil {
				return err
			}
			if n != 1 {
				return errRefreshRaced
			}
			if _, err := otx.PruneFamilyTokens(ctx, fam.ID, now); err != nil {
				return err
			}
			out = pair
			return s.emit(ctx, tx, Event{
				Type: EventRefreshed, TokenID: TokenIDPrefix + old.ID, Kind: KindRefresh, OrgID: old.OrgID,
				SubjectType: old.SubjectType, SubjectID: old.SubjectID, Actor: old.SubjectID,
				ReplacedBy: pair.Refresh.Token.ID, FamilyID: pair.GrantID, ClientID: old.ClientID, Scopes: access,
				AccessTokenID: pair.Access.Token.ID, RefreshTokenID: pair.Refresh.Token.ID,
			})
		})
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		// A refresh that lost the race rolled back its pair; the next
		// attempt reads the rotated token and applies the reuse rules.
		if errors.Is(err, errRefreshRaced) && attempt+1 < issueAttempts {
			continue
		}
		break
	}
	switch {
	case errors.Is(err, errRefreshRaced):
		return TokenPair{}, ErrInvalidGrant
	case err != nil:
		return TokenPair{}, s.writeErr(ctx, err)
	case outcome != nil:
		return TokenPair{}, outcome
	}
	return out, nil
}

// refreshRefusal reports whether a refresh token is no longer usable. A
// token rotated within the leeway is refused quietly; one rotated earlier
// is a reuse and revokes its family.
func (s *Service) refreshRefusal(ctx context.Context, tx StoreTx, otx OAuthStoreTx, old Record, now time.Time) (bool, error) {
	if old.RevokedAt != nil {
		// At the leeway itself it is a reuse: with no leeway, every one is.
		if RevokeReason(old.RevokedReason) == ReasonRotated && now.Sub(*old.RevokedAt) >= s.cfg.OAuth.RefreshReuseLeeway {
			_, err := s.revokeFamily(ctx, tx, otx, old.FamilyID, ReasonReplayed, "", now)
			return true, err
		}
		return true, nil
	}
	return !now.Before(old.ExpiresAt), nil
}

// revokeFamily ends a family and its tokens, family row first, and reports
// EventFamilyRevoked when the family changed (only then: revoking twice
// reports once). actor is empty for a replay. It returns whether the
// family changed.
func (s *Service) revokeFamily(ctx context.Context, tx StoreTx, otx OAuthStoreTx, familyID string,
	reason RevokeReason, actor string, now time.Time) (bool, error) {
	changed, n, err := otx.RevokeFamily(ctx, familyID, now, reason)
	if err != nil || !changed {
		// Unchanged: already revoked, or a code replayed before its
		// exchange created the family.
		return false, err
	}
	fam, err := otx.GetFamily(ctx, familyID)
	if err != nil {
		return false, err // the row just revoked exists
	}
	return true, s.emit(ctx, tx, Event{
		Type: EventFamilyRevoked, OrgID: fam.OrgID, SubjectType: fam.SubjectType, SubjectID: fam.SubjectID,
		Actor: actor, Reason: reason, Count: n, FamilyID: FamilyIDPrefix + fam.ID, ClientID: fam.ClientID,
	})
}

// checkCodeSubject runs Config.CheckSubject on the subject of a code
// before its exchange.
func (s *Service) checkCodeSubject(ctx context.Context, c AuthCodeRecord) error {
	if s.cfg.CheckSubject == nil {
		return nil
	}
	granted, ok := parseStoredScopes(c.Scopes)
	if !ok {
		return ErrUnavailable
	}
	return s.subjectAllowed(ctx, Principal{
		Kind: KindAuthCode, SubjectType: c.SubjectType, SubjectID: c.SubjectID, OrgID: c.OrgID,
		CreatedBy: c.CreatedBy, ClientID: c.ClientID, Resource: c.Resource, Scopes: granted.intersect(s.allowed),
		ExpiresAt: c.ExpiresAt,
	})
}

// subjectAllowed maps a CheckSubject refusal to ErrInvalidGrant and an
// outage to ErrUnavailable.
func (s *Service) subjectAllowed(ctx context.Context, p Principal) error {
	if err := s.cfg.CheckSubject(ctx, p); err != nil {
		if errors.Is(err, ErrUnavailable) || ctx.Err() != nil {
			return s.writeErr(ctx, ErrUnavailable)
		}
		return ErrInvalidGrant
	}
	return nil
}

// RevokeOAuthToken is RFC 7009 revocation by the client: a refresh token
// revokes its whole grant, an access token itself. A token that is
// malformed, unknown, of another kind or of another client is ignored and
// nil is returned, as the RFC asks; only an outage is an error.
func (s *Service) RevokeOAuthToken(ctx context.Context, req RevokeOAuthTokenRequest) error {
	if _, _, _, _, err := s.oauthReady(); err != nil {
		return err
	}
	pt, ok := s.formats.parse(req.Token)
	if !ok || (pt.kind != KindAccess && pt.kind != KindRefresh) {
		return nil
	}
	rec, err := s.cfg.Store.Get(ctx, pt.id)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return s.writeErr(ctx, err)
	}
	// Another client's token, or one outside any grant, is ignored before
	// its hash is checked: nothing about it is compared or reported.
	if rec.ClientID != req.ClientID || rec.FamilyID == "" {
		return nil
	}
	matched, err := tokenMatches(rec, pt)
	if err != nil {
		return ErrUnavailable // a corrupt row, as everywhere else
	}
	if !matched {
		return nil
	}
	err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		now := s.now()
		otx, err := oauthTx(tx)
		if err != nil {
			return err
		}
		// The events' Actor is empty: the client acted, not a subject (its
		// id is in ClientID).
		if pt.kind == KindRefresh {
			_, err := s.revokeFamily(ctx, tx, otx, rec.FamilyID, ReasonUser, "", now)
			return err
		}
		n, err := tx.Revoke(ctx, RevokeQuery{OrgID: rec.OrgID, TokenID: rec.ID, At: now, Reason: ReasonUser})
		if err != nil || n == 0 {
			return err
		}
		return s.emit(ctx, tx, Event{
			Type: EventRevoked, TokenID: TokenIDPrefix + rec.ID, Kind: rec.Kind, OrgID: rec.OrgID,
			SubjectType: rec.SubjectType, SubjectID: rec.SubjectID, Reason: ReasonUser,
			FamilyID: FamilyIDPrefix + rec.FamilyID, ClientID: rec.ClientID,
		})
	})
	return s.writeErr(ctx, err)
}

// ListGrants returns the live grants of a subject, oldest first.
func (s *Service) ListGrants(ctx context.Context, orgID, subjectID string) ([]Grant, error) {
	st, err := s.oauthStore()
	if err != nil {
		return nil, err
	}
	if err := s.checkManage(orgID, subjectID, ""); err != nil {
		return nil, err
	}
	if subjectID == "" {
		return nil, invalidField(fieldSubjectID)
	}
	recs, err := st.ListFamilies(ctx, FamilyQuery{OrgID: orgID, SubjectID: subjectID, Now: s.now(), Limit: maxListGrants})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	out := make([]Grant, 0, len(recs))
	for _, r := range recs {
		out = append(out, Grant{
			ID: FamilyIDPrefix + r.ID, ClientID: r.ClientID, Resource: r.Resource, Name: r.Name,
			Scopes: mustScopes(r.Scopes), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, LastRefreshedAt: r.LastRefreshedAt,
			RefreshCount: r.RefreshCount,
		})
	}
	return out, nil
}

// RevokeGrant revokes one grant of a subject and every token it minted.
// Revoking an already revoked grant succeeds; another subject's grant is
// ErrNotFound.
func (s *Service) RevokeGrant(ctx context.Context, req RevokeGrantRequest) error {
	if _, err := s.oauthStore(); err != nil {
		return err
	}
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return err
	}
	if req.SubjectID == "" {
		return invalidField(fieldSubjectID)
	}
	if !callerReasons[req.Reason] {
		return invalidField(fieldReason)
	}
	id, ok := strings.CutPrefix(req.GrantID, FamilyIDPrefix)
	if !ok || len(id) != IDLength || !isBase62(id) {
		return ErrNotFound
	}
	err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		now := s.now()
		otx, err := oauthTx(tx)
		if err != nil {
			return err
		}
		fam, err := otx.GetFamily(ctx, id)
		if errors.Is(err, ErrNotFound) || (err == nil && (fam.OrgID != req.OrgID || fam.SubjectID != req.SubjectID)) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = s.revokeFamily(ctx, tx, otx, id, req.Reason, actorOr(req.Actor, req.SubjectID), now)
		return err
	})
	return s.writeErr(ctx, err)
}

// PurgeOAuth deletes at most limit grants that expired before the given
// time, with all their tokens, and at most limit codes that expired before
// it and can no longer be replayed against a grant (unconsumed, or their
// grant is gone). Hosts run it from a periodic sweep, repeating while a
// batch comes back full, one sweep at a time per database: two
// concurrent purges may deadlock each other (one fails with
// ErrUnavailable, the next sweep finishes). A before later than
// now - PurgeMinAge is treated as now - PurgeMinAge (a floor, not an
// error).
func (s *Service) PurgeOAuth(ctx context.Context, before time.Time, limit int) (OAuthPurged, error) {
	st, err := s.oauthStore()
	if err != nil {
		return OAuthPurged{}, err
	}
	if limit < 1 || limit > MaxPurgeBatch {
		return OAuthPurged{}, invalidField(fieldLimit)
	}
	if limit := s.now().Add(-PurgeMinAge); before.After(limit) {
		before = limit
	}
	n, err := st.PurgeOAuth(ctx, before.UTC().Truncate(timePrecision), limit)
	if err != nil {
		return OAuthPurged{}, s.writeErr(ctx, err)
	}
	return n, nil
}

// codeBound checks a presented code against its row: the secret, then the
// client, redirect URI, resource and PKCE verifier. A malformed stored hash
// is an error (a corrupt row).
func codeBound(c AuthCodeRecord, raw string, req ExchangeRequest) (bool, error) {
	stored, err := hex.DecodeString(c.CodeHash)
	if err != nil || c.HashAlg != HashAlgSHA256 || len(stored) != sha256.Size {
		return false, errCorruptRow
	}
	presented, _ := hex.DecodeString(hashToken(raw))
	if subtle.ConstantTimeCompare(stored, presented) != 1 {
		return false, nil
	}
	if c.ClientID != req.ClientID || c.RedirectURI != req.RedirectURI || (req.Resource != "" && req.Resource != c.Resource) {
		return false, nil
	}
	return pkceMatches(c.CodeChallenge, req.CodeVerifier), nil
}

// tokenMatches compares a presented token with its row in constant time and
// checks that the row is of the presented kind and prefix.
func tokenMatches(r Record, pt parsedToken) (bool, error) {
	stored, err := hex.DecodeString(r.Hash)
	if err != nil || r.HashAlg != HashAlgSHA256 || len(stored) != sha256.Size {
		return false, errCorruptRow
	}
	presented, _ := hex.DecodeString(hashToken(pt.raw))
	if subtle.ConstantTimeCompare(stored, presented) != 1 {
		return false, nil
	}
	if r.Kind != pt.kind || r.Prefix != pt.prefix {
		return false, errCorruptRow
	}
	return true, nil
}

// pkceMatches is the S256 check: BASE64URL(SHA256(verifier)) equals the
// challenge, compared in constant time.
func pkceMatches(challenge, verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// validVerifier: RFC 7636 §4.1, 43 to 128 unreserved characters.
func validVerifier(v string) bool {
	if len(v) < minVerifierLen || len(v) > maxVerifierLen {
		return false
	}
	return isUnreserved(v)
}

// validChallenge: an S256 challenge is exactly 43 base64url characters that
// decode to 32 bytes.
func validChallenge(c string) bool {
	if len(c) != codeChallengeLen {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	return err == nil && len(b) == sha256.Size
}

func isUnreserved(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// validRedirectURI is a sanity bound only: an absolute https URI, or http
// on a loopback host (RFC 8252 §7.3), without fragment or userinfo.
// Matching it against the client's registration is the host's job, done
// before IssueAuthCode.
func validRedirectURI(r string) bool {
	if !validText(r, 1, MaxRedirectURILen) || strings.ContainsAny(r, " \\#") {
		return false
	}
	u, err := url.Parse(r)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case schemeHTTPS:
		return true
	case schemeHTTP:
		h := u.Hostname()
		return h == loopbackV4 || h == loopbackV6 || h == loopbackName
	}
	return false
}
