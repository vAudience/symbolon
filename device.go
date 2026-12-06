// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"
)

// Device flow (RFC 8628) defaults and limits. docs/device.md is the spec.
const (
	DefaultDeviceCodeLifetime = 10 * time.Minute
	DefaultDeviceInterval     = 5 * time.Second
	DefaultDeviceMaxPending   = 1000
	// DeviceSlowDownStep is what a too-early poll adds to the interval
	// (RFC 8628 §3.5).
	DeviceSlowDownStep = 5 * time.Second
	// MaxDeviceInterval caps the interval, however often a device polls
	// too early, so a well-behaved client never waits longer than this.
	MaxDeviceInterval = time.Minute
	// MaxDeviceCodeLifetime bounds DeviceConfig.CodeLifetime.
	MaxDeviceCodeLifetime = time.Hour
	// DeviceIDPrefix is how a device grant id is shown (dvc_…).
	DeviceIDPrefix = "dvc_"
	// UserCodeLength is the number of letters in a user code. 20 letters
	// over 8 positions is about 34.6 bits: enough for a code that lives
	// minutes behind a rate-limited form, short enough to type on a phone.
	UserCodeLength = 8
	// MaxNameHintRunes bounds the name a device suggests for its token.
	MaxNameHintRunes = 64

	// userCodeAlphabet has no vowels (no words), and no letters that read
	// like digits or each other (RFC 8628 §6.1).
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	// userCodeRejectAbove is the largest multiple of 20 that fits in a
	// byte: random bytes at or above it are discarded (no modulo bias).
	userCodeRejectAbove = 240
	userCodeGroup       = UserCodeLength / 2
	userCodeSeparator   = "-"
	// maxUserCodeInput bounds what LookupUserCode normalises.
	maxUserCodeInput = 32
	// devicePollGrace forgives a poll that arrives slightly early: a client
	// that sleeps exactly the interval sees network jitter, and a slow_down
	// for 50 ms would punish it with five more seconds.
	devicePollGrace = time.Second
)

// fieldNameHint names StartDeviceRequest.NameHint in RequestError.
const fieldNameHint = "NameHint"

// userCodeHashDomain separates user code hashes from every other SHA-256
// the library stores.
const userCodeHashDomain = "symbolon/user-code:"

// DeviceConfig configures the device authorization grant. Zero values take
// the defaults.
type DeviceConfig struct {
	// CodeLifetime is how long a device code and its user code stay
	// usable. Zero means DefaultDeviceCodeLifetime.
	CodeLifetime time.Duration
	// Interval is the minimum time between polls, in whole seconds. Zero
	// means DefaultDeviceInterval.
	Interval time.Duration
	// MaxPending bounds the pending grants across the service, so an
	// unauthenticated caller cannot fill the table. Zero means
	// DefaultDeviceMaxPending.
	MaxPending int
}

func (d *DeviceConfig) normalise() error {
	if d.CodeLifetime == 0 {
		d.CodeLifetime = DefaultDeviceCodeLifetime
	}
	if d.Interval == 0 {
		d.Interval = DefaultDeviceInterval
	}
	if d.MaxPending == 0 {
		d.MaxPending = DefaultDeviceMaxPending
	}
	if d.CodeLifetime < time.Minute || d.CodeLifetime > MaxDeviceCodeLifetime ||
		d.Interval < time.Second || d.Interval > MaxDeviceInterval || d.Interval%time.Second != 0 ||
		d.MaxPending < 0 {
		return invalidConfig(cfgDevice)
	}
	return nil
}

// StartDeviceRequest begins a device authorization. It comes from an
// unauthenticated client: every field is untrusted.
type StartDeviceRequest struct {
	// ClientID is the client asking; the host checks it against its own
	// list before calling.
	ClientID string
	// Scopes are what the device asks for. The approver may grant fewer,
	// never more.
	Scopes []Scope
	// NameHint is the token name the device suggests (a hostname).
	// Optional; at most MaxNameHintRunes, no control or format characters.
	NameHint string
	// RequestIP is shown to the approver, so they can tell their own
	// device from someone else's. Optional; stored normalised.
	RequestIP string
}

// DeviceAuthorization is a started grant: the device keeps DeviceCode and
// polls with it; the user types UserCode on the approval page.
type DeviceAuthorization struct {
	GrantID    string
	DeviceCode Secret
	// UserCode is shown as XXXX-XXXX.
	UserCode  string
	ExpiresAt time.Time
	Interval  time.Duration
}

// DeviceRequest is a pending grant as the approval page shows it.
type DeviceRequest struct {
	GrantID   string
	ClientID  string
	Scopes    Scopes
	NameHint  string
	RequestIP string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// ApproveDeviceRequest approves a pending grant for a subject. The token
// the device then receives is a KindAgent token owned by the subject.
type ApproveDeviceRequest struct {
	UserCode    string
	OrgID       string
	SubjectType string
	SubjectID   string
	// Actor is who approved (usually the subject itself).
	Actor string
	// Name is the token's name.
	Name string
	// Scopes must be a subset of the scopes the device asked for.
	Scopes []Scope
	// ExpiresAt is the token's expiry, bounded by the agent kind's
	// lifetime.
	ExpiresAt time.Time
}

// DenyDeviceRequest denies a pending grant.
type DenyDeviceRequest struct {
	UserCode  string
	OrgID     string
	SubjectID string
	Actor     string
}

// errDeviceRaced: another exchange consumed the grant first. The losing
// transaction rolls back its token insert.
var errDeviceRaced = errors.New("symbolon: device grant consumed concurrently")

func (s *Service) deviceStore() (DeviceStore, error) {
	ds, ok := s.cfg.Store.(DeviceStore)
	if !ok {
		return nil, invalidConfig(cfgDeviceStore)
	}
	return ds, nil
}

func deviceTx(tx StoreTx) (DeviceStoreTx, error) {
	dtx, ok := tx.(DeviceStoreTx)
	if !ok {
		return nil, invalidConfig(cfgDeviceStore)
	}
	return dtx, nil
}

// devicePrefixes returns the device code and agent token prefixes; the
// flow cannot run without both.
func (s *Service) devicePrefixes() (device, agent string, err error) {
	device, okD := s.formats.prefixOf(KindDevice)
	agent, okA := s.formats.prefixOf(KindAgent)
	if !okD || !okA {
		return "", "", invalidConfig(cfgKinds)
	}
	return device, agent, nil
}

// StartDevice begins a device authorization grant and returns the codes.
// It refuses with ErrTooManyPending when the service already holds
// DeviceConfig.MaxPending pending grants. The count is exact on SQLite
// (one writer); on PostgreSQL concurrent starts may overshoot it by the
// number running at once, which bounds growth just the same.
func (s *Service) StartDevice(ctx context.Context, req StartDeviceRequest) (DeviceAuthorization, error) {
	if _, err := s.deviceStore(); err != nil {
		return DeviceAuthorization{}, err
	}
	devicePrefix, _, err := s.devicePrefixes()
	if err != nil {
		return DeviceAuthorization{}, err
	}
	if !validText(req.ClientID, 1, MaxClientIDLen) {
		return DeviceAuthorization{}, invalidField(fieldClientID)
	}
	scopes, err := s.checkScopes(req.Scopes)
	if err != nil {
		return DeviceAuthorization{}, err
	}
	if req.NameHint != "" && !validText(req.NameHint, 1, MaxNameHintRunes) {
		return DeviceAuthorization{}, invalidField(fieldNameHint)
	}
	now := s.now()
	interval := s.cfg.Device.Interval
	rec := DeviceRecord{
		HashAlg: HashAlgSHA256, Status: DeviceStatusPending, ClientID: req.ClientID,
		ScopesRequested: scopes.String(), NameHint: req.NameHint, RequestIP: normaliseIP(req.RequestIP),
		IntervalS: int(interval / time.Second), CreatedAt: now, ExpiresAt: now.Add(s.cfg.Device.CodeLifetime),
	}
	for attempt := 0; ; attempt++ {
		id, raw, err := newToken(s.cfg.Rand, devicePrefix)
		if err != nil {
			return DeviceAuthorization{}, s.writeErr(ctx, err)
		}
		code, err := newUserCode(s.cfg.Rand)
		if err != nil {
			return DeviceAuthorization{}, s.writeErr(ctx, err)
		}
		rec.ID, rec.DeviceCodeHash, rec.UserCodeHash = id, hashToken(raw), hashUserCode(code)
		err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
			dtx, err := deviceTx(tx)
			if err != nil {
				return err
			}
			n, err := dtx.CountPendingDevices(ctx, now)
			if err != nil {
				return err
			}
			if n >= int64(s.cfg.Device.MaxPending) {
				return ErrTooManyPending
			}
			return dtx.InsertDevice(ctx, rec)
		})
		// A collision is on the id or on a pending user code: draw both
		// again rather than ever letting one approval match two devices.
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		if err != nil {
			return DeviceAuthorization{}, s.writeErr(ctx, err)
		}
		return DeviceAuthorization{
			GrantID: DeviceIDPrefix + id, DeviceCode: Secret{value: raw}, UserCode: formatUserCode(code),
			ExpiresAt: rec.ExpiresAt, Interval: interval,
		}, nil
	}
}

// LookupUserCode returns the pending, unexpired grant for a user code, for
// the approval page. The code is normalised first (case, separators and
// spaces do not matter). Anything else, malformed codes included, is
// ErrNotFound. Hosts must rate-limit callers: the code space is meant for
// typing, not for resisting unbounded guessing.
func (s *Service) LookupUserCode(ctx context.Context, userCode string) (DeviceRequest, error) {
	ds, err := s.deviceStore()
	if err != nil {
		return DeviceRequest{}, err
	}
	code, ok := NormaliseUserCode(userCode)
	if !ok {
		return DeviceRequest{}, ErrNotFound
	}
	rec, err := ds.DeviceByUserCode(ctx, hashUserCode(code), s.now())
	if err != nil {
		return DeviceRequest{}, s.writeErr(ctx, err)
	}
	return deviceRequestOf(rec), nil
}

// ApproveDevice approves the pending grant for a user code. A concurrent
// approval or denial of the same grant has exactly one winner; the loser,
// an expired grant and an unknown code are ErrNotFound. Scopes beyond what
// the device asked for are ErrInvalidRequest (Scopes).
func (s *Service) ApproveDevice(ctx context.Context, req ApproveDeviceRequest) (DeviceRequest, error) {
	if _, err := s.deviceStore(); err != nil {
		return DeviceRequest{}, err
	}
	if _, _, err := s.devicePrefixes(); err != nil {
		return DeviceRequest{}, err
	}
	code, ok := NormaliseUserCode(req.UserCode)
	if !ok {
		return DeviceRequest{}, ErrNotFound
	}
	if !subjectTypePattern.MatchString(req.SubjectType) {
		return DeviceRequest{}, invalidField(fieldSubjectType)
	}
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return DeviceRequest{}, err
	}
	if req.SubjectID == "" {
		return DeviceRequest{}, invalidField(fieldSubjectID)
	}
	if !validText(req.Name, 1, MaxNameRunes) {
		return DeviceRequest{}, invalidField(fieldName)
	}
	scopes, err := s.checkScopes(req.Scopes)
	if err != nil {
		return DeviceRequest{}, err
	}
	now := s.now()
	if err := s.checkExpiry(KindAgent, req.ExpiresAt, now); err != nil {
		return DeviceRequest{}, err
	}
	exp := req.ExpiresAt.UTC().Truncate(timePrecision)
	var out DeviceRequest
	err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		dtx, err := deviceTx(tx)
		if err != nil {
			return err
		}
		rec, err := dtx.DeviceByUserCode(ctx, hashUserCode(code), now)
		if err != nil {
			return err
		}
		requested, ok := parseStoredScopes(rec.ScopesRequested)
		if !ok {
			return errCorruptRow
		}
		for _, sc := range scopes {
			if !requested.Has(sc) {
				return invalidField(fieldScopes)
			}
		}
		n, err := dtx.DecideDevice(ctx, DeviceDecision{
			ID: rec.ID, Status: DeviceStatusApproved, OrgID: req.OrgID, SubjectType: req.SubjectType,
			SubjectID: req.SubjectID, DecidedBy: actorOr(req.Actor, req.SubjectID), ScopesApproved: scopes.String(),
			TokenName: req.Name, TokenExpiresAt: &exp, At: now,
		})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		out = deviceRequestOf(rec)
		return s.emit(ctx, tx, Event{
			Type: EventDeviceApproved, Kind: KindAgent, OrgID: req.OrgID, SubjectType: req.SubjectType,
			SubjectID: req.SubjectID, Actor: actorOr(req.Actor, req.SubjectID), GrantID: DeviceIDPrefix + rec.ID,
			ClientID: rec.ClientID, Scopes: scopes,
		})
	})
	if err != nil {
		return DeviceRequest{}, s.writeErr(ctx, err)
	}
	return out, nil
}

// DenyDevice denies the pending grant for a user code. The device's next
// poll gets ErrAccessDenied. Unknown, expired and already decided grants
// are ErrNotFound.
func (s *Service) DenyDevice(ctx context.Context, req DenyDeviceRequest) (DeviceRequest, error) {
	if _, err := s.deviceStore(); err != nil {
		return DeviceRequest{}, err
	}
	code, ok := NormaliseUserCode(req.UserCode)
	if !ok {
		return DeviceRequest{}, ErrNotFound
	}
	if err := s.checkManage(req.OrgID, req.SubjectID, req.Actor); err != nil {
		return DeviceRequest{}, err
	}
	now := s.now()
	var out DeviceRequest
	err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		dtx, err := deviceTx(tx)
		if err != nil {
			return err
		}
		rec, err := dtx.DeviceByUserCode(ctx, hashUserCode(code), now)
		if err != nil {
			return err
		}
		n, err := dtx.DecideDevice(ctx, DeviceDecision{
			ID: rec.ID, Status: DeviceStatusDenied, OrgID: req.OrgID, SubjectID: req.SubjectID,
			DecidedBy: actorOr(req.Actor, req.SubjectID), At: now,
		})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		out = deviceRequestOf(rec)
		return s.emit(ctx, tx, Event{
			Type: EventDeviceDenied, OrgID: req.OrgID, SubjectID: req.SubjectID,
			Actor: actorOr(req.Actor, req.SubjectID), GrantID: DeviceIDPrefix + rec.ID, ClientID: rec.ClientID,
		})
	})
	if err != nil {
		return DeviceRequest{}, s.writeErr(ctx, err)
	}
	return out, nil
}

// PollDevice is the device's token request. It returns the issued token
// exactly once, on the first poll after approval; every other answer is
// one of ErrAuthorizationPending, ErrSlowDown, ErrExpiredToken,
// ErrAccessDenied or ErrInvalidGrant (docs/device.md), or ErrUnavailable.
// The token is minted here, never stored for pickup, so a database read
// cannot leak it.
func (s *Service) PollDevice(ctx context.Context, deviceCode string) (Issued, error) {
	if _, err := s.deviceStore(); err != nil {
		return Issued{}, err
	}
	_, agentPrefix, err := s.devicePrefixes()
	if err != nil {
		return Issued{}, err
	}
	pt, ok := s.formats.parse(deviceCode)
	if !ok || pt.kind != KindDevice {
		return Issued{}, ErrInvalidGrant
	}
	now := s.now()
	var (
		out     Record
		secret  string
		outcome error
	)
	err = s.cfg.Store.Write(ctx, func(ctx context.Context, tx StoreTx) error {
		dtx, err := deviceTx(tx)
		if err != nil {
			return err
		}
		outcome = nil
		g, err := dtx.GetDevice(ctx, pt.id)
		if errors.Is(err, ErrNotFound) {
			outcome = ErrInvalidGrant
			return nil
		}
		if err != nil {
			return err
		}
		// Nothing about the grant is revealed until the code matched.
		stored, err := hex.DecodeString(g.DeviceCodeHash)
		if err != nil || g.HashAlg != HashAlgSHA256 || len(stored) != sha256.Size {
			return errCorruptRow
		}
		presented, _ := hex.DecodeString(hashToken(pt.raw))
		if subtle.ConstantTimeCompare(stored, presented) != 1 {
			outcome = ErrInvalidGrant
			return nil
		}
		// Terminal states first: they need no rate limit, and a consumed
		// code must never reach the minting path again.
		switch {
		case g.Status == DeviceStatusConsumed:
			outcome = ErrInvalidGrant
			return nil
		case !now.Before(g.ExpiresAt):
			outcome = ErrExpiredToken
			return nil
		case g.Status == DeviceStatusDenied:
			outcome = ErrAccessDenied
			return nil
		case g.Status != DeviceStatusPending && g.Status != DeviceStatusApproved:
			return errCorruptRow
		}
		interval := time.Duration(g.IntervalS) * time.Second
		n, err := dtx.PollDevice(ctx, g.ID, g.IntervalS, now.Add(-interval+devicePollGrace), now)
		if err != nil {
			return err
		}
		if n != 1 {
			outcome = ErrSlowDown
			return dtx.SlowDownDevice(ctx, g.ID, int(DeviceSlowDownStep/time.Second), int(MaxDeviceInterval/time.Second), now)
		}
		if g.Status == DeviceStatusPending {
			outcome = ErrAuthorizationPending
			return nil
		}
		rec, raw, err := s.exchange(ctx, dtx, g, agentPrefix, now)
		if errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrExpiredToken) {
			outcome = err
			return nil
		}
		if err != nil {
			return err
		}
		out, secret = rec, raw
		return s.emit(ctx, tx, Event{
			Type: EventIssued, TokenID: TokenIDPrefix + rec.ID, Kind: rec.Kind, OrgID: rec.OrgID,
			SubjectType: rec.SubjectType, SubjectID: rec.SubjectID, Actor: g.DecidedBy,
			GrantID: DeviceIDPrefix + g.ID, ClientID: g.ClientID, Scopes: mustScopes(rec.Scopes),
		})
	})
	switch {
	case errors.Is(err, errDeviceRaced):
		return Issued{}, ErrInvalidGrant
	case err != nil:
		return Issued{}, s.writeErr(ctx, err)
	case outcome != nil:
		return Issued{}, outcome
	}
	return Issued{Token: tokenOf(out), Secret: Secret{value: secret}}, nil
}

// exchange mints the token of an approved grant and marks the grant
// consumed, in the caller's transaction. The guarded consume is the
// arbiter: of concurrent exchanges exactly one keeps its token.
func (s *Service) exchange(ctx context.Context, dtx DeviceStoreTx, g DeviceRecord, prefix string, now time.Time) (Record, string, error) {
	approved, ok := parseStoredScopes(g.ScopesApproved)
	if !ok || g.TokenExpiresAt == nil || g.OrgID == "" || g.SubjectID == "" {
		return Record{}, "", errCorruptRow
	}
	// A scope the service no longer grants is dropped, as Verify would.
	scopes := approved.intersect(s.allowed)
	if len(scopes) == 0 {
		return Record{}, "", ErrInvalidGrant
	}
	if !now.Before(*g.TokenExpiresAt) {
		return Record{}, "", ErrExpiredToken
	}
	stx, ok := dtx.(StoreTx)
	if !ok {
		return Record{}, "", invalidConfig(cfgDeviceStore)
	}
	rec := Record{
		Kind: KindAgent, Prefix: prefix, HashAlg: HashAlgSHA256, Name: g.TokenName,
		SubjectType: g.SubjectType, SubjectID: g.SubjectID, OrgID: g.OrgID, CreatedBy: g.DecidedBy,
		ClientID: g.ClientID, Scopes: scopes.String(), CreatedAt: now, ExpiresAt: *g.TokenExpiresAt,
	}
	var raw string
	for attempt := 0; ; attempt++ {
		id, r, err := newToken(s.cfg.Rand, prefix)
		if err != nil {
			return Record{}, "", err
		}
		rec.ID, rec.Hash, raw = id, hashToken(r), r
		err = stx.Insert(ctx, rec)
		if errors.Is(err, ErrDuplicateID) && attempt+1 < issueAttempts {
			continue
		}
		if err != nil {
			return Record{}, "", err
		}
		break
	}
	n, err := dtx.ConsumeDevice(ctx, g.ID, rec.ID, now)
	if err != nil {
		return Record{}, "", err
	}
	if n != 1 {
		return Record{}, "", errDeviceRaced
	}
	return rec, raw, nil
}

// PurgeDeviceGrants deletes device grants that expired before the given
// time, in every state, and returns how many it deleted. Hosts run it
// from a periodic sweep; the tokens grants were exchanged for are not
// affected.
func (s *Service) PurgeDeviceGrants(ctx context.Context, before time.Time) (int64, error) {
	ds, err := s.deviceStore()
	if err != nil {
		return 0, err
	}
	n, err := ds.PurgeDevices(ctx, before.UTC().Truncate(timePrecision))
	if err != nil {
		return 0, s.writeErr(ctx, err)
	}
	return n, nil
}

func deviceRequestOf(r DeviceRecord) DeviceRequest {
	return DeviceRequest{
		GrantID: DeviceIDPrefix + r.ID, ClientID: r.ClientID, Scopes: mustScopes(r.ScopesRequested),
		NameHint: r.NameHint, RequestIP: r.RequestIP, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
	}
}

func mustScopes(stored string) Scopes {
	sc, _ := parseStoredScopes(stored)
	return sc
}

// newUserCode draws UserCodeLength letters from userCodeAlphabet by
// rejection sampling.
func newUserCode(r io.Reader) (string, error) {
	out := make([]byte, 0, UserCodeLength)
	buf := make([]byte, randBatch)
	for len(out) < UserCodeLength {
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= userCodeRejectAbove {
				continue
			}
			out = append(out, userCodeAlphabet[int(b)%len(userCodeAlphabet)])
			if len(out) == UserCodeLength {
				break
			}
		}
	}
	return string(out), nil
}

// NormaliseUserCode turns what a person typed into the canonical code:
// ASCII letters upper-cased, hyphens and spaces dropped. It reports false
// unless the result is exactly UserCodeLength letters of the alphabet.
func NormaliseUserCode(in string) (string, bool) {
	if len(in) > maxUserCodeInput {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		if strings.IndexByte(userCodeAlphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
	}
	if b.Len() != UserCodeLength {
		return "", false
	}
	return b.String(), true
}

// formatUserCode shows a canonical code as XXXX-XXXX.
func formatUserCode(code string) string {
	return code[:userCodeGroup] + userCodeSeparator + code[userCodeGroup:]
}

// hashUserCode is the stored form of a canonical user code. The code's
// entropy is low, so the hash protects nothing against an offline guess;
// it keeps live codes out of backups and logs of the table, and the code
// is worthless minutes later anyway.
func hashUserCode(code string) string {
	sum := sha256.Sum256([]byte(userCodeHashDomain + code))
	return hex.EncodeToString(sum[:])
}
