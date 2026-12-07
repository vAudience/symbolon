// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"context"
	"time"
)

// Principal is who a verified token speaks for. It never holds the raw
// token. TokenID (tok_…) is the natural key for per-token rate limits and
// audit.
type Principal struct {
	TokenID     string
	Kind        Kind
	SubjectType string
	SubjectID   string
	OrgID       string
	CreatedBy   string
	ClientID    string
	Resource    string
	Scopes      Scopes
	ExpiresAt   time.Time
}

// Satisfies reports whether the principal holds every required scope.
func (p Principal) Satisfies(required ...Scope) bool {
	for _, r := range required {
		if !p.Scopes.Has(r) {
			return false
		}
	}
	return true
}

// Outcome is the reason a verification ended as it did. The set is closed,
// so it is safe as a metric label.
type Outcome string

// Verify outcomes. docs/errors.md maps each to the error Verify returns.
const (
	OutcomeOK                Outcome = "ok"
	OutcomeMalformed         Outcome = "malformed"
	OutcomeKindRefused       Outcome = "kind_refused"
	OutcomeUnknown           Outcome = "unknown"
	OutcomeMismatch          Outcome = "mismatch"
	OutcomeCorrupt           Outcome = "corrupt"
	OutcomeRevoked           Outcome = "revoked"
	OutcomeExpired           Outcome = "expired"
	OutcomeSubjectRefused    Outcome = "subject_refused"
	OutcomeAudienceRefused   Outcome = "audience_refused"
	OutcomeInsufficientScope Outcome = "insufficient_scope"
	OutcomeUnavailable       Outcome = "unavailable"
	OutcomeCanceled          Outcome = "canceled"
	OutcomeTouchFailed       Outcome = "touch_failed"
)

// Outcomes lists every outcome, for pre-creating metric series.
func Outcomes() []Outcome {
	return []Outcome{
		OutcomeOK, OutcomeMalformed, OutcomeKindRefused, OutcomeUnknown, OutcomeMismatch, OutcomeCorrupt,
		OutcomeRevoked, OutcomeExpired, OutcomeSubjectRefused, OutcomeAudienceRefused, OutcomeInsufficientScope, OutcomeUnavailable,
		OutcomeCanceled, OutcomeTouchFailed,
	}
}

// VerifyEvent reports one verification. TokenID is set once the store
// found the id (from OutcomeMismatch on, and for unavailable or canceled
// lookups); it is empty for malformed, kind_refused and unknown tokens,
// whose id the sender made up. Never use it as a metric label: it is one
// value per token. A successful verification whose last-used write failed
// reports OutcomeOK and then a second event with OutcomeTouchFailed.
type VerifyEvent struct {
	Outcome Outcome
	Kind    Kind
	TokenID string
}

// Observer receives verification outcomes. symbolon never logs; this is how
// a host counts, alerts and audits. Implementations must be fast, safe for
// concurrent use, and must not panic. OutcomeTouchFailed may arrive after
// Verify returned, from another goroutine.
type Observer interface {
	ObserveVerify(ctx context.Context, e VerifyEvent)
}

// EventType names a token change reported to Config.OnEvent.
type EventType string

// Token change events.
const (
	EventIssued     EventType = "issued"
	EventRevoked    EventType = "revoked"
	EventRevokedAll EventType = "revoked_all"
	EventRotated    EventType = "rotated"
	// EventDeviceApproved and EventDeviceDenied report a decision on a
	// device grant. The token itself is reported as EventIssued when the
	// device exchanges the approved grant, with GrantID set.
	EventDeviceApproved EventType = "device_approved"
	EventDeviceDenied   EventType = "device_denied"
	// OAuth events. EventCodeIssued reports a consented code (CodeID, and
	// FamilyID the grant it will create); EventCodeExchanged the first
	// token pair (CodeID, FamilyID, AccessTokenID, RefreshTokenID);
	// EventRefreshed a rotation (TokenID the retired refresh token,
	// ReplacedBy and RefreshTokenID the new one, AccessTokenID the new
	// access token); EventFamilyRevoked a grant that ended, with every token
	// (Count): by the subject, the client (RFC 7009, empty Actor), the host
	// or a replay (ReasonReplayed, empty Actor: nobody chose it).
	// Offboarding (RevokeAll) reports only EventRevokedAll, whose Count
	// includes the grants' tokens.
	EventCodeIssued    EventType = "code_issued"
	EventCodeExchanged EventType = "code_exchanged"
	EventRefreshed     EventType = "refreshed"
	EventFamilyRevoked EventType = "family_revoked"
)

// Event is a token change. Config.OnEvent receives it inside the write
// transaction; returning an error rolls the change back.
type Event struct {
	Type        EventType
	TokenID     string
	Kind        Kind
	OrgID       string
	SubjectType string
	SubjectID   string
	Actor       string
	Reason      RevokeReason
	ReplacedBy  string
	// Count is the number of tokens EventRevokedAll revoked.
	Count int64
	// GrantID (dvc_…) is the device grant of a device event, and of the
	// EventIssued that exchanged it. OAuth events never set it.
	GrantID string
	// CodeID (cod_…) is the authorization code of an OAuth code event.
	CodeID string
	// AccessTokenID and RefreshTokenID (tok_…) are the pair an exchange or
	// a refresh minted.
	AccessTokenID  string
	RefreshTokenID string
	// ClientID is the client of a device or OAuth grant.
	ClientID string
	// FamilyID (fam_…) is the OAuth grant of an OAuth event.
	FamilyID string
	// Scopes are the scopes a device event approved, or the issued token's.
	Scopes Scopes
}

// RevokeReason is why a token was revoked. The set is closed.
type RevokeReason string

// Revoke reasons. ReasonRotated is set by Rotate and RefreshTokens only.
const (
	ReasonUser        RevokeReason = "user"
	ReasonAdmin       RevokeReason = "admin"
	ReasonOffboarded  RevokeReason = "offboarded"
	ReasonCompromised RevokeReason = "compromised"
	ReasonRotated     RevokeReason = "rotated"
	// ReasonReplayed: a code or refresh token was used again, so its grant
	// was revoked. Set by the library only.
	ReasonReplayed RevokeReason = "replayed"
)

var callerReasons = map[RevokeReason]bool{ReasonUser: true, ReasonAdmin: true, ReasonOffboarded: true, ReasonCompromised: true}
