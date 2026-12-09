// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"context"
	"database/sql"
	"time"
)

// Executor is what a store runs SQL on: a *sql.DB, *sql.Tx or *sql.Conn.
// Config.OnEvent receives the executor of the running transaction, so a
// host can write its own rows (an audit entry) atomically with the token
// change.
type Executor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store is the storage contract the Service uses. The sqlstore package
// implements it for PostgreSQL and SQLite. It is not yet a stable extension
// point: before v1 it may gain methods.
type Store interface {
	// Get reads one token by its bare id, on the read path. A missing row
	// is ErrNotFound; any other error is treated as an outage.
	Get(ctx context.Context, id string) (Record, error)
	// Touch records a use, on the write path, only if the stored
	// last_used_at is empty or before staleBefore. ip may be empty.
	Touch(ctx context.Context, id string, at time.Time, ip string, staleBefore time.Time) error
	// List reads one page in (created_at, id) order.
	List(ctx context.Context, q ListQuery) ([]Record, error)
	// Write runs fn in one write transaction and commits if fn returns nil.
	Write(ctx context.Context, fn func(ctx context.Context, tx StoreTx) error) error
}

// StoreTx is a running write transaction.
type StoreTx interface {
	// Executor is the transaction itself, for Config.OnEvent.
	Executor() Executor
	// Get reads one token inside the transaction.
	Get(ctx context.Context, id string) (Record, error)
	// Insert adds a token. An existing id is ErrDuplicateID, never an
	// overwrite.
	Insert(ctx context.Context, r Record) error
	// Revoke marks unrevoked tokens matching q revoked and returns how many
	// rows changed.
	Revoke(ctx context.Context, q RevokeQuery) (int64, error)
}

// Record is a stored token. It never holds the plaintext. Optional text
// columns use "" for NULL.
type Record struct {
	ID            string
	Kind          Kind
	Prefix        string
	HashAlg       int
	Hash          string
	Name          string
	SubjectType   string
	SubjectID     string
	OrgID         string
	CreatedBy     string
	ClientID      string
	Resource      string
	FamilyID      string
	Metadata      string
	Scopes        string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	LastUsedAt    *time.Time
	LastUsedIP    string
	RevokedAt     *time.Time
	RevokedReason string
	ReplacedBy    string
}

// RevokeQuery selects the tokens to revoke. TokenID empty means every
// unrevoked token of the org (and subject, when set).
type RevokeQuery struct {
	OrgID      string
	SubjectID  string
	TokenID    string
	At         time.Time
	Reason     RevokeReason
	ReplacedBy string
	// NotExpiredAt, when set, limits the revocation to tokens that have not
	// expired at that time (Rotate refuses to replace an expired token).
	NotExpiredAt *time.Time
}

// ListQuery selects one page. AfterCreatedAt/AfterID are the keyset cursor;
// both zero means the first page.
type ListQuery struct {
	OrgID          string
	SubjectID      string
	Kinds          []Kind
	IncludeRevoked bool
	Limit          int
	AfterCreatedAt time.Time
	AfterID        string
}

// DeviceStatus is the state of a device grant. The set is closed.
type DeviceStatus string

// Device grant states. pending → approved → consumed, or pending → denied.
// A grant never leaves consumed or denied, and none of them is reachable
// after the grant expired.
const (
	DeviceStatusPending  DeviceStatus = "pending"
	DeviceStatusApproved DeviceStatus = "approved"
	DeviceStatusDenied   DeviceStatus = "denied"
	DeviceStatusConsumed DeviceStatus = "consumed"
)

// DeviceRecord is a stored device grant. It holds hashes of the device
// code and the user code, never the codes. Optional text columns use ""
// for NULL.
type DeviceRecord struct {
	ID              string
	HashAlg         int
	DeviceCodeHash  string
	UserCodeHash    string
	Status          DeviceStatus
	ClientID        string
	ScopesRequested string
	NameHint        string
	RequestIP       string
	// RequestSource is the bucket the per-source cap counts: the IPv4
	// address, the IPv6 /64, or "" when the host passed no address.
	RequestSource string
	// Set by the decision.
	OrgID          string
	SubjectType    string
	SubjectID      string
	DecidedBy      string
	ScopesApproved string
	TokenName      string
	TokenExpiresAt *time.Time
	DecidedAt      *time.Time
	// Polling.
	IntervalS  int
	LastPollAt *time.Time
	CreatedAt  time.Time
	ExpiresAt  time.Time
	// TokenID is the bare id of the token the grant was exchanged for.
	TokenID string
}

// DeviceDecision approves or denies a pending grant. The store applies it
// only while the grant is pending and At is before its expiry.
type DeviceDecision struct {
	ID             string
	Status         DeviceStatus
	OrgID          string
	SubjectType    string
	SubjectID      string
	DecidedBy      string
	ScopesApproved string
	TokenName      string
	TokenExpiresAt *time.Time
	At             time.Time
}

// DeviceStore is the part of the storage contract the device flow uses.
// The sqlstore package implements it; a Service whose Store does not
// refuses every device call with ErrInvalidConfig.
type DeviceStore interface {
	// DeviceByUserCode reads the pending, unexpired grant with this user
	// code hash, on the read path. None is ErrNotFound.
	DeviceByUserCode(ctx context.Context, userCodeHash string, now time.Time) (DeviceRecord, error)
	// GetDevice reads one grant by its bare id, on the read path, so a
	// poll with a wrong code never takes the write lock. None is
	// ErrNotFound.
	GetDevice(ctx context.Context, id string) (DeviceRecord, error)
	// PurgeDevices deletes grants that expired before the given time and
	// returns how many it deleted.
	PurgeDevices(ctx context.Context, before time.Time) (int64, error)
}

// DeviceStoreTx is the device part of a write transaction. A StoreTx of a
// DeviceStore implements it.
type DeviceStoreTx interface {
	// InsertDevice adds a grant. An existing id, or a pending grant with
	// the same user code hash, is ErrDuplicateID, never an overwrite.
	InsertDevice(ctx context.Context, r DeviceRecord) error
	// CountPendingDevices counts pending, unexpired grants.
	CountPendingDevices(ctx context.Context, now time.Time) (int64, error)
	// CountPendingDevicesFrom counts pending, unexpired grants of one
	// request source (DeviceRecord.RequestSource).
	CountPendingDevicesFrom(ctx context.Context, source string, now time.Time) (int64, error)
	// PurgeExpiredDevices deletes at most limit grants that expired before
	// the given time and returns how many it deleted.
	PurgeExpiredDevices(ctx context.Context, before time.Time, limit int) (int64, error)
	// GetDevice reads one grant by its bare id. None is ErrNotFound.
	GetDevice(ctx context.Context, id string) (DeviceRecord, error)
	// DeviceByUserCode is Store.DeviceByUserCode inside the transaction.
	DeviceByUserCode(ctx context.Context, userCodeHash string, now time.Time) (DeviceRecord, error)
	// DecideDevice applies d to a pending, unexpired grant and returns how
	// many rows changed (0 or 1).
	DecideDevice(ctx context.Context, d DeviceDecision) (int64, error)
	// PollDevice records a poll at the given time, only while the stored
	// interval still equals intervalS and the last poll is empty or not
	// after notAfter. It returns how many rows changed (0 or 1): 0 means
	// another poll came first or the device polls too fast.
	PollDevice(ctx context.Context, id string, intervalS int, notAfter, at time.Time) (int64, error)
	// SlowDownDevice adds stepS to the interval, capped at maxS, and
	// records the poll at the given time unless a later poll is already
	// recorded.
	SlowDownDevice(ctx context.Context, id string, stepS, maxS int, at time.Time) error
	// ConsumeDevice marks an approved, unexpired grant consumed by the
	// token and returns how many rows changed (0 or 1).
	ConsumeDevice(ctx context.Context, id, tokenID string, now time.Time) (int64, error)
}

// AuthCodeRecord is a stored authorization code. It holds the hash of the
// code, never the code. Optional text columns use "" for NULL.
type AuthCodeRecord struct {
	ID            string
	HashAlg       int
	CodeHash      string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Scopes        string
	OrgID         string
	SubjectType   string
	SubjectID     string
	CreatedBy     string
	TokenName     string
	// FamilyID is the bare id of the family the exchange creates. It is
	// drawn with the code, so a replay can revoke what the first exchange
	// minted.
	FamilyID   string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
}

// FamilyRecord is a stored token family: one consented OAuth grant.
// Optional text columns use "" for NULL.
type FamilyRecord struct {
	ID          string
	OrgID       string
	SubjectType string
	SubjectID   string
	ClientID    string
	Resource    string
	Scopes      string
	Name        string
	CreatedBy   string
	CreatedAt   time.Time
	// ExpiresAt is absolute: no token of the family outlives it.
	ExpiresAt       time.Time
	LastRefreshedAt *time.Time
	// RefreshCount is how many rotations the family has had.
	RefreshCount  int
	RevokedAt     *time.Time
	RevokedReason string
}

// OAuthPurged is what PurgeOAuth deleted.
type OAuthPurged struct {
	Codes  int64
	Grants int64
}

// FamilyQuery selects the live families of one subject.
type FamilyQuery struct {
	OrgID     string
	SubjectID string
	// Now excludes families that expired at or before it.
	Now   time.Time
	Limit int
}

// OAuthStore is the part of the storage contract the authorization code
// grant uses. The sqlstore package implements it; a Service whose Store
// does not refuses every OAuth call with ErrInvalidConfig.
type OAuthStore interface {
	// GetAuthCode reads one code by its bare id, on the read path, so a
	// guessed code never takes the write lock. None is ErrNotFound.
	GetAuthCode(ctx context.Context, id string) (AuthCodeRecord, error)
	// ListFamilies reads the unrevoked, unexpired families of a subject in
	// (created_at, id) order.
	ListFamilies(ctx context.Context, q FamilyQuery) ([]FamilyRecord, error)
	// PurgeOAuth deletes at most limit families that expired before the
	// given time, together with their tokens, and at most limit codes that
	// expired before it and are either unconsumed or of a family that no
	// longer exists (a consumed code stays while its family could be
	// replayed against). One transaction.
	PurgeOAuth(ctx context.Context, before time.Time, limit int) (OAuthPurged, error)
}

// OAuthStoreTx is the OAuth part of a write transaction. A StoreTx of an
// OAuthStore implements it.
type OAuthStoreTx interface {
	// InsertAuthCode adds a code. An existing id is ErrDuplicateID.
	InsertAuthCode(ctx context.Context, r AuthCodeRecord) error
	// GetAuthCode reads one code inside the transaction.
	GetAuthCode(ctx context.Context, id string) (AuthCodeRecord, error)
	// ConsumeAuthCode marks an unconsumed, unexpired code consumed and
	// returns how many rows changed (0 or 1): the arbiter between
	// concurrent exchanges.
	ConsumeAuthCode(ctx context.Context, id string, now time.Time) (int64, error)
	// InsertFamily adds a family. An existing id is ErrDuplicateID.
	InsertFamily(ctx context.Context, r FamilyRecord) error
	// GetFamily reads one family. None is ErrNotFound.
	GetFamily(ctx context.Context, id string) (FamilyRecord, error)
	// CountLiveFamilies counts the unrevoked, unexpired families of a
	// subject.
	CountLiveFamilies(ctx context.Context, orgID, subjectID string, now time.Time) (int64, error)
	// TouchFamily records a refresh on an unrevoked family that has not
	// expired at at and has had fewer than maxRefreshes rotations, and
	// returns how many rows changed (0 or 1). It is the refresh's first
	// write, so the family row is locked before any token row: the global
	// order is family, then tokens.
	TouchFamily(ctx context.Context, id string, at time.Time, maxRefreshes int) (int64, error)
	// RevokeFamily marks an unrevoked, unexpired family revoked and then
	// revokes its unrevoked tokens, keeping earlier revocations, family row
	// first. It reports whether the family changed and how many tokens it
	// revoked; an unchanged family revokes no token. An expired family is
	// left to PurgeOAuth.
	RevokeFamily(ctx context.Context, id string, at time.Time, reason RevokeReason) (bool, int64, error)
	// PruneFamilyTokens deletes a family's unrevoked access tokens past
	// expiry, inside a refresh (the family row is already locked). Rotated
	// refresh tokens stay for reuse detection. It returns how many it
	// deleted.
	PruneFamilyTokens(ctx context.Context, familyID string, at time.Time) (int64, error)
	// RevokeFamilies marks every unrevoked, unexpired family of an org
	// (and subject, when set) revoked, for RevokeAll, before StoreTx.Revoke
	// revokes their tokens.
	RevokeFamilies(ctx context.Context, orgID, subjectID string, at time.Time, reason RevokeReason) (int64, error)
	// InvalidateAuthCodes marks the unconsumed codes of an org (and
	// subject, when set) that expire after expiredAfter consumed, so a
	// code issued before an offboarding cannot start a grant after it.
	// RevokeAll passes a time slightly before at: an exchange that read
	// its clock just before still finds its code invalidated, and the
	// purge never deletes a code that young (PurgeMinAge).
	InvalidateAuthCodes(ctx context.Context, orgID, subjectID string, at, expiredAfter time.Time) (int64, error)
}

// SubjectStore removes everything stored for one subject: an account
// deletion. The sqlstore package implements it; a Service whose Store does
// not refuses PurgeSubject with ErrInvalidConfig.
type SubjectStore interface {
	// PurgeSubject deletes, in one transaction and in the global lock order
	// (codes, device grants, families, tokens), every auth code, device
	// grant, grant family and token whose subject is subjectID, in every
	// org, revoked or not.
	PurgeSubject(ctx context.Context, subjectID string) (SubjectPurged, error)
}

// SubjectPurged counts the rows PurgeSubject deleted.
type SubjectPurged struct {
	Codes   int64
	Devices int64
	Grants  int64
	Tokens  int64
}
