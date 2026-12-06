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
