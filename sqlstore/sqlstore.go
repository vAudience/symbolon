// SPDX-License-Identifier: Apache-2.0

// Package sqlstore stores symbolon tokens in PostgreSQL or SQLite through
// database/sql. It imports no driver: the host opens the handles with the
// driver it already uses (pgx's stdlib, lib/pq, modernc.org/sqlite,
// mattn/go-sqlite3) and passes them in.
//
// Every query is one SQL text for both dialects, with $n placeholders, and
// every time crosses the boundary as fixed-width UTC text. The schema is
// created and upgraded by Migrate; see docs/storage.md.
package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/vaudience/symbolon"
)

// Dialect names the database behind the handles.
type Dialect string

// Supported dialects.
const (
	DialectPostgres Dialect = "postgres"
	DialectSQLite   Dialect = "sqlite"
)

func (d Dialect) valid() bool { return d == DialectPostgres || d == DialectSQLite }

// Options configures a Store.
type Options struct {
	Dialect Dialect
	// Writer runs every write. On SQLite it may be a single-connection
	// handle; write transactions take it with BEGIN IMMEDIATE, so no
	// _txlock DSN option is needed.
	Writer *sql.DB
	// Reader runs Get and List. It defaults to Writer. On SQLite it may be
	// a query_only handle.
	Reader *sql.DB
}

// Option field names in symbolon.ConfigError.
const (
	fieldDialect = "Dialect"
	fieldWriter  = "Writer"
)

func checkHandle(db *sql.DB, d Dialect) error {
	if !d.valid() {
		return &symbolon.ConfigError{Field: fieldDialect}
	}
	if db == nil {
		return &symbolon.ConfigError{Field: fieldWriter}
	}
	return nil
}

// Store implements symbolon.Store.
type Store struct {
	dialect Dialect
	writer  *sql.DB
	reader  *sql.DB
}

var _ symbolon.Store = (*Store)(nil)

// New returns a Store. It does not touch the database; call Migrate (or
// Check, when another process migrates) before serving.
func New(o Options) (*Store, error) {
	if err := checkHandle(o.Writer, o.Dialect); err != nil {
		return nil, err
	}
	reader := o.Reader
	if reader == nil {
		reader = o.Writer
	}
	return &Store{dialect: o.Dialect, writer: o.Writer, reader: reader}, nil
}

// tokenColumns is a column list, not a credential.
//
//nolint:gosec // G101: column names, among them token_hash
const tokenColumns = `id, kind, prefix, hash_alg, token_hash, name, subject_type, subject_id, org_id,
    created_by, client_id, resource, family_id, metadata, scopes, created_at, expires_at,
    last_used_at, last_used_ip, revoked_at, revoked_reason, replaced_by`

const (
	sqlGetToken = `SELECT ` + tokenColumns + ` FROM symbolon_tokens WHERE id = $1`

	sqlInsertToken = `INSERT INTO symbolon_tokens (` + tokenColumns + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
ON CONFLICT (id) DO NOTHING`

	// sqlTouchToken writes only when the stored value is stale, so two
	// concurrent verifications of the same token write at most once per
	// interval even though each decided from its own read.
	sqlTouchToken = `UPDATE symbolon_tokens SET last_used_at = $1, last_used_ip = $2
WHERE id = $3 AND (last_used_at IS NULL OR last_used_at < $4)`

	// sqlRevokeTokens never overwrites an earlier revocation. An empty
	// subject or token id matches every row; expires_at > $7 limits the
	// revocation to live tokens (minTime when the caller set no bound).
	// The guarded form is what makes a concurrent Rotate have one winner.
	sqlRevokeTokens = `UPDATE symbolon_tokens SET revoked_at = $1, revoked_reason = $2, replaced_by = $3
WHERE org_id = $4 AND revoked_at IS NULL
  AND (CAST($5 AS TEXT) = '' OR subject_id = $5)
  AND (CAST($6 AS TEXT) = '' OR id = $6)
  AND expires_at > $7`

	// sqlListTokens pages by the keyset (created_at, id). $3 is the kind
	// filter as ",pat,agent," (empty for every kind); kinds are lowercase
	// letters, so they carry no LIKE wildcard.
	sqlListTokens = `SELECT ` + tokenColumns + ` FROM symbolon_tokens
WHERE org_id = $1
  AND (CAST($2 AS TEXT) = '' OR subject_id = $2)
  AND (CAST($3 AS TEXT) = '' OR $3 LIKE '%,' || kind || ',%')
  AND (CAST($4 AS INTEGER) = 1 OR revoked_at IS NULL)
  AND (created_at > $5 OR (created_at = $5 AND id > $6))
ORDER BY created_at, id
LIMIT $7`
)

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (symbolon.Record, error) {
	var (
		r                                                                 symbolon.Record
		kind                                                              string
		createdBy, clientID, resource, familyID, metadata, lastIP, rr, rb sql.NullString
		created, expires                                                  dbTime
		lastUsed, revoked                                                 nullTime
	)
	err := row.Scan(&r.ID, &kind, &r.Prefix, &r.HashAlg, &r.Hash, &r.Name, &r.SubjectType, &r.SubjectID, &r.OrgID,
		&createdBy, &clientID, &resource, &familyID, &metadata, &r.Scopes, &created, &expires,
		&lastUsed, &lastIP, &revoked, &rr, &rb)
	if errors.Is(err, sql.ErrNoRows) {
		return symbolon.Record{}, symbolon.ErrNotFound
	}
	if err != nil {
		return symbolon.Record{}, err
	}
	r.Kind = symbolon.Kind(kind)
	r.CreatedBy, r.ClientID, r.Resource, r.FamilyID = createdBy.String, clientID.String, resource.String, familyID.String
	r.Metadata, r.LastUsedIP, r.RevokedReason, r.ReplacedBy = metadata.String, lastIP.String, rr.String, rb.String
	r.CreatedAt, r.ExpiresAt = time.Time(created), time.Time(expires)
	r.LastUsedAt, r.RevokedAt = lastUsed.ptr(), revoked.ptr()
	return r, nil
}

// optText is the argument for a nullable text column: "" is NULL.
func optText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func getRecord(ctx context.Context, ex symbolon.Executor, id string) (symbolon.Record, error) {
	return scanRecord(ex.QueryRowContext(ctx, sqlGetToken, id))
}

// Get implements symbolon.Store.
func (s *Store) Get(ctx context.Context, id string) (symbolon.Record, error) {
	return getRecord(ctx, s.reader, id)
}

// Touch implements symbolon.Store.
func (s *Store) Touch(ctx context.Context, id string, at time.Time, ip string, staleBefore time.Time) error {
	_, err := s.writer.ExecContext(ctx, sqlTouchToken, dbTime(at), optText(ip), id, dbTime(staleBefore))
	return err
}

// List implements symbolon.Store.
func (s *Store) List(ctx context.Context, q symbolon.ListQuery) ([]symbolon.Record, error) {
	kinds := ""
	if len(q.Kinds) > 0 {
		kinds = ","
		for _, k := range q.Kinds {
			kinds += string(k) + ","
		}
	}
	includeRevoked := 0
	if q.IncludeRevoked {
		includeRevoked = 1
	}
	after := q.AfterCreatedAt
	if after.IsZero() {
		after = minTime
	}
	rows, err := s.reader.QueryContext(ctx, sqlListTokens,
		q.OrgID, q.SubjectID, kinds, includeRevoked, dbTime(after), q.AfterID, q.Limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []symbolon.Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Write implements symbolon.Store. PostgreSQL uses an ordinary
// transaction. SQLite takes a dedicated connection and opens the
// transaction with BEGIN IMMEDIATE, which claims the write lock up front:
// a deferred transaction that reads and then writes can fail with
// SQLITE_BUSY at the write, after the read already decided the outcome.
func (s *Store) Write(ctx context.Context, fn func(ctx context.Context, tx symbolon.StoreTx) error) error {
	if s.dialect == DialectSQLite {
		return withImmediate(ctx, s.writer, func(conn *sql.Conn) error {
			return fn(ctx, storeTx{ex: conn})
		})
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(ctx, storeTx{ex: tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

const (
	sqlBeginImmediate = `BEGIN IMMEDIATE`
	sqlCommit         = `COMMIT`
	sqlRollback       = `ROLLBACK`
)

// withImmediate runs fn inside BEGIN IMMEDIATE … COMMIT on one connection.
// Every path that does not commit rolls back under a context that cannot
// be canceled, so a canceled request never returns a connection with an
// open transaction to the pool; if even the rollback fails, the connection
// is discarded instead.
func withImmediate(ctx context.Context, db *sql.DB, fn func(conn *sql.Conn) error) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, sqlBeginImmediate); err != nil {
		// A driver may report an error (a canceled context) after the
		// transaction already started. Whether it did cannot be told
		// portably, so the connection is discarded rather than risk
		// returning one with a transaction open.
		discard(conn)
		return err
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if _, rbErr := conn.ExecContext(context.WithoutCancel(ctx), sqlRollback); rbErr != nil {
			discard(conn)
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, sqlCommit); err != nil {
		return err
	}
	committed = true
	return nil
}

// discard makes database/sql close the connection instead of pooling it.
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

type storeTx struct {
	ex symbolon.Executor
}

func (t storeTx) Executor() symbolon.Executor { return t.ex }

func (t storeTx) Get(ctx context.Context, id string) (symbolon.Record, error) {
	return getRecord(ctx, t.ex, id)
}

func (t storeTx) Insert(ctx context.Context, r symbolon.Record) error {
	res, err := t.ex.ExecContext(ctx, sqlInsertToken,
		r.ID, string(r.Kind), r.Prefix, r.HashAlg, r.Hash, r.Name, r.SubjectType, r.SubjectID, r.OrgID,
		optText(r.CreatedBy), optText(r.ClientID), optText(r.Resource), optText(r.FamilyID), optText(r.Metadata),
		r.Scopes, dbTime(r.CreatedAt), dbTime(r.ExpiresAt),
		optTime(r.LastUsedAt), optText(r.LastUsedIP), optTime(r.RevokedAt), optText(r.RevokedReason), optText(r.ReplacedBy))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return symbolon.ErrDuplicateID
	}
	return nil
}

func (t storeTx) Revoke(ctx context.Context, q symbolon.RevokeQuery) (int64, error) {
	bound := minTime
	if q.NotExpiredAt != nil {
		bound = *q.NotExpiredAt
	}
	res, err := t.ex.ExecContext(ctx, sqlRevokeTokens,
		dbTime(q.At), string(q.Reason), optText(q.ReplacedBy), q.OrgID, q.SubjectID, q.TokenID, dbTime(bound))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
