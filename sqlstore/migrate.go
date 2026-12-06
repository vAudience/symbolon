// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vaudience/symbolon"
)

// SchemaVersionLatest is the schema version this release creates. A guard
// test keeps it equal to the highest migration in both trees.
const SchemaVersionLatest = 1

// MigrateLockKey is the PostgreSQL advisory lock Migrate holds for the
// length of its transaction: the ASCII bytes of "symbolon". It differs from
// golang-migrate's key, so a host's own migrations never wait on it.
const MigrateLockKey int64 = 0x73796d626f6c6f6e

// Migrate errors.
var (
	// ErrSchemaNewer: the database was migrated by a newer symbolon. This
	// release still runs on it (migrations only ever add), but it never
	// migrates it.
	ErrSchemaNewer = errors.New("sqlstore: the database schema is newer than this release")
	// ErrReadOnlyHandle: Migrate was handed a SQLite query_only handle.
	ErrReadOnlyHandle = errors.New("sqlstore: Migrate needs a writable handle, not a query_only one")
	// ErrNoBusyTimeout: the SQLite writer handle has busy_timeout 0, so a
	// write transaction that meets another one fails at once instead of
	// waiting its turn (Rotate's "one winner, the others ErrRevoked" would
	// become "one winner, the others ErrUnavailable"). Set it in the DSN,
	// e.g. _pragma=busy_timeout(5000), so every pooled connection has it.
	ErrNoBusyTimeout = errors.New("sqlstore: the SQLite writer needs a busy_timeout")
)

//go:embed migrations
var migrationFS embed.FS

type migration struct {
	version    int
	statements []string
}

const (
	sqlPGLock = `SELECT pg_advisory_xact_lock($1)`

	sqlPGCreateVersion = `CREATE TABLE IF NOT EXISTS symbolon_schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
)`
	sqlSQLiteCreateVersion = `CREATE TABLE IF NOT EXISTS symbolon_schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
)`

	// to_regclass looks the table up in current_schema(), the schema
	// CREATE TABLE IF NOT EXISTS writes to, without needing privileges on
	// the table itself: a role that may not read it gets a permission error
	// from the next query instead of a false "never migrated". (It still
	// needs USAGE on the schema.)
	sqlPGVersionTableExists     = `SELECT CASE WHEN to_regclass(quote_ident(current_schema()) || '.symbolon_schema_version') IS NULL THEN 0 ELSE 1 END`
	sqlSQLiteVersionTableExists = `SELECT COUNT(*) FROM sqlite_master
WHERE type = 'table' AND name = 'symbolon_schema_version'`

	sqlMaxVersion    = `SELECT COALESCE(MAX(version), 0) FROM symbolon_schema_version`
	sqlInsertVersion = `INSERT INTO symbolon_schema_version (version, applied_at) VALUES ($1, $2)`

	sqlSQLiteQueryOnly   = `PRAGMA query_only`
	sqlSQLiteBusyTimeout = `PRAGMA busy_timeout`
)

// migrations reads the embedded tree of one dialect, in version order.
// Files are NNNN_name.sql; a statement ends at ';', and no migration may
// contain ';' anywhere else (a guard test checks this), so splitting needs
// no SQL parser.
func migrations(d Dialect) ([]migration, error) {
	dir := path.Join("migrations", string(d))
	entries, err := fs.ReadDir(migrationFS, dir)
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		name := e.Name()
		num, _, ok := strings.Cut(name, "_")
		if !ok || !strings.HasSuffix(name, ".sql") {
			return nil, fmt.Errorf("sqlstore: unexpected migration file %q", name)
		}
		v, err := strconv.Atoi(num)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("sqlstore: unexpected migration file %q", name)
		}
		body, err := fs.ReadFile(migrationFS, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		out = append(out, migration{version: v, statements: splitStatements(string(body))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

func splitStatements(body string) []string {
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	var out []string
	for _, stmt := range strings.Split(b.String(), ";") {
		if s := strings.TrimSpace(stmt); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Migrate brings the schema to SchemaVersionLatest in one transaction, so
// a failure leaves the previous version intact. It is safe to call from
// every instance at start-up: on PostgreSQL the instances serialise on
// MigrateLockKey, on SQLite on BEGIN IMMEDIATE. Migrations only add tables,
// columns and indexes, so an older release keeps running on a migrated
// database.
//
// Pass a handle without a statement_timeout: a migration that waits for the
// lock must not be canceled by it.
func Migrate(ctx context.Context, db *sql.DB, d Dialect) error {
	if err := checkHandle(db, d); err != nil {
		return err
	}
	ms, err := migrations(d)
	if err != nil {
		return err
	}
	if d == DialectSQLite {
		var queryOnly int
		if err := db.QueryRowContext(ctx, sqlSQLiteQueryOnly).Scan(&queryOnly); err != nil {
			return err
		}
		if queryOnly != 0 {
			return ErrReadOnlyHandle
		}
		var busy int
		if err := db.QueryRowContext(ctx, sqlSQLiteBusyTimeout).Scan(&busy); err != nil {
			return err
		}
		// The pragma is per connection and this reads one of them: the
		// check is best effort. Setting it in the DSN, which applies it to
		// every pooled connection, is the only supported way.
		if busy <= 0 {
			return ErrNoBusyTimeout
		}
		return withImmediate(ctx, db, func(conn *sql.Conn) error {
			return applyMigrations(ctx, conn, sqlSQLiteCreateVersion, ms)
		})
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, sqlPGLock, MigrateLockKey); err != nil {
		return err
	}
	if err := applyMigrations(ctx, tx, sqlPGCreateVersion, ms); err != nil {
		return err
	}
	return tx.Commit()
}

func applyMigrations(ctx context.Context, ex symbolon.Executor, createVersion string, ms []migration) error {
	if _, err := ex.ExecContext(ctx, createVersion); err != nil {
		return err
	}
	var current int
	if err := ex.QueryRowContext(ctx, sqlMaxVersion).Scan(&current); err != nil {
		return err
	}
	if current > SchemaVersionLatest {
		return ErrSchemaNewer
	}
	for _, m := range ms {
		if m.version <= current {
			continue
		}
		for _, stmt := range m.statements {
			if _, err := ex.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("sqlstore: migration %d: %w", m.version, err)
			}
		}
		if _, err := ex.ExecContext(ctx, sqlInsertVersion, m.version, dbTime(time.Now())); err != nil {
			return err
		}
	}
	return nil
}

// SchemaVersion reads the applied schema version without writing anything;
// a database Migrate never touched is version 0. It works on a query_only
// handle.
func SchemaVersion(ctx context.Context, db *sql.DB, d Dialect) (int, error) {
	if err := checkHandle(db, d); err != nil {
		return 0, err
	}
	exists := sqlSQLiteVersionTableExists
	if d == DialectPostgres {
		exists = sqlPGVersionTableExists
	}
	var n int
	if err := db.QueryRowContext(ctx, exists).Scan(&n); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	var v int
	if err := db.QueryRowContext(ctx, sqlMaxVersion).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// Check reports whether the store can serve: symbolon.ErrSchemaOutdated
// when the schema is older than this release needs. A newer schema is
// fine, since migrations only add. Hosts call it from their readiness
// probe when another process runs Migrate.
func (s *Store) Check(ctx context.Context) error {
	v, err := SchemaVersion(ctx, s.reader, s.dialect)
	if err != nil {
		return err
	}
	if v < SchemaVersionLatest {
		return symbolon.ErrSchemaOutdated
	}
	return nil
}
