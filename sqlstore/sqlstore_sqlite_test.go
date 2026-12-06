// SPDX-License-Identifier: Apache-2.0

package sqlstore_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/sqlstore"
)

const (
	sqliteDriver  = "sqlite"
	busyTimeoutMS = 5000
)

func openSQLite(t *testing.T, dsn string, conns int) *sql.DB {
	t.Helper()
	db, err := sql.Open(sqliteDriver, dsn)
	require.NoError(t, err)
	db.SetMaxOpenConns(conns)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// plainDSN is what a host that never thought about SQLite locking passes:
// a busy timeout and nothing else.
func plainDSN(path string) string {
	return "file:" + path + "?_pragma=busy_timeout(" + strconv.Itoa(busyTimeoutMS) + ")"
}

// askurWriterDSN and askurReaderDSN are askur's exact split handles: a
// single-connection WAL writer with _txlock=immediate, and a query_only
// reader pool.
func askurWriterDSN(path string) string {
	return path + "?_pragma=busy_timeout(" + strconv.Itoa(busyTimeoutMS) + ")&_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
}

func askurReaderDSN(path string) string {
	return path + "?_pragma=busy_timeout(" + strconv.Itoa(busyTimeoutMS) + ")&_pragma=foreign_keys(1)&_pragma=query_only(1)"
}

func freshPlain(t *testing.T) *sql.DB {
	return openSQLite(t, plainDSN(filepath.Join(t.TempDir(), "fresh.db")), 4)
}

func TestConformance_SQLitePlain(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		db := freshPlain(t)
		require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite))
		return storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: db, Reader: db, Fresh: freshPlain}
	})
}

func TestConformance_SQLiteSplitHandles(t *testing.T) {
	fresh := func(t *testing.T) *sql.DB {
		return openSQLite(t, askurWriterDSN(filepath.Join(t.TempDir(), "fresh.db")), 1)
	}
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		path := filepath.Join(t.TempDir(), "askur.db")
		w := openSQLite(t, askurWriterDSN(path), 1)
		require.NoError(t, sqlstore.Migrate(context.Background(), w, sqlstore.DialectSQLite))
		r := openSQLite(t, askurReaderDSN(path), 4)
		return storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: w, Reader: r, Fresh: fresh}
	})
}

func TestMigrate_RefusesAQueryOnlyHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	w := openSQLite(t, askurWriterDSN(path), 1)
	require.NoError(t, w.Ping())
	r := openSQLite(t, askurReaderDSN(path), 1)
	require.ErrorIs(t, sqlstore.Migrate(context.Background(), r, sqlstore.DialectSQLite), sqlstore.ErrReadOnlyHandle)
	v, err := sqlstore.SchemaVersion(context.Background(), r, sqlstore.DialectSQLite)
	require.NoError(t, err, "reading the version works on a query_only handle")
	require.Zero(t, v)
}
