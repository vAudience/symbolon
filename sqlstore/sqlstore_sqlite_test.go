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

// splitWriterDSN and splitReaderDSN are the split handles a production host uses: a
// single-connection WAL writer with _txlock=immediate, and a query_only
// reader pool.
func splitWriterDSN(path string) string {
	return path + "?_pragma=busy_timeout(" + strconv.Itoa(busyTimeoutMS) + ")&_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
}

func splitReaderDSN(path string) string {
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
		return openSQLite(t, splitWriterDSN(filepath.Join(t.TempDir(), "fresh.db")), 1)
	}
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		path := filepath.Join(t.TempDir(), "split.db")
		w := openSQLite(t, splitWriterDSN(path), 1)
		require.NoError(t, sqlstore.Migrate(context.Background(), w, sqlstore.DialectSQLite))
		r := openSQLite(t, splitReaderDSN(path), 4)
		return storetest.Harness{Dialect: sqlstore.DialectSQLite, Writer: w, Reader: r, Fresh: fresh}
	})
}

func TestMigrate_RefusesAQueryOnlyHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	w := openSQLite(t, splitWriterDSN(path), 1)
	require.NoError(t, w.Ping())
	r := openSQLite(t, splitReaderDSN(path), 1)
	require.ErrorIs(t, sqlstore.Migrate(context.Background(), r, sqlstore.DialectSQLite), sqlstore.ErrReadOnlyHandle)
	v, err := sqlstore.SchemaVersion(context.Background(), r, sqlstore.DialectSQLite)
	require.NoError(t, err, "reading the version works on a query_only handle")
	require.Zero(t, v)
}

func TestMigrate_RefusesAWriterWithoutBusyTimeout(t *testing.T) {
	db := openSQLite(t, "file:"+filepath.Join(t.TempDir(), "nobusy.db"), 2)
	require.ErrorIs(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectSQLite), sqlstore.ErrNoBusyTimeout,
		"without it, concurrent writers fail at once instead of waiting their turn")
}
