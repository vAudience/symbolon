// SPDX-License-Identifier: Apache-2.0

// Package conformance runs the store conformance suite against real
// PostgreSQL. The SQLite variants run in the root module.
package conformance

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaudience/symbolon"
	"github.com/vaudience/symbolon/internal/storetest"
	"github.com/vaudience/symbolon/sqlstore"
	"github.com/vaudience/symbolon/tests/pgtest"
)

var pg *pgtest.Postgres

func TestMain(m *testing.M) {
	var err error
	pg, err = pgtest.Start(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	pg.Terminate()
	os.Exit(code)
}

func migrated(t *testing.T) *sql.DB {
	t.Helper()
	db := pg.Fresh(t)
	require.NoError(t, sqlstore.Migrate(context.Background(), db, sqlstore.DialectPostgres))
	return db
}

func TestConformance_Postgres(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		db := migrated(t)
		return storetest.Harness{Dialect: sqlstore.DialectPostgres, Writer: db, Reader: db, Fresh: pg.Fresh}
	})
}

// TestAdversarial_StalledPostgresFailsClosed: a frozen server is reported
// as unavailable once the caller's deadline passes, and never
// authenticates.
func TestAdversarial_StalledPostgresFailsClosed(t *testing.T) {
	db := migrated(t)
	k := storetest.NewKit(t, storetest.Harness{Dialect: sqlstore.DialectPostgres, Writer: db, Reader: db}, nil)
	iss := k.Issue(t, nil)
	resume := pg.Pause(t)
	defer resume()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := k.Service.Verify(ctx, iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.ErrorIs(t, err, symbolon.ErrUnavailable)
	assert.Equal(t, symbolon.OutcomeUnavailable, k.Observer.Last())

	resume()
	_, err = k.Service.Verify(context.Background(), iss.Secret.Reveal(), symbolon.VerifyRequest{})
	require.NoError(t, err, "verification recovers with the server")
}

// TestMigrate_WaitsForTheAdvisoryLock: while another session holds the
// documented lock, Migrate waits instead of racing.
func TestMigrate_WaitsForTheAdvisoryLock(t *testing.T) {
	db := pg.Fresh(t)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, sqlstore.MigrateLockKey)
	require.NoError(t, err)

	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, sqlstore.Migrate(short, db, sqlstore.DialectPostgres), context.DeadlineExceeded)
	v, err := sqlstore.SchemaVersion(ctx, db, sqlstore.DialectPostgres)
	require.NoError(t, err)
	assert.Zero(t, v, "nothing was applied while the lock was held")

	_, err = conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, sqlstore.MigrateLockKey)
	require.NoError(t, err)
	require.NoError(t, sqlstore.Migrate(ctx, db, sqlstore.DialectPostgres))
}
