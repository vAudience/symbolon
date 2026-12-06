// SPDX-License-Identifier: Apache-2.0

// Package pgtest runs the real PostgreSQL the conformance and E2E suites
// use: one container per test binary, one fresh database per test.
package pgtest

import (
	"context"
	"database/sql"
	"fmt"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	// pgx's database/sql driver: the driver a host would most likely use.
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Container settings. Test-only values for a throwaway local container.
const (
	Image         = "postgres:18-alpine"
	user          = "symbolon_test"
	password      = "symbolon_test_pw" //nolint:gosec // G101: a throwaway test container's password
	adminDatabase = "postgres"
	driverName    = "pgx"
	startTimeout  = 90 * time.Second
	stopTimeout   = 30 * time.Second
	readyLog      = "database system is ready to accept connections"
	dockerCLI     = "docker"
)

// Postgres is a running container.
type Postgres struct {
	container *postgres.PostgresContainer
	admin     *sql.DB
	base      string
	seq       atomic.Int64
}

// Start starts the container; call Terminate from TestMain.
func Start(ctx context.Context) (*Postgres, error) {
	c, err := postgres.Run(ctx, Image,
		postgres.WithDatabase(adminDatabase), postgres.WithUsername(user), postgres.WithPassword(password),
		testcontainers.WithWaitStrategy(wait.ForLog(readyLog).WithOccurrence(2).WithStartupTimeout(startTimeout)),
	)
	if err != nil {
		return nil, fmt.Errorf("pgtest: start %s: %w", Image, err)
	}
	p := &Postgres{container: c}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		p.Terminate()
		return nil, fmt.Errorf("pgtest: dsn: %w", err)
	}
	p.base = dsn
	if p.admin, err = sql.Open(driverName, dsn); err != nil {
		p.Terminate()
		return nil, fmt.Errorf("pgtest: admin: %w", err)
	}
	return p, nil
}

// Fresh creates an empty database and opens a pool on it, closed with the
// test.
func (p *Postgres) Fresh(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	name := "symbolon_t" + strconv.FormatInt(p.seq.Add(1), 10)
	// The name comes from a counter, never from input.
	if _, err := p.admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("pgtest: create database: %v", err)
	}
	cfg, err := pgxDSN(p.base, name)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open(driverName, cfg)
	if err != nil {
		t.Fatalf("pgtest: open: %v", err)
	}
	db.SetMaxOpenConns(16)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Pause freezes the server process: connections stay open and every query
// hangs, which is what a stalled database looks like to a client.
func (p *Postgres) Pause(t *testing.T) (resume func()) {
	t.Helper()
	id := p.container.GetContainerID()
	if out, err := exec.CommandContext(context.Background(), dockerCLI, "pause", id).CombinedOutput(); err != nil { //nolint:gosec // G204: the id comes from testcontainers
		t.Fatalf("pgtest: pause: %v: %s", err, out)
	}
	return func() {
		_ = exec.CommandContext(context.Background(), dockerCLI, "unpause", id).Run() //nolint:gosec // G204: the id comes from testcontainers
	}
}

// Terminate stops the container.
func (p *Postgres) Terminate() {
	if p == nil {
		return
	}
	if p.admin != nil {
		_ = p.admin.Close()
	}
	if p.container != nil {
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
		defer cancel()
		_ = p.container.Terminate(ctx)
	}
}
