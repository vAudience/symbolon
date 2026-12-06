// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"time"
)

// timeLayout is the only text form a time takes on its way into the
// database: fixed-width UTC with exactly six fractional digits. SQLite has
// no time type and compares TEXT byte by byte, so a variable-width form
// (RFC 3339 drops trailing zeros) would sort "…:05Z" after "…:05.5Z" and
// break expiry checks and keyset cursors. Six digits match PostgreSQL's
// microsecond precision, so a value reads back identically from either
// database. PostgreSQL accepts the same text for its timestamptz columns.
const timeLayout = "2006-01-02T15:04:05.000000Z"

// minTime stands for "no lower bound" in queries whose bound is optional,
// so one SQL text serves both cases.
var minTime = time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)

var errBadStoredTime = errors.New("sqlstore: stored time is not in the fixed-width form")

// dbTime is how a time.Time crosses the SQL boundary. A raw time.Time is
// never an argument: each driver would pick its own text form.
type dbTime time.Time

// Value implements driver.Valuer.
func (t dbTime) Value() (driver.Value, error) {
	return time.Time(t).UTC().Truncate(time.Microsecond).Format(timeLayout), nil
}

// Scan implements sql.Scanner: pgx returns time.Time for timestamptz,
// SQLite drivers return the stored TEXT. Only the fixed-width form is
// accepted from TEXT, because any other form would compare wrongly in
// SQLite; a row that holds one is corrupt.
func (t *dbTime) Scan(src any) error {
	switch v := src.(type) {
	case time.Time:
		*t = dbTime(v.UTC().Truncate(time.Microsecond))
		return nil
	case string:
		return t.parse(v)
	case []byte:
		return t.parse(string(v))
	default:
		return fmt.Errorf("sqlstore: cannot scan %T into a time", src)
	}
}

func (t *dbTime) parse(s string) error {
	parsed, err := time.Parse(timeLayout, s)
	if err != nil || len(s) != len(timeLayout) {
		return errBadStoredTime
	}
	*t = dbTime(parsed.UTC())
	return nil
}

// nullTime scans a nullable time column.
type nullTime struct {
	t     dbTime
	valid bool
}

func (n *nullTime) Scan(src any) error {
	if src == nil {
		n.valid = false
		return nil
	}
	n.valid = true
	return n.t.Scan(src)
}

func (n nullTime) ptr() *time.Time {
	if !n.valid {
		return nil
	}
	v := time.Time(n.t)
	return &v
}

// optTime is the argument for a nullable time column.
func optTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return dbTime(*t)
}
