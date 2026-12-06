// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSchemaVersionMatchesBothMigrationTrees: both dialects hold the same
// version set, numbered 1..n without gaps, and n is SchemaVersionLatest.
func TestSchemaVersionMatchesBothMigrationTrees(t *testing.T) {
	var sets [2][]int
	for i, d := range []Dialect{DialectPostgres, DialectSQLite} {
		ms, err := migrations(d)
		require.NoError(t, err)
		for j, m := range ms {
			sets[i] = append(sets[i], m.version)
			assert.Equal(t, j+1, m.version, "%s: versions run 1..n without gaps", d)
			require.NotEmpty(t, m.statements, "%s %d", d, m.version)
			for _, s := range m.statements {
				assert.NotContains(t, s, ";", "%s %d: ';' only ends statements", d, m.version)
			}
		}
	}
	assert.Equal(t, sets[0], sets[1], "both trees hold the same versions")
	require.NotEmpty(t, sets[0])
	assert.Equal(t, SchemaVersionLatest, sets[0][len(sets[0])-1])
}

// TestMigrationsAreExpandOnly: a migration never drops, renames or rewrites
// what an older release still reads.
func TestMigrationsAreExpandOnly(t *testing.T) {
	for _, d := range []Dialect{DialectPostgres, DialectSQLite} {
		ms, err := migrations(d)
		require.NoError(t, err)
		for _, m := range ms {
			for _, s := range m.statements {
				up := strings.ToUpper(s)
				for _, banned := range []string{"DROP ", "RENAME ", "ALTER COLUMN", "DELETE ", "UPDATE ", "TRUNCATE "} {
					assert.NotContains(t, up, banned, "%s %d", d, m.version)
				}
			}
		}
	}
}

func TestSplitStatements(t *testing.T) {
	got := splitStatements("-- a comment; with a semicolon\nCREATE TABLE a (x INT);\n\n  -- another\nCREATE INDEX i ON a (x);\n")
	assert.Equal(t, []string{"CREATE TABLE a (x INT)", "CREATE INDEX i ON a (x)"}, got)
}

func TestDBTime_FixedWidth(t *testing.T) {
	for _, tm := range []time.Time{
		time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		time.Date(2026, 1, 2, 3, 4, 5, 500000000, time.FixedZone("x", 3600)),
		time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
	} {
		v, err := dbTime(tm).Value()
		require.NoError(t, err)
		s := v.(string)
		require.Len(t, s, len(timeLayout))
		var back dbTime
		require.NoError(t, back.Scan(s))
		assert.True(t, time.Time(back).Equal(tm.Truncate(time.Microsecond)))
		require.NoError(t, back.Scan([]byte(s)))
		require.NoError(t, back.Scan(tm))
		assert.Equal(t, time.UTC, time.Time(back).Location())
	}
	var bad dbTime
	assert.ErrorIs(t, bad.Scan("2026-01-02T03:04:05Z"), errBadStoredTime, "a variable-width form would compare wrongly in SQLite")
	assert.Error(t, bad.Scan(42))
	var n nullTime
	require.NoError(t, n.Scan(nil))
	assert.Nil(t, n.ptr())
	assert.Nil(t, optTime(nil))
	_ = driver.Valuer(dbTime{})
}
