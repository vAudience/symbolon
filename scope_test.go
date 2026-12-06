// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseScope(t *testing.T) {
	good := []string{"items:read", "a:b", "x1:y_2", "files-v2:write-all", strings.Repeat("a", 32) + ":" + strings.Repeat("b", 32)}
	for _, s := range good {
		_, ok := ParseScope(s)
		assert.True(t, ok, s)
	}
	bad := []string{"", "items", "items:", ":read", "Items:read", "items:Read", "items:read:all", "items:*", "*:*",
		"1items:read", "items :read", "items:re ad", "ítems:read", strings.Repeat("a", 33) + ":b", "items:read\n"}
	for _, s := range bad {
		_, ok := ParseScope(s)
		assert.False(t, ok, "%q", s)
	}
}

func TestScopes_CanonicalAndIntersect(t *testing.T) {
	c, ok := CanonicalScopes([]Scope{"b:x", "a:y", "b:x"})
	require.True(t, ok)
	assert.Equal(t, Scopes{"a:y", "b:x"}, c)
	assert.Equal(t, "a:y b:x", c.String())
	_, ok = CanonicalScopes([]Scope{"a:y", "A:Y"})
	assert.False(t, ok)

	stored, ok := parseStoredScopes("b:x a:y")
	require.True(t, ok)
	assert.Equal(t, Scopes{"a:y", "b:x"}, stored)
	_, ok = parseStoredScopes("a:y  b:x")
	assert.False(t, ok, "an empty entry is a corrupt row")
	empty, ok := parseStoredScopes("")
	require.True(t, ok)
	assert.Empty(t, empty)

	assert.Equal(t, Scopes{"a:y"}, stored.intersect(map[Scope]bool{"a:y": true, "c:z": true}))
	assert.True(t, Principal{Scopes: stored}.Satisfies("a:y", "b:x"))
	assert.False(t, Principal{Scopes: stored}.Satisfies("a:y", "c:z"))
	assert.True(t, Principal{}.Satisfies(), "no requirement is always met")
}

func FuzzScope(f *testing.F) {
	for _, s := range []string{"items:read", "a:b a:b", "b:x a:y", "", "x", "items:read items:write"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, stored string) {
		s, ok := parseStoredScopes(stored)
		if !ok {
			return
		}
		again, ok := parseStoredScopes(s.String())
		require.True(t, ok, "the canonical form parses")
		require.Equal(t, s, again, "canonicalisation is idempotent")
		p := Principal{Scopes: s}
		for _, one := range s {
			require.True(t, p.Satisfies(one))
			// Satisfies is monotone: dropping a scope never grants more.
			fewer := Principal{Scopes: s.intersect(map[Scope]bool{one: true})}
			for _, other := range s {
				if fewer.Satisfies(other) {
					require.True(t, p.Satisfies(other))
				}
			}
		}
	})
}
