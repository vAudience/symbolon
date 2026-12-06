// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"regexp"
	"sort"
	"strings"
)

// Scope is one permission: resource:action, for example "items:read".
// Matching is exact and case-sensitive. v0.1 has no wildcards and no
// per-resource-id constraints (ADR-003): a scope that matches more than it
// says is how escalations happen.
type Scope string

// Scope grammar and limits.
const (
	scopeSeparator    = ":"
	scopesSeparator   = " "
	MaxScopesPerToken = 32
)

var scopePartPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ParseScope checks a scope string against the grammar.
func ParseScope(s string) (Scope, bool) {
	resource, action, ok := strings.Cut(s, scopeSeparator)
	if !ok || !scopePartPattern.MatchString(resource) || !scopePartPattern.MatchString(action) {
		return "", false
	}
	return Scope(s), true
}

// Scopes is a set of scopes in canonical form: sorted, without duplicates.
type Scopes []Scope

// canonicalScopes parses, deduplicates and sorts. ok is false when any entry
// breaks the grammar.
func canonicalScopes(in []Scope) (Scopes, bool) {
	seen := make(map[Scope]bool, len(in))
	out := make(Scopes, 0, len(in))
	for _, s := range in {
		if _, ok := ParseScope(string(s)); !ok {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, true
}

// String is the stored form: canonical, space-separated.
func (s Scopes) String() string {
	parts := make([]string, len(s))
	for i, v := range s {
		parts[i] = string(v)
	}
	return strings.Join(parts, scopesSeparator)
}

// Has reports whether the set holds exactly this scope.
func (s Scopes) Has(want Scope) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

// parseStoredScopes reads the stored form. ok is false for a corrupt row:
// Verify fails closed on it.
func parseStoredScopes(text string) (Scopes, bool) {
	if text == "" {
		return Scopes{}, true
	}
	parts := strings.Split(text, scopesSeparator)
	in := make([]Scope, len(parts))
	for i, p := range parts {
		in[i] = Scope(p)
	}
	return canonicalScopes(in)
}

// intersect keeps the scopes that are still in the host's closed set, so a
// scope the host removed stops granting anything at once.
func (s Scopes) intersect(allowed map[Scope]bool) Scopes {
	out := make(Scopes, 0, len(s))
	for _, v := range s {
		if allowed[v] {
			out = append(out, v)
		}
	}
	return out
}
