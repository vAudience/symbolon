// SPDX-License-Identifier: Apache-2.0

package middleware

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// referenceBearer is a deliberately different implementation of the same
// rules, for the differential fuzz target: a regular expression over one
// header value.
var referenceBearer = regexp.MustCompile(`^(?i:bearer) ([A-Za-z0-9._~+/-]+=*)$`)

func reference(values []string) (string, headerResult) {
	if len(values) == 0 {
		return "", headerAbsent
	}
	if len(values) > 1 {
		return "", headerMalformed
	}
	v := values[0]
	scheme := strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == '\t' })
	first := ""
	if len(scheme) > 0 && !strings.HasPrefix(v, " ") && !strings.HasPrefix(v, "\t") {
		first = scheme[0]
	}
	// (?i) in Go's regexp folds Unicode too, so the scheme is compared
	// byte-wise here before the expression decides the rest.
	if len(first) != len(schemeBearer) || strings.ToLower(asciiOnly(first)) != "bearer" {
		return "", headerAbsent
	}
	if len(v) > MaxHeaderBytes {
		return "", headerMalformed
	}
	m := referenceBearer.FindStringSubmatch(v)
	if m == nil {
		return "", headerMalformed
	}
	return m[1], headerToken
}

func asciiOnly(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return ""
		}
	}
	return s
}

func FuzzBearerHeader(f *testing.F) {
	for _, s := range []string{"Bearer abc", "bearer abc==", "Bearer", "Bearer ", "Bearer  a", "Basic x", "",
		"Bearer a b", "Bearer a=b", "BEARER a", "Bearer\ta", "Basic " + strings.Repeat("x", 600), "Bearer\t", "Bearer \u212a", "Bearer\u212a a", "Bearer =", "Bearer a\n"} {
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, v string, twice bool) {
		values := []string{v}
		if twice {
			values = append(values, v)
		}
		gotTok, gotRes := bearerToken(values)
		wantTok, wantRes := reference(values)
		require.Equal(t, wantRes, gotRes, "%q", v)
		require.Equal(t, wantTok, gotTok, "%q", v)
		if gotRes == headerToken {
			require.True(t, isToken68(gotTok))
			require.LessOrEqual(t, len(gotTok), MaxHeaderBytes)
		}
	})
}
