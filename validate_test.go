// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultValidateOwner(t *testing.T) {
	for _, id := range []string{"11111111-1111-4111-8111-111111111111", "usr_V1StGXR8_Z5jdHi6B", "org_abcdefgh"} {
		assert.True(t, DefaultValidateOwner(id), id)
	}
	for _, id := range []string{"", "11111111-1111-1111-8111-111111111111", "11111111-1111-4111-8111-11111111111A",
		"{11111111-1111-4111-8111-111111111111}", "urn:uuid:11111111-1111-4111-8111-111111111111",
		"111111111111411181111111111111111", "usr_short", "USR_V1StGXR8_Z5jdHi6B", "usr_V1StGXR8 Z5jdHi6B", "admin"} {
		assert.False(t, DefaultValidateOwner(id), id)
	}
}

func TestValidText(t *testing.T) {
	assert.True(t, validText("laptop", 1, 10))
	assert.True(t, validText("Ünïcödé 日本", 1, 10))
	assert.False(t, validText("", 1, 10))
	assert.False(t, validText(strings.Repeat("a", 11), 1, 10))
	assert.True(t, validText(strings.Repeat("日", 10), 1, 10), "runes are counted, not bytes")
	for _, s := range []string{"a\nb", "a\x00b", "a\u202eb", "a\u200bb", "a\ufeffb", "\xff"} {
		assert.False(t, validText(s, 1, 10), "%q", s)
	}
}

func TestValidMetadata(t *testing.T) {
	assert.True(t, validMetadata(nil))
	assert.True(t, validMetadata(json.RawMessage(`{"a":1}`)))
	assert.False(t, validMetadata(json.RawMessage(`[1]`)), "an object only")
	assert.False(t, validMetadata(json.RawMessage(`"x"`)))
	assert.False(t, validMetadata(json.RawMessage(`null`)), "null is not an object")
	assert.False(t, validMetadata(json.RawMessage(`{"a":`)))
	assert.False(t, validMetadata(json.RawMessage("{\"a\":\"\xff\"}")), "invalid UTF-8, which PostgreSQL refuses")
	assert.False(t, validMetadata(json.RawMessage("{\"a\":\"\x00\"}")), "a raw NUL")
	assert.True(t, validMetadata(json.RawMessage(`{"a":"\\u0000"}`)), "an escaped backslash before u0000 is plain text")
	assert.False(t, validMetadata(json.RawMessage(`{"a":"`+strings.Repeat("x", MaxMetadataBytes)+`"}`)))
}

func TestValidResource(t *testing.T) {
	assert.True(t, validResource(""))
	assert.True(t, validResource("https://api.example.com/"))
	assert.True(t, validResource("urn:example:api"))
	for _, r := range []string{"/relative", "https://api.example.com/#frag", "https://a b", "https://x/\u202e",
		"https://x/" + strings.Repeat("a", MaxResourceLen)} {
		assert.False(t, validResource(r), r)
	}
}

func TestNormaliseIP(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":        "192.0.2.1",
		" 192.0.2.1 ":      "192.0.2.1",
		"::ffff:192.0.2.1": "192.0.2.1",
		"2001:DB8::1":      "2001:db8::1",
		"fe80::1%eth0":     "fe80::1",
		"192.0.2.1:8080":   "",
		"example.com":      "",
		"":                 "",
		"300.1.1.1":        "",
	}
	for in, want := range cases {
		assert.Equal(t, want, normaliseIP(in), in)
	}
}

func TestRequestSource(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::9": "2001:db8:1:2::/64",
		"::1":                  "::/64",
		"":                     "",
		"garbage":              "",
	}
	for in, want := range cases {
		assert.Equal(t, want, requestSource(in), in)
	}
}

func FuzzClientIP(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "::ffff:10.0.0.1", "fe80::1%zone", "[::1]:80", "", "1.2.3.4\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := normaliseIP(in)
		if out == "" {
			return
		}
		// What is stored is canonical: it normalises to itself, carries no
		// zone and no mapped-v4 form.
		assert.Equal(t, out, normaliseIP(out))
		assert.NotContains(t, out, "%")
		a, err := netip.ParseAddr(out)
		require.NoError(t, err)
		assert.False(t, a.Is4In6(), "a v4-mapped address is stored as plain IPv4")
	})
}
