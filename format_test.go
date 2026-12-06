// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"bytes"
	"crypto/rand"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testFormats(t testing.TB) formatSet {
	t.Helper()
	fs, err := newFormatSet(map[Kind]Format{KindPAT: {Prefix: "sym_pat"}, KindAgent: {Prefix: "sym_agt"}, KindRefresh: {Prefix: "sym_rt"}})
	require.NoError(t, err)
	return fs
}

func mint(t testing.TB, prefix string) (id, raw string) {
	t.Helper()
	id, raw, err := newToken(rand.Reader, prefix)
	require.NoError(t, err)
	return id, raw
}

func TestToken_GenerateAndParse(t *testing.T) {
	fs := testFormats(t)
	for _, k := range []Kind{KindPAT, KindAgent, KindRefresh} {
		prefix, ok := fs.prefixOf(k)
		require.True(t, ok)
		id, raw := mint(t, prefix)
		require.Len(t, raw, len(prefix)+1+BodyLength)
		pt, ok := fs.parse(raw)
		require.True(t, ok, raw)
		assert.Equal(t, k, pt.kind)
		assert.Equal(t, prefix, pt.prefix)
		assert.Equal(t, id, pt.id)
		assert.Regexp(t, regexp.MustCompile(TokenRegexp(prefix)), "token: "+raw+".", "the documented regex finds it")
	}
	_, ok := fs.prefixOf(KindDevice)
	assert.False(t, ok)
}

func TestToken_EveryOneCharacterChangeFailsParse(t *testing.T) {
	fs := testFormats(t)
	_, raw := mint(t, "sym_pat")
	for i := 0; i < len(raw); i++ {
		for _, c := range []byte{'0', 'a', 'Z', '_', '-'} {
			if raw[i] == c {
				continue
			}
			mut := []byte(raw)
			mut[i] = c
			pt, ok := fs.parse(string(mut))
			// Changing the prefix into another configured prefix cannot
			// happen with one byte here (they differ in two), so every
			// mutation must fail the checksum or the shape.
			assert.False(t, ok, "position %d to %q parsed as %v", i, c, pt.kind)
		}
	}
}

func TestToken_ParseRefusesShapes(t *testing.T) {
	fs := testFormats(t)
	_, raw := mint(t, "sym_pat")
	cases := map[string]string{
		"empty":           "",
		"prefix only":     "sym_pat_",
		"unknown prefix":  "xyz_pat_" + raw[len("sym_pat_"):],
		"upper prefix":    "SYM_PAT_" + raw[len("sym_pat_"):],
		"short body":      raw[:len(raw)-1],
		"long body":       raw + "0",
		"non-base62 body": raw[:20] + "-" + raw[21:],
		"no separator":    "sym_pat" + raw[len("sym_pat_"):],
		"trailing space":  raw + " ",
		"leading space":   " " + raw,
		"oversized":       raw + strings.Repeat("a", MaxTokenLength),
		"other kind":      "sym_agt_" + raw[len("sym_pat_"):], // checksum covers the prefix
	}
	for name, in := range cases {
		_, ok := fs.parse(in)
		assert.False(t, ok, name)
	}
}

func TestToken_ChecksumHasOneSpelling(t *testing.T) {
	// The largest CRC32 still fits six base62 digits, zero-padded, and a
	// smaller value is padded rather than shortened.
	assert.Len(t, base62Fixed(1<<32-1, ChecksumLength), ChecksumLength)
	assert.Equal(t, "000000", base62Fixed(0, ChecksumLength))
	assert.Equal(t, "00000z", base62Fixed(61, ChecksumLength))
	assert.Equal(t, "000010", base62Fixed(62, ChecksumLength))
}

func TestFormatSet_Validation(t *testing.T) {
	bad := []map[Kind]Format{
		nil,
		{KindPAT: {Prefix: "a"}},
		{KindPAT: {Prefix: "Sym"}},
		{KindPAT: {Prefix: "sym__pat"}},
		{KindPAT: {Prefix: "sym_"}},
		{KindPAT: {Prefix: "1sym"}},
		{KindPAT: {Prefix: strings.Repeat("a", PrefixMaxLen+1)}},
		{Kind("session"): {Prefix: "sym_ses"}},
		{KindPAT: {Prefix: "sym"}, KindAgent: {Prefix: "sym_agt"}},
		{KindPAT: {Prefix: "sym_pat"}, KindAgent: {Prefix: "sym_pat"}},
	}
	for i, k := range bad {
		_, err := newFormatSet(k)
		require.ErrorIs(t, err, ErrInvalidConfig, "case %d", i)
	}
	fs, err := newFormatSet(map[Kind]Format{KindPAT: {Prefix: "ab"}, KindAgent: {Prefix: "abc"}})
	require.NoError(t, err, "a prefix that is a plain string prefix of another is fine: the separator decides")
	_, raw := mint(t, "abc")
	pt, ok := fs.parse(raw)
	require.True(t, ok)
	assert.Equal(t, KindAgent, pt.kind)
}

// biasReader yields only bytes at or above the rejection threshold, then
// one usable byte per batch, so rejection sampling must discard and refill.
type biasReader struct{ n int }

func (b *biasReader) Read(p []byte) (int, error) {
	for i := range p {
		b.n++
		if b.n%randBatch == 0 {
			p[i] = 61
		} else {
			p[i] = byte(rejectAbove + b.n%(256-rejectAbove))
		}
	}
	return len(p), nil
}

func TestRandomBase62_RejectsBiasedBytes(t *testing.T) {
	s, err := randomBase62(&biasReader{}, 4)
	require.NoError(t, err)
	assert.Equal(t, "zzzz", s, "only the unbiased byte is ever used")
}

func TestRandomBase62_IsRoughlyUniform(t *testing.T) {
	s, err := randomBase62(rand.Reader, 62*400)
	require.NoError(t, err)
	counts := map[rune]int{}
	for _, c := range s {
		counts[c]++
	}
	require.Len(t, counts, 62)
	for c, n := range counts {
		// Expected 400 per character; ±40% is far outside chance.
		assert.InDelta(t, 400, n, 160, "character %q", c)
	}
}

var errRand = errors.New("test: entropy exhausted")

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errRand }

func TestNewToken_PropagatesEntropyFailure(t *testing.T) {
	_, _, err := newToken(failingReader{}, "sym_pat")
	require.ErrorIs(t, err, errRand)
	_, _, err = newToken(bytes.NewReader(make([]byte, randBatch)), "sym_pat")
	require.Error(t, err, "a reader that runs dry before the secret is complete")
}

func TestHashToken_IsLowercaseHexSHA256(t *testing.T) {
	h := hashToken("sym_pat_x")
	assert.Regexp(t, `^[0-9a-f]{64}$`, h)
	assert.NotEqual(t, h, hashToken("sym_pat_y"))
}

func FuzzParse(f *testing.F) {
	fs := testFormats(f)
	_, raw := mint(f, "sym_pat")
	f.Add(raw)
	f.Add("sym_pat_" + strings.Repeat("z", BodyLength))
	f.Add("sym_" + raw)
	f.Add(raw[:len(raw)-ChecksumLength] + "zzzzzz") // checksum spelling above 2^32
	f.Add("sym_rt_" + raw[len("sym_pat_"):])
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		pt, ok := fs.parse(in)
		if !ok {
			return
		}
		// Anything accepted is exactly one canonical token of a configured
		// prefix, with a checksum that recomputes.
		require.Equal(t, in, pt.raw)
		require.Len(t, in, len(pt.prefix)+1+BodyLength)
		require.True(t, strings.HasPrefix(in, pt.prefix+prefixSeparator))
		body := in[len(pt.prefix)+1:]
		require.True(t, isBase62(body))
		require.Equal(t, checksum(pt.prefix, body[:IDLength], body[IDLength:IDLength+SecretLength]), body[IDLength+SecretLength:])
		require.Equal(t, body[:IDLength], pt.id)
	})
}
