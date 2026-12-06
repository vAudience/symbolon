// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewUserCode_UsesOnlyTheAlphabetWithoutBias(t *testing.T) {
	// Bytes at or above 240 would bias the draw towards the first letters;
	// they are skipped, so a stream of 255s followed by zeros yields B…B.
	r := bytes.NewReader(append(bytes.Repeat([]byte{255}, randBatch), make([]byte, randBatch)...))
	code, err := newUserCode(r)
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("B", UserCodeLength), code)

	_, err = newUserCode(failingReader{})
	require.ErrorIs(t, err, errRand)

	counts := map[rune]int{}
	for range 2000 {
		c, err := newUserCode(rand.Reader)
		require.NoError(t, err)
		for _, ch := range c {
			counts[ch]++
		}
	}
	require.Len(t, counts, len(userCodeAlphabet), "every letter appears, and nothing else")
	for ch, n := range counts {
		assert.InDelta(t, 2000*UserCodeLength/len(userCodeAlphabet), n, 200, "letter %q", ch)
	}
}

func TestNormaliseUserCode(t *testing.T) {
	ok := map[string]string{
		"BCDF-GHJK":     "BCDFGHJK",
		"bcdfghjk":      "BCDFGHJK",
		" bcdf - ghjk ": "BCDFGHJK",
	}
	for in, want := range ok {
		got, valid := NormaliseUserCode(in)
		assert.True(t, valid, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", "BCDF-GHJ", "BCDF-GHJKL", "BCDF-GHJA" /* vowel */, "BCDF-GHJ1", "BCDF_GHJK", "BCDF‐GHJK",
		"ＢCDF-GHJK" /* fullwidth */, strings.Repeat(" ", 40) + "BCDFGHJK",
	} {
		_, valid := NormaliseUserCode(in)
		assert.False(t, valid, "%q", in)
	}
}

func TestHashUserCode_IsDomainSeparated(t *testing.T) {
	assert.NotEqual(t, hashToken("BCDFGHJK"), hashUserCode("BCDFGHJK"),
		"a user code hash never equals a token hash of the same text")
	assert.Len(t, hashUserCode("BCDFGHJK"), 64)
}

// FuzzUserCode: whatever a person types, normalisation never panics, and
// anything it accepts is one canonical code that survives formatting.
func FuzzUserCode(f *testing.F) {
	f.Add("BCDF-GHJK")
	f.Add("bcdf ghjk")
	f.Add("")
	f.Add("----------------------------------")
	f.Add("BCDFGHJKA")
	f.Add("\xff\xfe")
	f.Fuzz(func(t *testing.T, in string) {
		code, ok := NormaliseUserCode(in)
		if !ok {
			require.Empty(t, code)
			return
		}
		require.Len(t, code, UserCodeLength)
		for i := 0; i < len(code); i++ {
			require.True(t, strings.IndexByte(userCodeAlphabet, code[i]) >= 0)
		}
		again, ok := NormaliseUserCode(formatUserCode(code))
		require.True(t, ok)
		require.Equal(t, code, again)
		lower, ok := NormaliseUserCode(strings.ToLower(in))
		require.True(t, ok, "case never matters")
		require.Equal(t, code, lower)
	})
}
