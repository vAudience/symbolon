// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecret_RedactsEverywhere(t *testing.T) {
	const tok = "sym_pat_supersecretvalue"
	s := Secret{value: tok}
	type wrapper struct {
		S   Secret
		Ptr *Secret
	}
	w := wrapper{S: s, Ptr: &s}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10s"} {
		assert.NotContains(t, fmt.Sprintf(verb, s), tok, verb)
		assert.NotContains(t, fmt.Sprintf(verb, w), tok, "nested "+verb)
	}
	assert.NotContains(t, fmt.Sprint(s, &s), tok)

	js, err := json.Marshal(w)
	require.NoError(t, err)
	assert.NotContains(t, string(js), tok)
	xs, err := xml.Marshal(w)
	require.NoError(t, err)
	assert.NotContains(t, string(xs), tok)
	mk, err := json.Marshal(map[Secret]int{s: 1})
	require.NoError(t, err)
	assert.NotContains(t, string(mk), tok)

	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("issued", "secret", s, "nested", w)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("issued", "secret", s)
	assert.NotContains(t, buf.String(), tok)

	assert.Equal(t, tok, s.Reveal())
	assert.False(t, s.IsZero())
	assert.True(t, Secret{}.IsZero())
}
