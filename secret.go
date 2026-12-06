// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"fmt"
	"log/slog"
)

// redacted is what every formatting path prints instead of a token.
const redacted = "[REDACTED]"

// Secret is a plaintext token, returned exactly once by Issue and Rotate.
// It never prints itself: String, GoString, Format, LogValue, MarshalJSON
// and MarshalText all redact, so a token cannot reach a log or a JSON body
// by accident. Reveal is the only way to read it; call it where the token
// is shown to its owner, and nowhere else.
type Secret struct {
	value string
}

// Reveal returns the plaintext token.
func (s Secret) Reveal() string { return s.value }

// IsZero reports whether the secret is empty.
func (s Secret) IsZero() bool { return s.value == "" }

// String implements fmt.Stringer.
func (Secret) String() string { return redacted }

// GoString implements fmt.GoStringer (%#v).
func (Secret) GoString() string { return redacted }

// Format implements fmt.Formatter, so every verb redacts (%v, %+v, %s, %q,
// %x, …).
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON implements json.Marshaler.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText implements encoding.TextMarshaler (and so YAML, XML, map keys).
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
