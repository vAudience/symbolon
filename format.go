// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Kind is what a token is for. A service configures a Format (prefix) per
// kind it issues, so a scanner and a human can tell them apart and a route
// can refuse the wrong kind (a refresh token is never a bearer token).
type Kind string

// Kinds. v0.1 issues any configured kind; agent, access, refresh and device
// are reserved for the device flow and the OAuth authorization server.
const (
	KindPAT     Kind = "pat"
	KindAgent   Kind = "agent"
	KindAccess  Kind = "access"
	KindRefresh Kind = "refresh"
	KindDevice  Kind = "device"
	// KindAuthCode is an OAuth authorization code (IssueAuthCode). Like a
	// device code it is never stored as a token and never verifies.
	KindAuthCode Kind = "code"
)

var knownKinds = map[Kind]bool{KindPAT: true, KindAgent: true, KindAccess: true, KindRefresh: true, KindDevice: true, KindAuthCode: true}

// Format is the visible shape of one kind of token: <prefix>_<body>.
type Format struct {
	// Prefix identifies the service and kind, e.g. "askur_pat". 2-24
	// characters of lowercase letters, digits and single underscores,
	// starting with a letter.
	Prefix string
}

// Token layout. The body is fixed-width base62, so parsing is unambiguous
// even though a prefix may contain "_". docs/tokens.md is the spec.
const (
	IDLength       = 12
	SecretLength   = 32
	ChecksumLength = 6
	BodyLength     = IDLength + SecretLength + ChecksumLength
	PrefixMinLen   = 2
	PrefixMaxLen   = 24
	// MaxTokenLength bounds a token string; anything longer is refused
	// before any other work.
	MaxTokenLength = PrefixMaxLen + len(prefixSeparator) + BodyLength

	prefixSeparator = "_"
	base62Alphabet  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base62Radix     = uint64(len(base62Alphabet))
	// rejectAbove is the largest multiple of 62 that fits in a byte: random
	// bytes at or above it are discarded, so every character is equally
	// likely (no modulo bias).
	rejectAbove = 248
	// randBatch is how many random bytes are read per refill.
	randBatch = 64
	// HashAlgSHA256 is the only hash algorithm in v0.1 (stored as hash_alg).
	HashAlgSHA256 = 1
)

var prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

func validPrefix(p string) bool {
	return len(p) >= PrefixMinLen && len(p) <= PrefixMaxLen && prefixPattern.MatchString(p)
}

// parsedToken is a token that passed the offline checks. It holds no
// secret beyond what the caller already presented.
type parsedToken struct {
	kind   Kind
	prefix string
	id     string
	raw    string
}

// formatSet is the configured formats, longest prefix first, so a prefix
// that extends another can never be mistaken for it.
type formatSet []kindFormat

type kindFormat struct {
	kind   Kind
	prefix string
}

func newFormatSet(kinds map[Kind]Format) (formatSet, error) {
	if len(kinds) == 0 {
		return nil, invalidConfig(cfgKinds)
	}
	var fs formatSet
	for k, f := range kinds {
		if !knownKinds[k] {
			return nil, invalidConfig(cfgKinds)
		}
		if !validPrefix(f.Prefix) {
			return nil, invalidConfig(cfgKindsPrefix)
		}
		fs = append(fs, kindFormat{kind: k, prefix: f.Prefix})
	}
	sort.Slice(fs, func(i, j int) bool {
		if len(fs[i].prefix) != len(fs[j].prefix) {
			return len(fs[i].prefix) > len(fs[j].prefix)
		}
		return fs[i].prefix < fs[j].prefix
	})
	// No prefix may begin another prefix plus the separator: "askur" and
	// "askur_pat" would make "askur_pat_…" readable as both.
	for i := range fs {
		for j := range fs {
			if i != j && (fs[i].prefix == fs[j].prefix || strings.HasPrefix(fs[i].prefix, fs[j].prefix+prefixSeparator)) {
				return nil, invalidConfig(cfgKindsPrefix)
			}
		}
	}
	return fs, nil
}

func (fs formatSet) prefixOf(k Kind) (string, bool) {
	for _, f := range fs {
		if f.kind == k {
			return f.prefix, true
		}
	}
	return "", false
}

// parse runs every offline check: length, a configured prefix, base62 body,
// checksum. Nothing here touches storage, so junk and typos cost nothing.
func (fs formatSet) parse(raw string) (parsedToken, bool) {
	if len(raw) > MaxTokenLength {
		return parsedToken{}, false
	}
	for _, f := range fs {
		head := f.prefix + prefixSeparator
		if !strings.HasPrefix(raw, head) {
			continue
		}
		body := raw[len(head):]
		if len(body) != BodyLength || !isBase62(body) {
			return parsedToken{}, false
		}
		id, secret, sum := body[:IDLength], body[IDLength:IDLength+SecretLength], body[IDLength+SecretLength:]
		// Compare the canonical spelling, never a decoded number: a
		// checksum has exactly one valid spelling.
		if checksum(f.prefix, id, secret) != sum {
			return parsedToken{}, false
		}
		return parsedToken{kind: f.kind, prefix: f.prefix, id: id, raw: raw}, true
	}
	return parsedToken{}, false
}

func isBase62(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// checksum is the fixed-width base62 CRC32 (IEEE) of prefix_id+secret.
func checksum(prefix, id, secret string) string {
	return base62Fixed(uint64(crc32.ChecksumIEEE([]byte(prefix+prefixSeparator+id+secret))), ChecksumLength)
}

// base62Fixed encodes v in exactly width base62 digits, zero-padded. 62^6
// exceeds 2^32, so a CRC32 always fits in ChecksumLength digits.
func base62Fixed(v uint64, width int) string {
	out := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		out[i] = base62Alphabet[v%base62Radix]
		v /= base62Radix
	}
	return string(out)
}

// randomBase62 reads n uniformly distributed base62 characters from r by
// rejection sampling.
func randomBase62(r io.Reader, n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, randBatch)
	for len(out) < n {
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= rejectAbove {
				continue
			}
			out = append(out, base62Alphabet[uint64(b)%base62Radix])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}

// newToken mints a token of the given prefix: a fresh id and secret and
// their checksum.
func newToken(r io.Reader, prefix string) (id, raw string, err error) {
	id, err = randomBase62(r, IDLength)
	if err != nil {
		return "", "", err
	}
	secret, err := randomBase62(r, SecretLength)
	if err != nil {
		return "", "", err
	}
	return id, prefix + prefixSeparator + id + secret + checksum(prefix, id, secret), nil
}

// hashToken is the stored form of a token: lowercase hex SHA-256 of the
// full canonical string. At ~190 bits of secret entropy a fast hash is
// enough; see ADR-002.
func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// TokenRegexp returns the regular expression a secret scanner uses to find
// tokens of the given prefix (docs/tokens.md).
func TokenRegexp(prefix string) string {
	return `\b` + regexp.QuoteMeta(prefix) + prefixSeparator + `[0-9A-Za-z]{` + strconv.Itoa(BodyLength) + `}\b`
}
