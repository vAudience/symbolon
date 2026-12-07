// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Request limits.
const (
	MaxNameRunes     = 100
	MaxMetadataBytes = 4096
	MaxClientIDLen   = 255
	MaxResourceLen   = 2048
	MaxActorLen      = 128
	maxSubjectType   = 32
)

// Field names in RequestError and ConfigError.
const (
	fieldKind        = "Kind"
	fieldOrgID       = "OrgID"
	fieldSubjectType = "SubjectType"
	fieldSubjectID   = "SubjectID"
	fieldCreatedBy   = "CreatedBy"
	fieldName        = "Name"
	fieldScopes      = "Scopes"
	fieldExpiresAt   = "ExpiresAt"
	fieldClientID    = "ClientID"
	fieldResource    = "Resource"
	fieldMetadata    = "Metadata"
	fieldReason      = "Reason"
	fieldActor       = "Actor"
	fieldLimit       = "Limit"
	fieldCursor      = "Cursor"
	fieldKinds       = "Kinds"
)

var (
	uuidV4Pattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	nanoIDPattern      = regexp.MustCompile(`^[a-z]{2,10}_[A-Za-z0-9_-]{8,64}$`)
	subjectTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,` + strconv.Itoa(maxSubjectType-1) + `}$`)
)

// DefaultValidateOwner accepts the identifiers a multi-tenant service
// usually has: a canonical lowercase UUID v4, or a prefixed NanoID
// (usr_V1StGXR8_Z5jdHi6B). Hosts with stricter rules (UUID only, a reserved
// system org) pass their own Config.ValidateOwner.
func DefaultValidateOwner(id string) bool {
	return uuidV4Pattern.MatchString(id) || nanoIDPattern.MatchString(id)
}

// validText: valid UTF-8, rune count in range, and no control or format
// characters (bidi overrides, zero-width), which would make a token name
// read differently from what it is.
func validText(s string, minRunes, maxRunes int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < minRunes || n > maxRunes {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validMetadata(m json.RawMessage) bool {
	if len(m) == 0 {
		return true
	}
	if len(m) > MaxMetadataBytes || !json.Valid(m) {
		return false
	}
	// json.Unmarshal of null into a map succeeds with a nil map, so the
	// object is required explicitly.
	if trimmed := bytes.TrimSpace(m); len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	// json.Valid accepts invalid UTF-8 inside strings, and PostgreSQL
	// refuses it in a TEXT column: the insert would fail and read as a store
	// outage. (A raw NUL is never valid JSON, so json.Valid refused it.)
	if !utf8.Valid(m) {
		return false
	}
	var obj map[string]json.RawMessage
	return json.Unmarshal(m, &obj) == nil
}

func validResource(r string) bool {
	if r == "" {
		return true
	}
	if len(r) > MaxResourceLen || !validText(r, 1, MaxResourceLen) || strings.ContainsAny(r, " #") {
		return false
	}
	u, err := url.Parse(r)
	// RFC 8707: an absolute URI without a fragment.
	return err == nil && u.IsAbs() && u.Fragment == ""
}

// normaliseIP returns the canonical text of an IP address, or "" when s is
// not one. Hosts pass whatever their proxy logic produced; nothing else is
// stored.
func normaliseIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// ipv6SourceBits is the IPv6 prefix one source spans: a single host or
// site usually holds a whole /64, so a cap per /128 would cap nothing.
const ipv6SourceBits = 64

// requestSource is the bucket a normalised address counts against: the
// IPv4 address itself, the IPv6 /64, or "" for no address (one shared
// bucket, so a host that fails to resolve addresses is capped, not
// unlimited).
func requestSource(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, ipv6SourceBits).Masked().String()
}
