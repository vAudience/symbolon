// SPDX-License-Identifier: Apache-2.0

package symbolon

// ForgeToken builds a well-formed token (valid checksum) from chosen parts,
// so the external tests can present a wrong secret for a real id.
func ForgeToken(prefix, id, secret string) string {
	return prefix + prefixSeparator + id + secret + checksum(prefix, id, secret)
}
