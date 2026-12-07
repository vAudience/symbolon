// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// FuzzPKCE: the verifier and challenge checks never panic, a challenge is
// valid only as 43 base64url characters, and a verifier matches exactly the
// challenge computed from it.
func FuzzPKCE(f *testing.F) {
	f.Add("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
	f.Add("", "")
	f.Add(strings.Repeat("~", 128), strings.Repeat("A", 43))
	f.Add(strings.Repeat("a", 129), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=")
	f.Fuzz(func(t *testing.T, verifier, challenge string) {
		if validChallenge(challenge) && len(challenge) != codeChallengeLen {
			t.Fatalf("challenge of length %d accepted", len(challenge))
		}
		if validVerifier(verifier) {
			if len(verifier) < minVerifierLen || len(verifier) > maxVerifierLen || !isUnreserved(verifier) {
				t.Fatal("verifier outside RFC 7636 accepted")
			}
			sum := sha256.Sum256([]byte(verifier))
			own := base64.RawURLEncoding.EncodeToString(sum[:])
			if !validChallenge(own) || !pkceMatches(own, verifier) {
				t.Fatal("a verifier does not match its own challenge")
			}
			if challenge != own && pkceMatches(challenge, verifier) {
				t.Fatal("a verifier matched a foreign challenge")
			}
		}
		_ = validRedirectURI(verifier)
	})
}
