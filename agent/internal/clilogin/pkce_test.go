package clilogin

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// The server computes the challenge independently in Python. If the two
// transforms ever diverge, every login fails with "verifier does not match" and
// the cause is invisible from either side alone — so pin the exact encoding.
func TestChallengeOfMatchesRFC7636S256(t *testing.T) {
	// Known vector: verifier of 32 0x01 bytes, base64url-no-pad.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = 1
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])

	if got := challengeOf(verifier); got != want {
		t.Fatalf("challengeOf mismatch\n got %q\nwant %q", got, want)
	}
	if strings.ContainsAny(want, "+/=") {
		t.Error("challenge must be base64URL without padding: it travels in a query string")
	}
}

func TestNewVerifierIsRandomAndUrlSafe(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		v, err := newVerifier()
		if err != nil {
			t.Fatalf("newVerifier: %v", err)
		}
		if seen[v] {
			t.Fatal("newVerifier returned a duplicate — entropy source is broken")
		}
		seen[v] = true
		if len(v) < 40 {
			t.Fatalf("verifier too short (%d chars); needs >=256 bits of entropy", len(v))
		}
		if strings.ContainsAny(v, "+/=") {
			t.Errorf("verifier must be URL-safe and unpadded, got %q", v)
		}
	}
}

// The verifier must never be derivable from the challenge — that is the whole
// point of sending only the challenge to the browser.
func TestChallengeIsNotReversible(t *testing.T) {
	v, _ := newVerifier()
	c := challengeOf(v)
	if c == v {
		t.Fatal("challenge equals verifier — a code lifted from the URL would be usable")
	}
}
