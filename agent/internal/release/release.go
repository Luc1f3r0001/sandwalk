// Package release verifies that an agent package was signed by the Sandwalk
// release key before the daemon hands it to /usr/sbin/installer as root.
//
// Why this exists: self-update used to install whatever pkg the config
// endpoint pointed at. Anyone able to write the release bucket, or change the
// config Lambda, therefore had root on every Mac in the fleet. The trust now
// lives in this public key, compiled into the binary, and in a private key
// held only on the release machine — nothing in AWS can produce a signature.
//
// The signature is ECDSA P-256 over SHA-256 of the pkg, ASN.1 DER encoded:
// exactly what `openssl dgst -sha256 -sign` writes. P-256 rather than Ed25519
// because the MDM install command verifies the same signature with the
// stock macOS /usr/bin/openssl (LibreSSL 3.3.6), which has no Ed25519.
//
// Rotating the key: ship a release, signed with the CURRENT key, whose
// release-pub.pem is the new key. Never fetch a key from the network.
package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"crypto/x509"
)

//go:embed release-pub.pem
var releasePubPEM []byte

// PublicKeyPEM is the embedded release public key, for diagnostics.
func PublicKeyPEM() []byte { return releasePubPEM }

var pubKey = mustParse(releasePubPEM)

func mustParse(b []byte) *ecdsa.PublicKey {
	k, err := parsePub(b)
	if err != nil {
		// A binary without a valid key must not build into something that
		// silently accepts or rejects everything; fail at start-up.
		panic("release: embedded public key invalid: " + err.Error())
	}
	return k
}

func parsePub(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("no PUBLIC KEY block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return ek, nil
}

// ErrNoSignature is returned when no signature accompanies a package.
var ErrNoSignature = errors.New("no release signature")

// Verify reports whether sig is a valid release signature over the file at
// path. It hashes the file as it is on disk at the time of the call; the
// caller must not let anything else write the file between Verify and install.
func Verify(path string, sig []byte) error {
	return verifyWith(pubKey, path, sig)
}

func verifyWith(pub *ecdsa.PublicKey, path string, sig []byte) error {
	if len(sig) == 0 {
		return ErrNoSignature
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash %s: %w", path, err)
	}
	if !ecdsa.VerifyASN1(pub, h.Sum(nil), sig) {
		return errors.New("release signature invalid")
	}
	return nil
}
