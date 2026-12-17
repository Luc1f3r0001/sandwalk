package release

import (
	"os"
	"path/filepath"
	"testing"
)

// Fixtures in testdata/ were produced with the stock macOS /usr/bin/openssl
// (LibreSSL), the same tool build.sh and the MDM install command use,
// so these tests pin Go and shell verification to the same bytes.
//
//	openssl ecparam -name prime256v1 -genkey -noout -out test.pem
//	openssl ec -in test.pem -pubout -out testdata/test-pub.pem
//	openssl dgst -sha256 -sign test.pem -out testdata/pkg.sig testdata/pkg.bin
//	(pkg.other.sig: same, with an unrelated key)

func testKey(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/test-pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyGenuine(t *testing.T) {
	pub, err := parsePub(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWith(pub, "testdata/pkg.bin", read(t, "testdata/pkg.sig")); err != nil {
		t.Fatalf("genuine signature rejected: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	pub, _ := parsePub(testKey(t))
	tampered := filepath.Join(t.TempDir(), "pkg.bin")
	b := read(t, "testdata/pkg.bin")
	b[0] ^= 0x01
	if err := os.WriteFile(tampered, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sig := read(t, "testdata/pkg.sig")

	cases := []struct {
		name string
		path string
		sig  []byte
	}{
		{"one byte changed", tampered, sig},
		{"signed by another key", "testdata/pkg.bin", read(t, "testdata/pkg.other.sig")},
		{"empty signature", "testdata/pkg.bin", nil},
		{"garbage signature", "testdata/pkg.bin", []byte("not a signature")},
		{"truncated signature", "testdata/pkg.bin", sig[:len(sig)-3]},
		{"missing file", filepath.Join(t.TempDir(), "absent.pkg"), sig},
	}
	for _, c := range cases {
		if err := verifyWith(pub, c.path, c.sig); err == nil {
			t.Errorf("%s: accepted, want rejection", c.name)
		}
	}
}

func TestEmbeddedKeyParses(t *testing.T) {
	if _, err := parsePub(releasePubPEM); err != nil {
		t.Fatalf("embedded release key: %v", err)
	}
	if string(releasePubPEM) == string(testKey(t)) {
		t.Fatal("embedded release key must not be the test key")
	}
}

func TestParsePubRejectsNonP256(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("junk"), []byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n")} {
		if _, err := parsePub(b); err == nil {
			t.Errorf("parsePub(%q) accepted", b)
		}
	}
}
