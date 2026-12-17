package kingfisher

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRealBinaryExitCodes runs the installed, pinned Kingfisher (skipped when it
// is not present) and checks that scanChunk treats a clean scan and a scan with
// findings as success (with the scanChunk arguments, including --jobs 2), and a
// missing target as failure.
func TestRealBinaryExitCodes(t *testing.T) {
	if _, err := os.Stat(Bin); err != nil {
		t.Skip("kingfisher not installed at " + Bin)
	}
	dir := t.TempDir()
	clean := filepath.Join(dir, "clean.txt")
	os.WriteFile(clean, []byte("nothing secret here\n"), 0o600)
	withKey := filepath.Join(dir, "key.txt")
	os.WriteFile(withKey, []byte("token = \"ghp_0123456789abcdefghijABCDEFGHIJ012345\"\n"), 0o600)

	opts := Options{Confidence: "low", MaxFileMB: 2}
	if _, err := scanChunk([]string{clean}, opts); err != nil {
		t.Fatalf("clean scan reported failure: %v", err)
	}
	if _, err := scanChunk([]string{withKey}, opts); err != nil {
		t.Fatalf("scan with a candidate secret reported failure: %v", err)
	}
	if _, err := scanChunk([]string{filepath.Join(dir, "does-not-exist")}, opts); err == nil {
		t.Fatal("scan of a missing path reported success")
	}
}
