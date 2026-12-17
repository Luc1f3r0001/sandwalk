package daemon

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func pkgServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

// A symlink planted at the download's temp path must not be written through:
// that is how a local user would aim root's write at a file of their choosing.
func TestDownloadRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "Sandwalk.pkg")
	if err := os.Symlink(victim, dest+".part"); err != nil {
		t.Fatal(err)
	}
	if _, err := download(pkgServer(t, "ATTACKER").URL, dest); err == nil {
		t.Fatal("download wrote through a planted symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "original" {
		t.Fatalf("symlink target modified: %q", b)
	}
}

// A file someone else created at the temp path must not be reused (O_EXCL).
func TestDownloadRefusesExistingFile(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "Sandwalk.pkg")
	if err := os.WriteFile(dest+".part", []byte("planted"), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := download(pkgServer(t, "payload").URL, dest); err == nil {
		t.Fatal("download reused a pre-existing .part file")
	}
}

func TestDownloadWritesPrivateFile(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "Sandwalk.pkg")
	n, err := download(pkgServer(t, "payload").URL, dest)
	if err != nil || n != 7 {
		t.Fatalf("download = %d, %v", n, err)
	}
	fi, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pkg mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestNewUpdateDirIsPrivateAndFresh(t *testing.T) {
	old := updateRoot
	updateRoot = filepath.Join(t.TempDir(), "update")
	t.Cleanup(func() { updateRoot = old })
	a, err := newUpdateDir()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newUpdateDir()
	if a == b {
		t.Fatal("update dirs are reused")
	}
	for _, p := range []string{updateRoot, a} {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v, want 0700", p, fi.Mode().Perm())
		}
	}
}

func TestNewUpdateDirRejectsSymlinkRoot(t *testing.T) {
	old := updateRoot
	base := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "update")); err != nil {
		t.Fatal(err)
	}
	updateRoot = filepath.Join(base, "update")
	t.Cleanup(func() { updateRoot = old })
	if _, err := newUpdateDir(); err == nil {
		t.Fatal("accepted a symlink as the update root")
	}
}
