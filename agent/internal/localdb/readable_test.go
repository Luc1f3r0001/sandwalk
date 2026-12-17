package localdb

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Since 1.4.48 the local database is root-only. The CLI must tell a normal
// user to use sudo, instead of opening it, failing, and reporting 0 findings.
func TestReadableReportsPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "db.sqlite")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readable(p); err != nil {
		t.Fatalf("own 0600 file: %v, want nil", err)
	}
	os.Chmod(p, 0)
	defer os.Chmod(p, 0o600)
	if err := readable(p); !errors.Is(err, ErrNeedsRoot) {
		t.Fatalf("unreadable file: %v, want ErrNeedsRoot", err)
	}
	if err := readable(filepath.Join(dir, "missing.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v, want not-exist", err)
	}
}
