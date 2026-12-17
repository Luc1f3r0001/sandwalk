package uploader

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression test for the duplicate-machine bug.
//
// humanUnderUsers used to return the alphabetically-first directory under
// /Users. On a laptop carrying a leftover home directory that sorted early,
// every pre-login boot resolved to that stranger's name, and because MachineID
// is uuid5(hostname + ":" + user) that minted a second machine record. It
// produced duplicate records in production.
func TestHumanUnderUsersRefusesToGuessWhenAmbiguous(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"dave", "Shared", "Deleted Users", ".localized", "eve"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := humanUnderUsersIn(dir)
	if got != "" {
		t.Fatalf("two human home dirs present; got %q, want \"\" (must not guess)", got)
	}
}

func TestHumanUnderUsersAcceptsSingleCandidate(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"Shared", "Deleted Users", ".localized", "realowner"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := humanUnderUsersIn(dir); got != "realowner" {
		t.Fatalf("got %q, want realowner", got)
	}
}
