package daemon

import (
	"crypto/md5"
	"encoding/hex"
	"testing"

	"sandwalk/internal/types"
)

// swID MUST match the consumer Lambda byte for byte:
//
//	md5("<machine_id>|<name>|<version>|<source>|<installed_path>")
//
// If it drifts, the agent's key list will not match the server's ids and the
// reconcile will reap live packages. This pins the formula.
func TestSwIDMatchesServerFormula(t *testing.T) {
	mid := "00000000-0000-4000-8000-000000000005"
	it := types.SoftwareItem{
		Name: "chalk", Version: "5.6.2", Source: "npm_packages",
		InstalledPath: "/Users/x/node_modules/chalk",
	}
	want := md5.Sum([]byte(mid + "|chalk|5.6.2|npm_packages|/Users/x/node_modules/chalk"))
	if got := swID(mid, it); got != hex.EncodeToString(want[:]) {
		t.Fatalf("swID = %s, want %s", got, hex.EncodeToString(want[:]))
	}
}

// The server trims each field; the agent must trim identically or ids diverge.
func TestSwIDTrimsLikeServer(t *testing.T) {
	mid := "m"
	a := swID(mid, types.SoftwareItem{Name: "chalk", Version: "5.6.2", Source: "npm_packages", InstalledPath: "/p"})
	b := swID(mid, types.SoftwareItem{Name: "  chalk ", Version: " 5.6.2", Source: "npm_packages ", InstalledPath: " /p "})
	if a != b {
		t.Fatal("untrimmed fields produced a different id than trimmed ones")
	}
}

func TestKeylistOnlySendsUnknownRows(t *testing.T) {
	mid := "m"
	items := []types.SoftwareItem{
		{Name: "a", Version: "1", Source: "npm_packages", InstalledPath: "/1"},
		{Name: "b", Version: "1", Source: "npm_packages", InstalledPath: "/2"},
		{Name: "c", Version: "1", Source: "npm_packages", InstalledPath: "/3"},
	}
	known := []string{swID(mid, items[0]), swID(mid, items[1])}

	ids, changed := keylistPayload(mid, items, known)
	if len(ids) != 3 {
		t.Fatalf("key list has %d ids, want 3 — the server reaps anything absent", len(ids))
	}
	if len(changed) != 1 || changed[0].Name != "c" {
		t.Fatalf("changed = %v, want only 'c'", changed)
	}
}

// A version bump changes the id, so it must be resent as a new row.
func TestKeylistDetectsVersionChange(t *testing.T) {
	mid := "m"
	old := types.SoftwareItem{Name: "a", Version: "1", Source: "npm_packages", InstalledPath: "/1"}
	new_ := types.SoftwareItem{Name: "a", Version: "2", Source: "npm_packages", InstalledPath: "/1"}
	_, changed := keylistPayload(mid, []types.SoftwareItem{new_}, []string{swID(mid, old)})
	if len(changed) != 1 {
		t.Fatal("a version bump must be resent")
	}
}

// Nothing changed: no rows, but the full key list still goes so the server can
// reap. Sending an empty key list would delete every package for that source.
func TestKeylistSendsKeysEvenWhenNothingChanged(t *testing.T) {
	mid := "m"
	items := []types.SoftwareItem{{Name: "a", Version: "1", Source: "npm_packages", InstalledPath: "/1"}}
	ids, changed := keylistPayload(mid, items, []string{swID(mid, items[0])})
	if len(changed) != 0 {
		t.Fatal("nothing changed, so no rows should be sent")
	}
	if len(ids) != 1 {
		t.Fatal("the key list must still be sent in full")
	}
}

func TestKeylistDedupesIdenticalItems(t *testing.T) {
	mid := "m"
	it := types.SoftwareItem{Name: "a", Version: "1", Source: "npm_packages", InstalledPath: "/1"}
	ids, _ := keylistPayload(mid, []types.SoftwareItem{it, it, it}, nil)
	if len(ids) != 1 {
		t.Fatalf("got %d ids for 3 identical items, want 1", len(ids))
	}
}
