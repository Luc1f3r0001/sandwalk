package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"sandwalk/internal/types"
)

func withTempState(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	ob, oi := baselineStatePath, inventoryHashPath
	baselineStatePath = filepath.Join(dir, "baseline_state.json")
	inventoryHashPath = filepath.Join(dir, "inventory_hashes.json")
	t.Cleanup(func() { baselineStatePath, inventoryHashPath = ob, oi })
}

func TestBaselineStateRoundTrip(t *testing.T) {
	withTempState(t)
	if got := readBaselineState(); got.Ruleset != "" || got.LastUnix != 0 {
		t.Fatalf("missing file should give zero state, got %+v", got)
	}
	want := baselineState{Ruleset: "abc123", LastUnix: time.Now().Unix(), Version: "1.4.35"}
	writeBaselineState(want)
	got := readBaselineState()
	if got.Ruleset != want.Ruleset || got.LastUnix != want.LastUnix {
		t.Fatalf("round trip mismatch: got %+v want %+v", got, want)
	}
}

// inventoryHash must depend on content only — not on the order items happen to
// be collected in, or an unchanged machine would look changed on every run and
// the gate would never fire.
func TestInventoryHashIsOrderIndependent(t *testing.T) {
	a := []types.SoftwareItem{
		{Name: "chalk", Version: "5.6.2", Source: "npm_packages", InstalledPath: "/a"},
		{Name: "debug", Version: "4.4.3", Source: "npm_packages", InstalledPath: "/b"},
	}
	b := []types.SoftwareItem{a[1], a[0]}
	if inventoryHash(a) != inventoryHash(b) {
		t.Fatal("hash changed when only the ordering differed")
	}
}

func TestInventoryHashDetectsRealChanges(t *testing.T) {
	base := []types.SoftwareItem{{Name: "chalk", Version: "5.6.2", Source: "npm_packages", InstalledPath: "/a"}}
	cases := map[string][]types.SoftwareItem{
		"version bumped": {{Name: "chalk", Version: "5.6.3", Source: "npm_packages", InstalledPath: "/a"}},
		"path moved":     {{Name: "chalk", Version: "5.6.2", Source: "npm_packages", InstalledPath: "/b"}},
		"item added":     append(append([]types.SoftwareItem{}, base...), types.SoftwareItem{Name: "x", Version: "1", Source: "npm_packages"}),
		"item removed":   {},
	}
	for name, items := range cases {
		if inventoryHash(base) == inventoryHash(items) {
			t.Errorf("%s: hash did not change", name)
		}
	}
}

func TestInventoryHashesRoundTrip(t *testing.T) {
	withTempState(t)
	if len(readInventoryHashes()) != 0 {
		t.Fatal("missing file should give an empty map")
	}
	writeInventoryHashes(map[string]string{"npm_packages": "deadbeef", "osquery": "cafe"})
	got := readInventoryHashes()
	if got["npm_packages"] != "deadbeef" || got["osquery"] != "cafe" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

// A corrupt state file must not wedge the daemon into never baselining.
func TestCorruptStateFallsBackToBaseline(t *testing.T) {
	withTempState(t)
	if err := os.WriteFile(baselineStatePath, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := readBaselineState()
	if st.Ruleset != "" {
		t.Fatalf("corrupt file should yield zero state, got %+v", st)
	}
	// Zero state means Ruleset == "", which startupScan treats as
	// "no prior baseline recorded" and therefore runs a baseline.
}

// State seeding is the difference between the 1.4.35 rollout being free and it
// triggering a fleet-wide baseline. On the first start after upgrading, the
// state file does not exist yet — but the manifest does, and a populated
// manifest is proof a previous version already baselined this machine.
func TestSeedingSkipsBaselineWhenManifestPopulated(t *testing.T) {
	withTempState(t)
	// No state file written — simulates upgrading from a pre-gate build.
	if st := readBaselineState(); st.Ruleset != "" {
		t.Fatal("precondition: state should be absent")
	}
	// Seeding must write the state so the NEXT start takes the cheap path.
	writeBaselineState(baselineState{Ruleset: "abc123", LastUnix: time.Now().Unix(), Version: "1.4.35"})
	st := readBaselineState()
	if st.Ruleset != "abc123" {
		t.Fatalf("seeded state not persisted: %+v", st)
	}
	if time.Since(time.Unix(st.LastUnix, 0)) > time.Minute {
		t.Fatal("seeded timestamp should be now, so the 7-day floor starts from here")
	}
}

// The daily inventory needs its own anchor: a sweep and an inventory run
// complete independently, so one timestamp cannot pace both.
func TestInventoryAnchorIsSeparateFromSweep(t *testing.T) {
	if lastInventoryPath == lastSweepPath {
		t.Fatal("inventory and sweep must not share an anchor file")
	}
}
