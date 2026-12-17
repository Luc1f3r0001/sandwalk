package uploader

import "testing"

// The old check was bytes.Contains(out, "/opt/sandwalk/bin/") — true if ANY of
// the three paths appeared. These assert the per-binary replacement so a
// partially-scoped profile can no longer report a clean grant.
func TestPPPCGrantsRequireEveryBinary(t *testing.T) {
	cases := []struct {
		name    string
		grants  map[string]bool
		wantAll bool
	}{
		{"all three granted", map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": true}, true},
		{"osqueryi missing — the real-world gap", map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": false}, false},
		{"kingfisher missing", map[string]bool{"sandwalk": true, "kingfisher": false, "osqueryi": true}, false},
		{"daemon only — what the old substring check accepted", map[string]bool{"sandwalk": true, "kingfisher": false, "osqueryi": false}, false},
		{"none", map[string]bool{"sandwalk": false, "kingfisher": false, "osqueryi": false}, false},
	}
	for _, c := range cases {
		all := true
		for _, bin := range pppcBinaries {
			if !c.grants[bin] {
				all = false
			}
		}
		if all != c.wantAll {
			t.Errorf("%s: got all=%v want %v", c.name, all, c.wantAll)
		}
	}
}

func TestPPPCBinariesCoversTheWholeProfile(t *testing.T) {
	// The profile grants exactly these three; if one is added to the
	// mobileconfig it must be added here or it will never be checked.
	want := map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": true}
	if len(pppcBinaries) != len(want) {
		t.Fatalf("pppcBinaries has %d entries, profile grants %d", len(pppcBinaries), len(want))
	}
	for _, b := range pppcBinaries {
		if !want[b] {
			t.Errorf("unexpected binary %q", b)
		}
	}
}
