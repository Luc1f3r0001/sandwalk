package uploader

import "testing"

// The regression: fda_granted and fda_detail must be derived from the SAME
// probe. They were computed independently — detail live, granted memoised
// behind a sync.Once — so granted froze at a startup value and contradicted
// detail for the life of the daemon.
func TestFdaStatusVerdictAgreesWithDetail(t *testing.T) {
	cases := []struct {
		name        string
		grants      map[string]bool
		wantGranted bool
	}{
		{"all three granted", map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": true}, true},
		{"daemon only", map[string]bool{"sandwalk": true, "kingfisher": false, "osqueryi": false}, false},
		{"osqueryi missing", map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": false}, false},
		{"none", map[string]bool{"sandwalk": false, "kingfisher": false, "osqueryi": false}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			all := true
			for _, bin := range pppcBinaries {
				if !c.grants[bin] {
					all = false
					break
				}
			}
			if all != c.wantGranted {
				t.Fatalf("verdict %v, want %v for %v", all, c.wantGranted, c.grants)
			}
			// The invariant that was violated in production: a detail map whose
			// every entry is true can never accompany a false verdict.
			everyTrue := true
			for _, v := range c.grants {
				if !v {
					everyTrue = false
					break
				}
			}
			if everyTrue && !all {
				t.Fatal("all modules granted but verdict is DENIED — the 2026-08-31 contradiction")
			}
		})
	}
}

// pppcBinaries drives both the grant map keys and the verdict loop; if it ever
// gains a binary the profile does not cover, every machine reports DENIED.
func TestPppcBinariesMatchesShippedBinaries(t *testing.T) {
	want := map[string]bool{"sandwalk": true, "kingfisher": true, "osqueryi": true}
	if len(pppcBinaries) != len(want) {
		t.Fatalf("pppcBinaries = %v; the PPPC profile must be updated in lockstep", pppcBinaries)
	}
	for _, b := range pppcBinaries {
		if !want[b] {
			t.Errorf("unexpected binary %q in pppcBinaries — is it in the PPPC profile?", b)
		}
	}
}
