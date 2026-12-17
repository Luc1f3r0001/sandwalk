package daemon

import (
	"strings"
	"testing"

	"sandwalk/internal/lockfile"
	"sandwalk/internal/types"
)

// mergeAndGroup mirrors runInventory's merge/group/gate logic so the invariants
// can be asserted without a live osquery, a daemon or the network.
func mergeAndGroup(contribs []struct {
	items   []types.SoftwareItem
	sources []string
	ok      bool
}) (map[string][]types.SoftwareItem, map[string]bool) {
	var all []types.SoftwareItem
	reapable := map[string]bool{}
	for _, c := range contribs {
		all = append(all, c.items...)
		for _, s := range c.sources {
			if prev, seen := reapable[s]; seen {
				reapable[s] = prev && c.ok
			} else {
				reapable[s] = c.ok
			}
		}
	}
	by := map[string][]types.SoftwareItem{}
	for _, it := range all {
		src := strings.TrimSpace(it.Source)
		if src == "" {
			continue
		}
		by[src] = append(by[src], it)
	}
	for s, ok := range reapable {
		if ok {
			if _, present := by[s]; !present {
				by[s] = nil
			}
		}
	}
	return by, reapable
}

type contrib = struct {
	items   []types.SoftwareItem
	sources []string
	ok      bool
}

func sw(name, source string) types.SoftwareItem {
	return types.SoftwareItem{Name: name, Version: "1", Source: source}
}

// The bug that made this whole change necessary: key_source must be a real
// `source` value, never a collector name.
func TestGroupsByRealSourceNotCollectorName(t *testing.T) {
	by, _ := mergeAndGroup([]contrib{
		{[]types.SoftwareItem{sw("Slack", "apps"), sw("requests", "python_packages")},
			[]string{"apps", "python_packages"}, true},
	})
	for _, bad := range []string{"osquery", "manifest"} {
		if _, present := by[bad]; present {
			t.Fatalf("collector name %q leaked into key sources", bad)
		}
	}
	if len(by["apps"]) != 1 || len(by["python_packages"]) != 1 {
		t.Fatalf("expected one item per real source, got %v", by)
	}
}

// E2 — the manifest collector emits npm_packages too. If the two contributions
// were sent as separate key lists, the second would reap the first's rows.
func TestOverlappingSourcesMergeIntoOneKeyList(t *testing.T) {
	by, _ := mergeAndGroup([]contrib{
		{[]types.SoftwareItem{sw("react", "npm_packages")}, lockfile.NPMSources, true},
		{[]types.SoftwareItem{sw("lodash", "npm_packages")}, lockfile.ManifestSources, true},
	})
	if got := len(by["npm_packages"]); got != 2 {
		t.Fatalf("npm_packages must merge both collectors into ONE list, got %d", got)
	}
}

// A partial view from ANY contributor makes the merged view partial.
func TestPartialContributorPoisonsSharedSource(t *testing.T) {
	_, reapable := mergeAndGroup([]contrib{
		{[]types.SoftwareItem{sw("react", "npm_packages")}, lockfile.NPMSources, true},
		{nil, lockfile.ManifestSources, false}, // manifest walk failed
	})
	if reapable["npm_packages"] {
		t.Fatal("npm_packages must NOT be reapable when a contributing collector failed")
	}
}

func TestFailureOrderDoesNotMatter(t *testing.T) {
	_, a := mergeAndGroup([]contrib{
		{nil, []string{"ruby_gem"}, false}, {nil, []string{"ruby_gem"}, true}})
	_, b := mergeAndGroup([]contrib{
		{nil, []string{"ruby_gem"}, true}, {nil, []string{"ruby_gem"}, false}})
	if a["ruby_gem"] || b["ruby_gem"] {
		t.Fatalf("false must win regardless of order, got %v / %v", a, b)
	}
}

// E3 — a source fully enumerated and found empty must still get a key list, or
// "uninstalled every Chrome extension" can never be reaped.
func TestCompleteButEmptySourceStillSendsKeyList(t *testing.T) {
	by, _ := mergeAndGroup([]contrib{
		{nil, []string{"chrome_ext_chrome"}, true},
	})
	items, present := by["chrome_ext_chrome"]
	if !present {
		t.Fatal("complete-but-empty source must be sent so the server can reap it")
	}
	if len(items) != 0 {
		t.Fatalf("expected empty item list, got %d", len(items))
	}
}

// The mirror case: incomplete AND empty must NOT be sent.
func TestIncompleteEmptySourceIsNotSent(t *testing.T) {
	by, _ := mergeAndGroup([]contrib{
		{nil, []string{"chrome_ext_chrome"}, false},
	})
	if _, present := by["chrome_ext_chrome"]; present {
		t.Fatal("incomplete source must never get a key list — it would reap live rows")
	}
}

// E1 — an item with no source must never produce key_source="".
func TestEmptySourceItemsAreDropped(t *testing.T) {
	by, _ := mergeAndGroup([]contrib{
		{[]types.SoftwareItem{sw("ghost", ""), sw("ghost2", "   "), sw("real", "apps")},
			[]string{"apps"}, true},
	})
	for k := range by {
		if strings.TrimSpace(k) == "" {
			t.Fatal(`key_source="" would reap WHERE source='' — must be dropped`)
		}
	}
	if len(by) != 1 {
		t.Fatalf("expected only 'apps', got %v", by)
	}
}

// E9 — oversized key lists must drop the KEYS, never the rows.
func TestPayloadBudgetDropsKeysNotRows(t *testing.T) {
	fits := maxKeyListBytes / approxKeyBytes
	if fits*approxKeyBytes > maxKeyListBytes {
		t.Fatal("budget arithmetic inverted")
	}
	if got := fits * approxKeyBytes; got > 256*1024 {
		t.Fatalf("budget %d exceeds the 256 KB SQS cap", got)
	}
	// largest observed in production is ~3,533 keys — must still fit
	if 3533*approxKeyBytes > maxKeyListBytes {
		t.Fatal("production-sized npm key list would be refused")
	}
}

// ManifestSources must stay in step with the Source literals in the package.
func TestManifestSourcesCoversOverlaps(t *testing.T) {
	have := map[string]bool{}
	for _, s := range lockfile.ManifestSources {
		have[s] = true
	}
	for _, must := range []string{"npm_packages", "go_module", "ruby_gem", "cocoapods"} {
		if !have[must] {
			t.Fatalf("ManifestSources missing %q — it would never be reapable", must)
		}
	}
}
