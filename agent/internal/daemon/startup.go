package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"sort"
	"time"

	"sandwalk/internal/types"
)

// Startup scan gating.
//
// The daemon used to run a full baseline sweep and a full inventory upload on
// EVERY start — every package upgrade, every reboot, every launchd restart. The
// comment at the call site said "manifest is empty on first install", but
// nothing checked that. The cost was not the local scan; it was the upload: a
// full inventory is thousands of rows per machine, so a fleet-wide version bump meant
// hundreds of thousands of row upserts against a small RDS instance, all at once.
//
// Three gates now decide, and the state behind them lives in /var/db/sandwalk,
// which the installer does not delete — so it survives upgrades.
//
//  1. First install      — manifest empty        → baseline (nothing else to go on)
//  2. Detection changed  — ruleset hash differs  → baseline (we look for new things)
//  3. Too long since     — older than the floor  → baseline (drift insurance)
//
// Anything else — notably a pure bug-fix release, a reboot, or a crash-restart
// — gets a normal incremental sweep instead, which the manifest already makes
// cheap.
// var, not const: tests point these at a temp dir.
var (
	baselineStatePath = "/var/db/sandwalk/baseline_state.json"
	inventoryHashPath = "/var/db/sandwalk/inventory_hashes.json"
)

// Re-baseline at least this often even if nothing else changed, so a machine
// cannot drift indefinitely on a stale manifest.
const baselineMaxAge = 7 * 24 * time.Hour

type baselineState struct {
	Ruleset  string `json:"ruleset"`
	LastUnix int64  `json:"last_unix"`
	Version  string `json:"version"`
}

func readBaselineState() baselineState {
	var st baselineState
	b, err := os.ReadFile(baselineStatePath)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	return st
}

func writeBaselineState(st baselineState) {
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := os.WriteFile(baselineStatePath, b, 0o644); err != nil {
		// Surfaced rather than swallowed: an unwritable state file silently
		// reverts us to baselining on every start, which is the behaviour this
		// whole mechanism exists to stop.
		log.Printf("baseline state: could not persist: %v", err)
	}
}

// startupScan decides what the daemon does on boot, and returns the scope it ran.
func (d *Daemon) startupScan(ruleset string) string {
	st := readBaselineState()

	empty, err := d.store.IsEmpty()
	if err != nil {
		// Can't read the manifest — assume the worst and do a full baseline.
		log.Printf("baseline gate: manifest check failed (%v) — running baseline", err)
		empty = true
	}

	var reason string
	switch {
	case empty:
		reason = "first install (manifest empty)"
	case st.Ruleset == "":
		// First start after upgrading to a build that has this gate. The `empty`
		// case above already caught genuine first installs, so reaching here
		// means the manifest is POPULATED — and a populated manifest is the
		// artifact a baseline produces. The work has already been done by the
		// previous version; only the record of it is missing.
		//
		// So seed the state and skip the scan. Without this, the very rollout
		// that ships this gate would trigger a fleet-wide baseline plus a full
		// inventory upload on every machine at once — precisely the event the
		// gate exists to prevent.
		//
		// The trade: we assume the ruleset did not change in the upgrade that
		// introduces seeding, because there is no stored value to compare
		// against. If it did, the daily sweep re-scans git in full within 24h
		// (forceGit is set for any scope != "standard") and the 7-day floor
		// forces a baseline regardless. Detection changes land a day late at
		// worst, never never.
		log.Printf("startup: seeding baseline state from existing manifest (ruleset %s) — no re-scan needed", ruleset)
		writeBaselineState(baselineState{Ruleset: ruleset, LastUnix: time.Now().Unix(), Version: d.version})
		d.sweep("standard")
		return "standard"
	case st.Ruleset != ruleset:
		reason = "detection ruleset changed (" + st.Ruleset + " -> " + ruleset + ")"
	case st.LastUnix == 0 || time.Since(time.Unix(st.LastUnix, 0)) > baselineMaxAge:
		reason = "last baseline older than " + baselineMaxAge.String()
	}

	if reason == "" {
		log.Printf("startup: skipping baseline (ruleset %s unchanged, last baseline %s ago) — incremental sweep instead",
			ruleset, time.Since(time.Unix(st.LastUnix, 0)).Truncate(time.Minute))
		d.sweep("standard")
		return "standard"
	}

	log.Printf("startup: running baseline — %s", reason)
	if d.sweep("baseline") {
		writeBaselineState(baselineState{Ruleset: ruleset, LastUnix: time.Now().Unix(), Version: d.version})
	}
	return "baseline"
}

// ── Inventory upload gating ─────────────────────────────────────────────────
//
// Collection stays unconditional — it is local and cheap. What is gated is the
// UPLOAD, per source, on a content hash of the collected items.
//
// This is safe against the reconcile logic because the consumer only marks rows
// removed for sources named in `completed_sources`. A source we skip is also
// omitted from that list, so its existing rows are left exactly as they are
// rather than being reaped as missing.

func inventoryHash(items []types.SoftwareItem) string {
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.Name+"\x00"+it.Version+"\x00"+it.Source+"\x00"+it.InstalledPath)
	}
	sort.Strings(keys) // collection order is not stable; content is what matters
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func readInventoryHashes() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(inventoryHashPath)
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

func writeInventoryHashes(m map[string]string) {
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	if err := os.WriteFile(inventoryHashPath, b, 0o644); err != nil {
		log.Printf("inventory hashes: could not persist: %v", err)
	}
}
