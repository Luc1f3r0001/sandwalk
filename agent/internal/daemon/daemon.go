// Package daemon is the root LaunchDaemon: it runs the real-time watcher, an
// initial baseline scan, a daily incremental sweep, rescan handling, and
// auto-update — all built around the SQLite manifest.
package daemon

import (
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"sandwalk/internal/config"
	"sandwalk/internal/inventory"
	"sandwalk/internal/localdb"
	"sandwalk/internal/lockfile"
	"sandwalk/internal/logrotate"
	"sandwalk/internal/manifest"
	"sandwalk/internal/patterns"
	"sandwalk/internal/scanner"
	"sandwalk/internal/types"
	"sandwalk/internal/uploader"
	"sandwalk/internal/watcher"
)

const (
	manifestPath  = "/var/db/sandwalk/manifest.sqlite"
	lastSweepPath = "/var/db/sandwalk/last_sweep" // wall-clock anchor for the daily sweep
	// Separate anchor: a sweep and an inventory run complete independently, so
	// one timestamp cannot schedule both.
	lastInventoryPath = "/var/db/sandwalk/last_inventory"
	pollInterval      = 10 * time.Second
	policyEvery       = 30 // poll ticks between policy fetches (30 × 10s = 5 min)
	updateEvery       = 30 // poll ticks between update checks  (30 × 10s = 5 min)
	dailyInterval     = 24 * time.Hour
)

// Daemon ties the components together.
type Daemon struct {
	cfg     *config.Config
	client  *uploader.Client
	store   *manifest.Store
	version string

	scanMu sync.Mutex // only one full/incremental scan at a time
}

// logPath is where launchd sends stdout/stderr (setup/com.sandwalk.daemon.plist).
const logPath = "/var/log/sandwalk/daemon.log"

func Run(version string) error {
	// Everything the daemon writes — the findings cache, manifest, upload queue,
	// id cache, update downloads — is root-only. They hold file paths and masked
	// previews of every user's secrets, and were world-readable (0644). SQLite
	// creates its files through the umask, so this covers them too.
	syscall.Umask(0o077)

	// Bounded log: daily (or 50 MB) rotation, gzip, 30 days kept. See logrotate.
	if err := logrotate.New(logPath).Start(); err != nil {
		log.Printf("log rotation unavailable: %v", err)
	}

	// Memory ceiling. Without one the Go runtime kept heap it no longer needed,
	// and on busy dev Macs the daemon reached 11 GB (mostly compressed) after a
	// few days. Above this soft limit the GC runs harder and returns memory to
	// macOS. It is not a hard cap: a genuinely larger working set still works.
	debug.SetMemoryLimit(512 << 20)

	// At most 2 cores, at low priority. A full scan's planning step needs ~1 GB
	// for a few minutes; above the soft memory limit the Go GC may take up to
	// half of GOMAXPROCS, so with the default (every core) the daemon pinned ~8
	// cores of an M4 Pro for 4 minutes (measured 2026-11-27, 1.4.46). Capping
	// GOMAXPROCS bounds the daemon's work and its GC together; nice 10 (which
	// Kingfisher and osquery inherit) makes macOS give the CPU to the user's
	// apps first. Scans take longer; they no longer compete with builds.
	runtime.GOMAXPROCS(2)
	if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10); err != nil {
		log.Printf("could not lower priority: %v", err)
	}

	cfg := config.Load()

	// Wait up to 30s for the console user to resolve. At daemon startup on a
	// freshly booted machine /dev/console may not have an owner yet, making
	// MachineID() return uuid5("hostname:unknown"). That UUID differs from the
	// real one once the user logs in, causing the machine to split into two DB
	// records and rescan requests to be delivered to the wrong machine ID.
	cfg.MachineID = uploader.MachineID()
	for i := 0; i < 6 && !uploader.MachineIDResolved(); i++ {
		log.Printf("machine identity not yet resolved — retrying in 5s (%d/6)", i+1)
		time.Sleep(5 * time.Second)
		cfg.MachineID = uploader.MachineID()
	}
	if !uploader.MachineIDResolved() {
		log.Printf("warning: machine identity unresolved after 30s, proceeding with transient ID")
	}

	client := uploader.New(cfg.ServerURL, cfg.DashboardURL, cfg.AgentKey)

	_ = os.MkdirAll("/var/db/sandwalk", 0o700)
	store, err := manifest.Open(manifestPath)
	if err != nil {
		return err
	}
	defer store.Close()

	d := &Daemon{cfg: cfg, client: client, store: store, version: version}

	// Apply policy before anything scans (race-free startup).
	if _, _, _, err := cfg.FetchPolicy(version); err != nil {
		log.Printf("policy fetch failed (using defaults): %v", err)
	} else {
		log.Printf("policy applied: version=%s", cfg.PolicyVersion())
	}

	// Register immediately so the dashboard reflects this agent version even
	// before the first findings upload.
	d.register()

	// Real-time watcher — restarts automatically on error with exponential backoff.
	go func() {
		backoff := 5 * time.Second
		for {
			w := watcher.New(cfg, client, version)
			if err := w.Start("/"); err != nil {
				log.Printf("watcher error: %v — restarting in %s", err, backoff)
				time.Sleep(backoff)
				if backoff < 5*time.Minute {
					backoff *= 2
				}
			} else {
				backoff = 5 * time.Second // clean exit: reset
			}
		}
	}()

	// Startup scan. Baseline only when it is actually warranted — first install,
	// changed detection ruleset, or too long since the last one. Otherwise an
	// incremental sweep. See startup.go for why: this used to run a full
	// baseline on every daemon start, so every upgrade re-scanned and
	// re-uploaded the whole fleet.
	go d.startupScan(patterns.RulesetVersion(cfg.DisabledPatterns()))

	// Software inventory — collects unconditionally, uploads only what changed.
	go d.runInventory()

	// Daily incremental sweep + re-validation.
	go d.dailyLoop()

	// Rescan + update polling.
	d.pollLoop()
	return nil
}

func (d *Daemon) scanRoots() []string {
	if os.Geteuid() == 0 {
		return []string{"/"}
	}
	home, _ := os.UserHomeDir()
	return []string{home}
}

// sweep performs an incremental scan: plan changed files, scan them, upload
// active findings, mark deleted-file findings fixed, and update the manifest.
// It returns true only if the scan actually RAN (false when another scan holds
// the lock) so callers like the rescan handler don't mark work "done" that never
// happened.
func (d *Daemon) sweep(scope string) bool {
	if !d.scanMu.TryLock() {
		log.Printf("scan already in progress — skipping %s", scope)
		return false
	}
	defer d.scanMu.Unlock()

	start := time.Now()
	roots := d.scanRoots()
	excludes := d.cfg.ExcludePaths()
	ruleset := patterns.RulesetVersion(d.cfg.DisabledPatterns())

	// forceGit: baseline/daily/full sweeps always re-scan git repos for commit
	// metadata even when no new commits were made. Standard (incremental) skips
	// unchanged repos to stay fast.
	forceGit := scope != "standard"

	// For full scans, run Plan() BEFORE clearing the manifest so we can detect
	// git repos that have disappeared since the last sweep. Clear() would wipe
	// the previous manifest entries needed for deletion detection.
	var preDeletedGitRepos []string
	if scope == "full" {
		_, _, _, preDeletedGitRepos, _ = d.store.Plan(roots, excludes, ruleset, false)
		if err := d.store.Clear(); err != nil {
			log.Printf("manifest clear error: %v", err)
		}
	}

	toScan, gitRepos, deleted, deletedGitRepos, err := d.store.Plan(roots, excludes, ruleset, forceGit)
	if err != nil {
		log.Printf("manifest plan error: %v", err)
		return false
	}
	log.Printf("%s sweep: %d changed file(s), %d git repo(s), %d deleted, %d git repos gone", scope, len(toScan), len(gitRepos), len(deleted), len(deletedGitRepos))

	// scanOK tracks whether the file scan succeeded. The manifest is only
	// advanced for files that were actually scanned — if Kingfisher errors,
	// those files stay dirty in the manifest so the next sweep retries them.
	scanOK := true
	if len(toScan) > 0 {
		findings, err := scanner.Run(toScan, d.cfg)
		if err != nil {
			log.Printf("scan error: %v", err)
			scanOK = false
		} else {
			d.uploadFindings(findings, scope)
		}
	}

	// Git history: scan repos whose commit history changed (auto-detected .git).
	if len(gitRepos) > 0 {
		findings, err := scanner.RunGit(gitRepos, d.cfg)
		if err != nil {
			log.Printf("git scan error: %v", err)
		} else {
			d.uploadFindings(findings, scope+":git")
		}
	}

	// Deleted files: their open findings can't be in the file anymore.
	if len(deleted) > 0 {
		d.handleDeleted(deleted)
		d.store.Forget(deleted)
	}

	// Merge pre-full-scan deleted git repos (captured before Clear()) with any
	// found during the incremental plan (should be empty after Clear but kept
	// for completeness).
	allDeletedGitRepos := append(preDeletedGitRepos, deletedGitRepos...)

	// Deleted git repos: reconcile all findings whose file_path was under the
	// repo root. We pass the repo root as the "deleted path" — Reconcile uses
	// a prefix match on the dashboard side to close all findings under it.
	if len(allDeletedGitRepos) > 0 {
		log.Printf("reconciling findings for %d gone git repo(s)", len(allDeletedGitRepos))
		d.handleDeleted(allDeletedGitRepos)
		// Remove the git: manifest entries so they don't accumulate.
		gitKeys := make([]string, len(allDeletedGitRepos))
		for i, r := range allDeletedGitRepos {
			gitKeys[i] = "git:" + r
		}
		d.store.Forget(gitKeys)
	}

	// Only advance the manifest if the file scan succeeded. If Kingfisher
	// errored, leave those files dirty so the next sweep re-scans them.
	if !scanOK {
		log.Printf("%s sweep: scan failed — manifest not advanced, files will retry next sweep", scope)
		return true
	}
	if err := d.store.Record(roots, excludes, ruleset); err != nil {
		log.Printf("manifest record error: %v", err)
	}
	// Truncate the WAL — Record() commits ~900K upserts in one transaction that
	// passive autocheckpoint can't reset, so the -wal file grows unbounded.
	if err := d.store.Checkpoint(); err != nil {
		log.Printf("manifest checkpoint error: %v", err)
	}
	// Anchor the daily-sweep clock: any completed sweep counts as coverage.
	d.markSwept()
	log.Printf("%s sweep complete in %s", scope, time.Since(start).Truncate(time.Second))

	return true
}

// lastSweepTime reads the persisted wall-clock time of the last completed sweep.
// A zero time (missing/invalid file) forces the daily loop to run one promptly.
func (d *Daemon) lastSweepTime() time.Time {
	b, err := os.ReadFile(lastSweepPath)
	if err != nil {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// markSwept persists the wall-clock time of a just-completed sweep so the daily
// schedule survives daemon restarts and laptop sleep (unlike a from-boot timer).
func (d *Daemon) markSwept() {
	if err := os.WriteFile(lastSweepPath, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600); err != nil {
		// A persistently unwritable anchor would make dailyLoop over-fire hourly
		// (harmless to coverage, wasteful) — surface it rather than swallow it.
		log.Printf("markSwept: could not persist last-sweep time: %v", err)
	}
}

func (d *Daemon) uploadFindings(findings []types.Finding, scope string) {
	upload, dropHashes := scanner.Split(findings)
	if len(upload) == 0 && len(dropHashes) == 0 {
		return
	}

	// Persist to local db before uploading — Reconcile and the CLI read from here.
	localdb.Get().UpsertFindings(findings)
	if len(dropHashes) > 0 {
		localdb.Get().MarkRotated(dropHashes)
	}

	machine := uploader.Machine(d.version)
	payload := types.ScanPayload{
		Machine:    machine,
		Scope:      scope,
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		DurationMs: 0,
		DropHashes: dropHashes,
		Findings:   upload,
	}
	if err := d.client.Upload(payload); err != nil {
		log.Printf("upload error: %v", err)
		return
	}
	log.Printf("%s: uploaded %d active, %d rotated", scope, len(upload), len(dropHashes))
}

// handleDeleted reconciles findings whose files were deleted. Rather than one
// HTTP upload per path (which blocks scanMu for minutes on large node_modules
// deletions), it collects all removed hashes from SQLite in a single pass and
// uploads them in batches of up to 500 hashes per request.
func (d *Daemon) handleDeleted(paths []string) {
	if len(paths) == 0 {
		return
	}
	machine := uploader.Machine(d.version)

	// Gather all removed hashes across every deleted path. SQLite queries are
	// microseconds each; the bottleneck was the HTTP round-trip per path.
	var allHashes []string
	for _, p := range paths {
		open := localdb.Get().OpenForFile(p)
		for _, f := range open {
			allHashes = append(allHashes, f.ValueHash)
		}
	}
	if len(allHashes) == 0 {
		return
	}

	localdb.Get().MarkRotated(allHashes)

	// Upload in batches to stay within the SQS 256KB message size limit.
	const batchSize = 500
	for i := 0; i < len(allHashes); i += batchSize {
		end := i + batchSize
		if end > len(allHashes) {
			end = len(allHashes)
		}
		payload := types.ScanPayload{
			Machine:             machine,
			Scope:               "reconcile",
			ScannedAt:           time.Now().UTC().Format(time.RFC3339),
			RemovedActiveHashes: allHashes[i:end],
			Findings:            []types.Finding{},
		}
		if err := d.client.Upload(payload); err != nil {
			log.Printf("handleDeleted: upload batch %d-%d failed: %v", i, end, err)
		}
	}
	log.Printf("handleDeleted: reconciled %d hash(es) across %d deleted path(s)", len(allHashes), len(paths))
}

// register uploads machine info (no findings) so the dashboard shows the current
// agent version and last-seen immediately on startup.
func (d *Daemon) register() {
	payload := types.ScanPayload{
		Machine:    uploader.Machine(d.version),
		Scope:      "register",
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		DropHashes: []string{},
		Findings:   []types.Finding{},
	}
	if err := d.client.Upload(payload); err != nil {
		log.Printf("register error: %v", err)
		return
	}
	log.Printf("registered machine as %s (v%s)", uploader.Machine(d.version).Username, d.version)
}

// dailyLoop guarantees at least one incremental sweep every 24h of WALL-CLOCK
// time. It checks hourly and compares against the persisted last-sweep timestamp
// (not a from-boot monotonic ticker), so the daily guarantee survives daemon
// restarts and laptop sleep — where a monotonic ticker would reset or freeze and
// never elapse. Any sweep (baseline/rescan/daily) refreshes the anchor, so this
// only fires when the machine has genuinely gone 24h without one.
func (d *Daemon) dailyLoop() {
	t := time.NewTicker(1 * time.Hour)
	defer t.Stop()
	for range t.C {
		if time.Since(d.lastSweepTime()) >= dailyInterval {
			d.sweep("daily")
		}
		// Inventory on its own schedule and its own anchor.
		//
		// Previously inventory ran ONLY at daemon startup (and on a manual
		// scope=inventory rescan) — this loop refreshed secrets and nothing
		// else. That was masked while every restart re-uploaded everything:
		// restarts were frequent enough to keep the data current. Once uploads
		// are gated, a machine that stays up for weeks would never re-report,
		// so software installed in a way no watcher covers would go missing
		// indefinitely. A separate anchor is required because a sweep and an
		// inventory run can succeed independently.
		if time.Since(d.lastInventoryTime()) >= dailyInterval {
			d.runInventory()
		}
	}
}

// lastInventoryTime reads the persisted time of the last completed inventory
// run. Zero (missing/invalid) makes the daily loop run one promptly.
func (d *Daemon) lastInventoryTime() time.Time {
	b, err := os.ReadFile(lastInventoryPath)
	if err != nil {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

func (d *Daemon) markInventoried() {
	if err := os.WriteFile(lastInventoryPath, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600); err != nil {
		log.Printf("markInventoried: could not persist last-inventory time: %v", err)
	}
}

// newScanID generates a random UUID v4 for inventory scan correlation.
func newScanID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// runInventory collects installed software from osquery, lock files, and manifests
// then uploads to the API Gateway. Called on daemon startup and via the daily loop.
func (d *Daemon) runInventory() {
	machine := uploader.Machine(d.version)
	scanID := newScanID()
	var completedSources []string

	// Per-source upload gating. Collection below is unconditional; the upload is
	// skipped when a source's contents are byte-identical to what was last
	// accepted. A skipped source is also left OUT of completedSources, so the
	// server-side reconcile never sees it and its rows are untouched rather than
	// reaped as missing. See startup.go.
	// Key-list protocol. Replaces the per-source content hash, which was
	// all-or-nothing: one `npm install` flipped the hash and re-uploaded all
	// ~1,500 npm rows. Here a single new package costs one row plus the id
	// list, and an unchanged source costs only the id list.
	//
	// completedSources is deliberately NOT appended to for key-list sources —
	// that list drives the OLD scan_id reconcile, and running both reapers over
	// the same source would have the scan_id sweep delete everything the key
	// list just affirmed.
	knownIDs := readUploadedIDs()
	newIDs := map[string][]string{}

	// Everything is accumulated FIRST and grouped by the item's own Source, then
	// sent once per source. Grouping per collector — which is what shipped in
	// 1.4.35 — was wrong twice over:
	//
	//  1. It sent key_source="osquery" / "manifest". No row has source='osquery',
	//     so the server's `WHERE source=%s` matched nothing and reaping was a
	//     silent no-op for ~75% of the inventory.
	//
	//  2. Two collectors emit the SAME source: CollectManifests produces
	//     npm_packages and go_module, exactly like CollectInstalledWithDepth and
	//     CollectGoModules. Sending a key list per collector would have had the
	//     manifest sweep reap every row the npm sweep had just affirmed. Merging
	//     before sending is what makes that impossible.
	var all []types.SoftwareItem
	reapable := map[string]bool{}

	// add merges a collector's output. `ok` says whether that collector fully
	// enumerated `sources`; once a source is marked unreapable it stays that
	// way, because a partial view from ANY contributor makes the merged view
	// partial too.
	add := func(items []types.SoftwareItem, sources []string, ok bool) {
		all = append(all, items...)
		for _, src := range sources {
			if prev, seen := reapable[src]; seen {
				reapable[src] = prev && ok
			} else {
				reapable[src] = ok
			}
		}
	}

	if osItems, osComplete, err := inventory.Collect(d.cfg.InventoryQueries()); err != nil {
		log.Printf("inventory: osquery collect failed: %v", err)
	} else {
		for src, ok := range osComplete {
			add(nil, []string{src}, ok)
		}
		all = append(all, osItems...)
	}

	if d.cfg.CollectInstalledNPM() {
		npmItems, err := lockfile.CollectInstalledWithDepth(d.cfg.MaxNodeModulesDepth())
		if err != nil {
			log.Printf("inventory: npm collect failed: %v", err)
			add(nil, lockfile.NPMSources, false)
		} else {
			add(npmItems, lockfile.NPMSources, true)
		}
	} else {
		// Disabled by policy — we are not looking, so we cannot claim it is gone.
		add(nil, lockfile.NPMSources, false)
	}

	if d.cfg.CollectGoModules() {
		goItems, err := lockfile.CollectGoModules()
		if err != nil {
			log.Printf("inventory: go modules collect failed: %v", err)
			add(nil, lockfile.GoSources, false)
		} else {
			add(goItems, lockfile.GoSources, true)
		}
	} else {
		add(nil, lockfile.GoSources, false)
	}

	if manifestItems, err := lockfile.CollectManifests(); err != nil {
		log.Printf("inventory: manifest collect failed: %v", err)
		add(nil, lockfile.ManifestSources, false)
	} else {
		add(manifestItems, lockfile.ManifestSources, true)
	}

	// Group by the REAL source value.
	bySource := map[string][]types.SoftwareItem{}
	for _, it := range all {
		src := strings.TrimSpace(it.Source)
		if src == "" {
			continue // never send key_source="" — it would reap WHERE source=''
		}
		bySource[src] = append(bySource[src], it)
	}
	// A source we fully enumerated and found EMPTY still needs a key list, or
	// "the user uninstalled every Chrome extension" could never be reaped.
	for src, ok := range reapable {
		if ok {
			if _, present := bySource[src]; !present {
				bySource[src] = nil
			}
		}
	}

	for source, items := range bySource {
		ids, changed := keylistPayload(d.cfg.MachineID, items, knownIDs[source])

		// Send a key list only when the view is provably complete AND fits.
		// API Gateway hands the body to SQS, which hard-caps at 256 KB; an
		// oversized body is rejected and the agent retries it forever. Dropping
		// the keys costs a reap cycle. Dropping the rows would lose data.
		withKeys := reapable[source] && len(ids)*approxKeyBytes <= maxKeyListBytes
		if reapable[source] && !withKeys {
			log.Printf("inventory: %s — %d keys exceeds %d B payload budget, uploading rows without key list",
				source, len(ids), maxKeyListBytes)
		}

		var err error
		if withKeys {
			err = d.client.UploadInventoryKeylist(source, ids, changed, machine, scanID)
		} else {
			err = d.client.UploadInventoryChangedOnly(changed, machine, scanID)
		}
		if err != nil {
			log.Printf("inventory: %s upload failed: %v", source, err)
			continue // do NOT record ids — resend the full row set next run
		}
		newIDs[source] = ids
		log.Printf("inventory: %s — %d item(s), %d changed, %d key(s), reapable=%v",
			source, len(items), len(changed), len(ids), withKeys)
	}

	if launchdItems, err := inventory.CollectLaunchd(); err != nil {
		log.Printf("inventory: launchd collect failed: %v", err)
	} else if len(launchdItems) > 0 {
		if err := d.client.UploadLaunchd(launchdItems, machine); err != nil {
			log.Printf("inventory: launchd upload failed: %v", err)
		}
	}

	// The key list reaps inline, per source, so no separate reconcile call is
	// needed. Only record ids for sources that actually succeeded — a source
	// whose upload failed must re-send its full row set next time rather than
	// assume the server already has it.
	if len(newIDs) > 0 {
		for k, v := range newIDs {
			knownIDs[k] = v
		}
		writeUploadedIDs(knownIDs)
		log.Printf("inventory: %d source(s) synced via key list", len(newIDs))
	} else {
		log.Printf("inventory: no source uploaded")
	}
	// Legacy path, kept for any source that still uses it.
	if len(completedSources) > 0 {
		if err := d.client.ReconcileInventory(machine, scanID, completedSources); err != nil {
			log.Printf("inventory: reconcile failed: %v", err)
		}
	}
	// Stamped even when nothing uploaded: the run happened and the fleet state
	// was checked, which is what the daily schedule is pacing.
	d.markInventoried()
}

// revalidateFiles scans a specific list of findings (from the revalidate endpoint)
// and reconciles each one: secret still there → validate + upload; secret gone →
// drop directly. This is triggered by the dashboard "Re-validate on device" button.
func (d *Daemon) revalidateFiles(files []FileRef) {
	if len(files) == 0 {
		return
	}
	log.Printf("revalidate: checking %d file(s)", len(files))
	machine := uploader.Machine(d.version)

	for _, ref := range files {
		filePath := ref.Path
		// Check if file still exists
		if _, err := os.Stat(filePath); err != nil {
			// File gone from disk.
			if ref.SourceType == "machine" && ref.ValueHash != "" {
				// Machine finding: file should exist on disk. It's deleted →
				// mark as removed_active (file gone, secret may still be live).
				// Use value_hash from the revalidate response directly — no local
				// db lookup needed (local db may already show it as rotated).
				payload := types.ScanPayload{
					Machine:             machine,
					Scope:               "revalidate",
					ScannedAt:           time.Now().UTC().Format(time.RFC3339),
					RemovedActiveHashes: []string{ref.ValueHash},
					Findings:            []types.Finding{},
				}
				if err := d.client.Upload(payload); err != nil {
					log.Printf("revalidate removed-active error %s: %v", filePath, err)
				} else {
					log.Printf("revalidate: marked removed-active (file deleted) %s", filePath)
				}
			} else {
				// Git finding: path is in history, not on disk by design.
				// Fall back to Reconcile (which uses local db).
				scanner.Reconcile(filePath, nil, d.client, machine)
			}
			continue
		}
		// File exists — scan it for the secret
		findings, err := scanner.Run([]string{filePath}, d.cfg)
		if err != nil {
			log.Printf("revalidate scan error %s: %v", filePath, err)
			continue
		}
		// Reconcile: secrets no longer present get removed_active
		scanner.Reconcile(filePath, findings, d.client, machine)
		// Upload any active findings
		if len(findings) > 0 {
			d.uploadFindings(findings, "revalidate")
		}
	}
	log.Printf("revalidate: done")
}
