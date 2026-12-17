// Package watcher provides a real-time macOS FSEvents watcher. On each file
// create/modify it scans that single file with Kingfisher and uploads active
// findings immediately, then reconciles any secrets removed from the file.
package watcher

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsevents"
	"sandwalk/internal/config"
	"sandwalk/internal/localdb"
	"sandwalk/internal/lockfile"
	"sandwalk/internal/manifest"
	"sandwalk/internal/scanner"
	"sandwalk/internal/types"
	"sandwalk/internal/uploader"
)

// reconcileInterval is the minimum gap between reconcile calls for the same
// file path. Reconcile hits the dashboard over HTTP; high-frequency autosave
// writers (MySQL Workbench, Biome, editors) would otherwise spam it.
const reconcileInterval = 5 * time.Minute

// maxConcurrentScans caps the number of simultaneous Kingfisher subprocesses
// spawned by the watcher. Without this, a filesystem event burst (npm install,
// rsync, IDE refactor) spawns thousands of goroutines and exhausts file descriptors.
const maxConcurrentScans = 8

// maxMapSize triggers debounce/reconcile map eviction when either map grows beyond
// this many entries. Prevents slow unbounded growth on busy machines.
const maxMapSize = 5_000

// Watcher watches the filesystem and scans changed files in real time.
type Watcher struct {
	cfg          *config.Config
	client       *uploader.Client
	agentVersion string

	// scanSem is per-Watcher so each restart gets a clean semaphore. A
	// package-level semaphore leaks slots when in-flight goroutines from a
	// crashed watcher outlive the restart, eventually filling all slots and
	// silently dropping every FSEvents event.
	scanSem chan struct{}
	// pkgQ runs scoped package-signal handlers (two at a time, queued,
	// coalesced per path); collect throttles the whole-home re-collects. Both
	// were unbounded goroutines before 1.4.45.
	pkgQ    *pkgQueue
	collect *throttle

	mu            sync.Mutex
	debounce      map[string]time.Time
	lastReconcile map[string]time.Time // per-path reconcile debounce
}

func New(cfg *config.Config, client *uploader.Client, agentVersion string) *Watcher {
	w := &Watcher{
		cfg:           cfg,
		client:        client,
		agentVersion:  agentVersion,
		scanSem:       make(chan struct{}, maxConcurrentScans),
		collect:       newThrottle(fullCollectInterval),
		debounce:      map[string]time.Time{},
		lastReconcile: map[string]time.Time{},
	}
	w.pkgQ = newPkgQueue(2, maxPendingPkgSignals, w.handlePackageInstall)
	return w
}

// Start begins watching root and blocks until the stream ends.
func (w *Watcher) Start(root string) error {
	dev, err := fsevents.DeviceForPath(root)
	if err != nil {
		dev = 0
	}
	es := &fsevents.EventStream{
		Paths:   []string{root},
		Latency: 500 * time.Millisecond,
		Device:  dev,
		Flags:   fsevents.FileEvents | fsevents.WatchRoot,
	}
	if err := es.Start(); err != nil {
		return err
	}
	log.Printf("FSEvents watcher started on %s", root)
	for msg := range es.Events {
		for _, ev := range msg {
			w.handle(ev)
		}
	}
	return nil
}

func (w *Watcher) handle(ev fsevents.Event) {
	created := ev.Flags&fsevents.ItemCreated != 0
	modified := ev.Flags&fsevents.ItemModified != 0
	renamed := ev.Flags&fsevents.ItemRenamed != 0
	isFile := ev.Flags&fsevents.ItemIsFile != 0
	if !isFile || !(created || modified || renamed) {
		return
	}
	path := "/" + ev.Path // fsevents reports device-relative paths without leading slash
	if ev.Path[0] == '/' {
		path = ev.Path
	}
	if !manifest.Watchable(path, w.cfg.ExcludePaths()) {
		return
	}

	// Debounce: collapse rapid repeated events on the same file.
	now := time.Now()
	w.mu.Lock()
	w.trimMaps(now)
	if last, ok := w.debounce[path]; ok && now.Sub(last) < 3*time.Second {
		w.mu.Unlock()
		return
	}
	w.debounce[path] = now
	w.mu.Unlock()

	// Package manager signal files trigger real-time inventory upload.
	if manifest.PackageManagerSignal(path) {
		if throwawayPath(path) {
			return
		}
		// Whole-home re-collects: at most one per kind per interval, merged.
		if kind := fullCollectKind(filepath.Base(path)); kind != "" {
			w.collect.Do(kind, func() { w.handlePackageInstall(path) })
			return
		}
		// Scoped signals (one project's node_modules, one pip/brew/cargo
		// receipt, one editor extension): queued, at most two at a time,
		// duplicates for a waiting path merged. Nothing is dropped unless
		// more than maxPendingPkgSignals distinct paths are waiting.
		w.pkgQ.Push(path)
		return
	}

	// Drop the event if the concurrency limit is already reached — the daily
	// sweep will catch any file not scanned in real-time.
	select {
	case w.scanSem <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-w.scanSem }()
		w.scanFile(path)
	}()
}

// trimMaps evicts stale entries from the debounce and lastReconcile maps when
// they grow too large. Called under w.mu. Without eviction the maps grow
// indefinitely on machines that touch many unique paths over their lifetime.
func (w *Watcher) trimMaps(now time.Time) {
	if len(w.debounce) <= maxMapSize {
		return
	}
	// Debounce entries older than 10s are past the debounce window — safe to drop.
	cutoff := now.Add(-10 * time.Second)
	for p, t := range w.debounce {
		if t.Before(cutoff) {
			delete(w.debounce, p)
		}
	}
	// Reconcile entries older than reconcileInterval are already consumed.
	rCutoff := now.Add(-reconcileInterval)
	for p, t := range w.lastReconcile {
		if t.Before(rCutoff) {
			delete(w.lastReconcile, p)
		}
	}
}

func (w *Watcher) scanFile(path string) {
	findings, err := scanner.Run([]string{path}, w.cfg)
	if err != nil {
		return
	}
	machine := uploader.Machine(w.agentVersion)

	// Reconcile secrets that used to be in this file but are gone now.
	// Rate-limited per path: the dashboard query is expensive and high-frequency
	// writers (autosave, tmp files) would hammer it on every event otherwise.
	now := time.Now()
	w.mu.Lock()
	lastR := w.lastReconcile[path]
	doReconcile := now.Sub(lastR) >= reconcileInterval
	if doReconcile {
		w.lastReconcile[path] = now
	}
	w.mu.Unlock()
	if doReconcile {
		scanner.Reconcile(path, findings, w.client, machine)
	}

	upload, dropHashes := scanner.Split(findings)
	if len(upload) == 0 && len(dropHashes) == 0 {
		return
	}
	payload := types.ScanPayload{
		Machine:    machine,
		Scope:      "realtime",
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		DropHashes: dropHashes,
		Findings:   upload,
	}
	payload.Machine.MachineID = machine.MachineID
	if err := w.client.Upload(payload); err != nil {
		log.Printf("watcher upload error: %v", err)
		return
	}
	// Only update local db after a confirmed successful upload.
	localdb.Get().UpsertFindings(findings)
	if len(dropHashes) > 0 {
		localdb.Get().MarkRotated(dropHashes)
	}
	log.Printf("watcher: %s → %d finding(s)", path, len(upload))
}

// handlePackageInstall detects which package manager triggered the signal file
// and uploads the newly installed packages to the inventory endpoint.
func (w *Watcher) handlePackageInstall(path string) {
	machine := uploader.Machine(w.agentVersion)
	base := filepath.Base(path)
	dir := filepath.Dir(path)
	var items []types.SoftwareItem
	source := ""

	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json" ||
		base == ".package-lock.json" ||
		base == "yarn.lock" || base == "pnpm-lock.yaml" ||
		base == "bun.lock" || base == "bun.lockb":
		if !w.cfg.WatcherNPMEnabled() {
			return
		}
		items = lockfile.CollectNodeModulesFromDir(dir)
		source = "npm_packages"

	case base == "RECORD" && strings.Contains(dir, ".dist-info"):
		if !w.cfg.WatcherPipEnabled() {
			return
		}
		name, version, src := parsePipDistInfo(dir)
		if name != "" {
			items = []types.SoftwareItem{{Name: name, Version: version, Source: src, InstalledPath: dir}}
		}
		source = src

	case base == "INSTALL_RECEIPT.json" &&
		(strings.HasPrefix(dir, "/opt/homebrew/Cellar/") ||
			strings.HasPrefix(dir, "/opt/homebrew/Caskroom/")):
		if !w.cfg.WatcherBrewEnabled() {
			return
		}
		items = parseBrewReceipt(path)
		source = "homebrew_formula"

	case base == "go.sum" || base == "go.mod":
		if !w.cfg.WatcherGoEnabled() {
			return
		}
		goItems, err := lockfile.CollectGoModules()
		if err == nil {
			items = goItems
		}
		source = "go_module"

	case base == "Package.resolved" ||
		strings.HasSuffix(base, ".skill-lock.json") || base == "skills-lock.json" ||
		base == "Gemfile.lock" || base == "composer.lock" ||
		base == "Podfile.lock" || base == "pubspec.lock" || base == "flake.lock":
		// All manifest-style lockfiles: trigger a full manifest re-collect.
		// Each of these is the last file written by its package manager,
		// so seeing it means the install completed.
		manifestItems, err := lockfile.CollectManifests()
		if err == nil {
			items = manifestItems
		}
		source = "manifest"

	case base == ".crates.toml" && strings.Contains(dir, ".cargo"):
		// cargo install / cargo uninstall rewrites ~/.cargo/.crates.toml.
		// Parse the [v1] section directly — only globally installed crates appear here.
		items = parseDotCratesToml(path)
		source = "cargo_crate"

	case base == "package.json":
		// VS Code / Cursor / Windsurf extension installed or updated.
		// The package.json is the canonical extension manifest; publisher + name
		// gives the full extension ID, version is always present.
		item := parseEditorExtensionPkg(path, dir)
		if item != nil {
			items = []types.SoftwareItem{*item}
		}
		source = "editor_extension"
	}

	if len(items) == 0 {
		return
	}
	if err := w.client.UploadInventory(items, machine, ""); err != nil {
		log.Printf("watcher inventory error %s: %v", path, err)
		return
	}
	log.Printf("watcher: %s → %d inventory item(s) (%s)", path, len(items), source)
}

func parsePipDistInfo(distInfoDir string) (name, version, source string) {
	base := strings.TrimSuffix(filepath.Base(distInfoDir), ".dist-info")
	if i := strings.LastIndex(base, "-"); i > 0 {
		name = strings.ReplaceAll(base[:i], "_", "-")
		version = base[i+1:]
	} else {
		name = base
	}
	source = "pip"
	installerPath := filepath.Join(distInfoDir, "INSTALLER")
	if data, err := os.ReadFile(installerPath); err == nil {
		switch strings.TrimSpace(string(data)) {
		case "uv":
			source = "python_uv"
		case "pipx":
			source = "python_pipx"
		case "poetry":
			source = "python_poetry"
		}
	}
	return
}

func parseBrewReceipt(receiptPath string) []types.SoftwareItem {
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		return nil
	}
	// Formula receipt:  /opt/homebrew/Cellar/<name>/<version>/INSTALL_RECEIPT.json
	//   → version = directory name above the receipt
	//   → name    = directory two levels above
	// Cask receipt:    /opt/homebrew/Caskroom/<name>/.metadata/INSTALL_RECEIPT.json
	//   → version is in the JSON at source.version (directory above is ".metadata", not a version)
	//   → name    = directory two levels above (.metadata's parent = cask name)
	isCask := strings.Contains(receiptPath, "/Caskroom/")

	var receipt struct {
		InstalledOnRequest bool `json:"installed_on_request"`
		Source             struct {
			Version string `json:"version"`
		} `json:"source"`
	}
	json.Unmarshal(data, &receipt)

	name := filepath.Base(filepath.Dir(filepath.Dir(receiptPath)))
	var version, source string
	if isCask {
		version = receipt.Source.Version
		source = "homebrew_cask"
	} else {
		version = filepath.Base(filepath.Dir(receiptPath))
		if receipt.InstalledOnRequest {
			source = "homebrew_formula"
		} else {
			source = "homebrew_dependency"
		}
	}
	return []types.SoftwareItem{{Name: name, Version: version, Source: source,
		InstalledPath: filepath.Dir(receiptPath)}}
}

// parseDotCratesToml parses ~/.cargo/.crates.toml to get globally installed crates.
// Format:
//
//	[v1]
//	"serde 1.0.0 (registry+...)" = ["serde"]
//	"ripgrep 14.1.0 (registry+...)" = ["rg"]
func parseDotCratesToml(path string) []types.SoftwareItem {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var items []types.SoftwareItem
	inV1 := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "[v1]" {
			inV1 = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inV1 = false
			continue
		}
		if !inV1 || !strings.HasPrefix(line, `"`) {
			continue
		}
		// Key is: "name version (source)" — extract name and version
		key := strings.SplitN(line, "=", 2)[0]
		key = strings.Trim(strings.TrimSpace(key), `"`)
		parts := strings.SplitN(key, " ", 3)
		if len(parts) < 2 {
			continue
		}
		items = append(items, types.SoftwareItem{
			Name:          parts[0],
			Version:       parts[1],
			Source:        "cargo_crate",
			InstalledPath: filepath.Dir(path),
		})
	}
	return items
}

// parseEditorExtensionPkg parses a VS Code / Cursor / Windsurf extension's
// package.json. Only matches depth-1 files (directly inside the extension
// directory, not inside bundled node_modules).
func parseEditorExtensionPkg(pkgPath, dir string) *types.SoftwareItem {
	// Determine the source type from the extension directory path
	source := ""
	for _, p := range []struct{ needle, src string }{
		{"/.vscode/extensions/", "vscode_ext_vscode"},
		{"/.cursor/extensions/", "vscode_ext_cursor"},
		{"/.windsurf/extensions/", "vscode_ext_windsurf"},
		{"/.vscodium/extensions/", "vscode_ext_vscodium"},
		{"/.vscode-server/extensions/", "vscode_ext_server"},
	} {
		if strings.Contains(dir, p.needle) {
			source = p.src
			break
		}
	}
	if source == "" {
		return nil
	}

	data, err := os.ReadFile(pkgPath)
	if err != nil {
		return nil
	}
	var pkg struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Publisher   string `json:"publisher"`
		DisplayName string `json:"displayName"`
	}
	if json.Unmarshal(data, &pkg) != nil || pkg.Name == "" {
		return nil
	}
	fullName := pkg.Name
	if pkg.Publisher != "" {
		fullName = pkg.Publisher + "." + pkg.Name
	}
	return &types.SoftwareItem{
		Name:          fullName,
		Version:       pkg.Version,
		Source:        source,
		InstalledPath: dir,
	}
}
