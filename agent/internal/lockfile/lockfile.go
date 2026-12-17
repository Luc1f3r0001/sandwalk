// Package lockfile collects installed software by parsing lock files and
// package manifests directly from the filesystem — covering ecosystems that
// have no osquery table (pnpm, yarn, bun, go modules, ruby, composer, MCP).
package lockfile

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"sandwalk/internal/types"
)

const maxDepth = 8 // don't recurse deeper than this into project trees

// skipDirs are directories we never descend into during the lockfile walk.
var skipDirs = map[string]bool{
	".git": true, ".svn": true, "vendor": true,
	"dist": true, "build": true, "target": true,
	".next": true, ".nuxt": true, ".cache": true,
	"__pycache__": true, ".mypy_cache": true,
	".gradle": true, ".m2": true, ".pub-cache": true,
	".cocoapods": true, "Pods": true,
	"sandwalk": true,
}

// lockfileNames maps filenames we handle to their parser.
// Split into two groups: manifest files (small, safe for full scan)
// and npm/go files (handled separately via CollectInstalled/CollectGoModules).
var lockfileNames = map[string]func(path string) ([]types.SoftwareItem, error){
	"package-lock.json":   parsePackageLock,
	"npm-shrinkwrap.json": parsePackageLock,
	"pnpm-lock.yaml":      parsePnpmLock,
	"yarn.lock":           parseYarnLock,
	"bun.lock":            parseBunLock,
	"bun.lockb":           parseBunLockBinary,
	"go.sum":              parseGoSum,
	"go.mod":              parseGoMod,
	"Gemfile.lock":        parseGemfileLock,
	"composer.lock":       parseComposerLock,
	"Package.resolved":    parseSwiftPM,
	"skills-lock.json":    parseSkillsLock,
	".skill-lock.json":    parseSkillsLock,
	"Podfile.lock":        parsePodfileLock,
	"pubspec.lock":        parsePubspecLock,
	"flake.lock":          parseFlakeLock,
}

// manifestNames are lockfile parsers safe to run in the full scan baseline sweep.
// Excludes npm lock files (handled via node_modules/ walk) and
// go.sum/go.mod (handled via CollectGoModules with global dedup).
var manifestNames = map[string]func(path string) ([]types.SoftwareItem, error){
	"Gemfile.lock":     parseGemfileLock,
	"composer.lock":    parseComposerLock,
	"Package.resolved": parseSwiftPM,
	"skills-lock.json": parseSkillsLock,
	".skill-lock.json": parseSkillsLock,
	"Podfile.lock":     parsePodfileLock,
	"pubspec.lock":     parsePubspecLock,
	"flake.lock":       parseFlakeLock,
}

// CollectManifests walks user home directories for manifest files (Ruby, PHP,
// Swift PM, agent skills) and probes MCP/skill config paths.
// This is separate from CollectInstalledWithDepth (npm) and CollectGoModules (go).
// NPMSources / GoSources / ManifestSources declare every `source` value each
// collector can emit. They exist so a source that is genuinely empty this run
// can still be reaped: without a declaration, "no rows" and "did not look" are
// indistinguishable, and the safe reading of the ambiguous case is "did not
// look" — which would leave uninstalled software listed forever.
//
// npm_packages and go_module appear in BOTH ManifestSources and their dedicated
// collector. That overlap is the reason the daemon merges every collector's
// output before sending any key list.
var (
	NPMSources = []string{"npm_packages"}
	GoSources  = []string{"go_module"}
	// ManifestSources must list every Source literal in this package.
	ManifestSources = []string{
		"agent_skill", "bun_lockfile", "cocoapods", "composer_installed",
		"composer_pkg", "dart_pub", "go_module", "mcp_server", "nix_flake",
		"npm_lockfile", "npm_packages", "pnpm_lockfile", "ruby_gem",
		"swift_package", "yarn_lockfile",
	}
)

func CollectManifests() ([]types.SoftwareItem, error) {
	var all []types.SoftwareItem
	seen := make(map[string]bool)

	homes := userHomes()

	// Probe targeted config paths (MCP, agent skills).
	for _, home := range homes {
		for _, item := range collectMCP(home) {
			key := item.Source + "|" + item.Name + "|" + item.Version
			if !seen[key] {
				seen[key] = true
				all = append(all, item)
			}
		}
		for _, item := range collectAgentSkills(home) {
			key := item.Source + "|" + item.Name + "|" + item.Version
			if !seen[key] {
				seen[key] = true
				all = append(all, item)
			}
		}
	}

	// Walk for manifest files.
	for _, home := range homes {
		items := walkForManifests(home, 0)
		for _, item := range items {
			key := item.Source + "|" + item.Name + "|" + item.Version
			if !seen[key] {
				seen[key] = true
				all = append(all, item)
			}
		}
	}

	return all, nil
}

func walkForManifests(root string, depth int) []types.SoftwareItem {
	if depth > maxDepth {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var all []types.SoftwareItem
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(root, name)
		if e.IsDir() {
			if skipDirs[name] || name == "node_modules" || strings.HasPrefix(name, ".") && depth > 2 {
				continue
			}
			all = append(all, walkForManifests(path, depth+1)...)
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		if parser, ok := manifestNames[name]; ok {
			if items, err := parser(path); err == nil {
				all = append(all, items...)
			}
		}
	}
	return all
}

// npmSignalFiles are the lock files npm/yarn/pnpm/bun write last on install.
var npmSignalFiles = map[string]bool{
	"package-lock.json":   true,
	"npm-shrinkwrap.json": true,
	"pnpm-lock.yaml":      true,
	"yarn.lock":           true,
	"bun.lockb":           true,
	"bun.lock":            true, // text JSONC format, Bun v1.1+
}

// CollectGoModules walks user home directories for go.sum and go.mod files.
// go.sum entries are high-confidence (actually downloaded + hash-verified).
// go.mod entries from the module cache (~/go/pkg/mod) capture globally
// installed Go tools (go install) that never appear in any project go.sum.
// Deduplicates across all files so the same module@version is stored once.
// NOTE: this uses the inventory scanner's own skip rules — NOT the secret
// scanner's skipPathPrefixes. The Go module cache is skipped for secrets
// (noise, no credentials) but must be visible to inventory.
func CollectGoModules() ([]types.SoftwareItem, error) {
	seen := make(map[string]bool)
	var all []types.SoftwareItem

	for _, home := range userHomes() {
		walkForGoFiles(home, 0, seen, &all)
	}
	return all, nil
}

func walkForGoFiles(root string, depth int, seen map[string]bool, all *[]types.SoftwareItem) {
	if depth > maxDepth {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(root, name)
		if e.IsDir() {
			if name == "vendor" || name == "testdata" || skipDirs[name] ||
				strings.HasPrefix(name, ".") && depth > 1 {
				continue
			}
			walkForGoFiles(path, depth+1, seen, all)
			continue
		}
		var items []types.SoftwareItem
		switch name {
		case "go.sum":
			items = parseGoSumFile(path)
		case "go.mod":
			// go.mod inside the module cache (~/go/pkg/mod/**) represents
			// modules installed via `go install`. Medium confidence — declared
			// deps, may not all be in the final binary — but valuable for
			// supply-chain exposure checks on globally installed tools.
			items = parseGoModFile(path)
		}
		for _, item := range items {
			key := item.Name + "@" + item.Version
			if !seen[key] {
				seen[key] = true
				*all = append(*all, item)
			}
		}
	}
}

func parseGoModFile(path string) []types.SoftwareItem {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var items []types.SoftwareItem
	inRequire := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		// Strip inline comment
		if i := strings.Index(line, "//"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "require (" {
			inRequire = true
			continue
		}
		if line == ")" {
			inRequire = false
			continue
		}
		var mod, ver string
		if inRequire {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				mod, ver = parts[0], parts[1]
			}
		} else if strings.HasPrefix(line, "require ") {
			parts := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(parts) >= 2 {
				mod, ver = parts[0], parts[1]
			}
		}
		if mod != "" && ver != "" {
			items = append(items, types.SoftwareItem{
				Name:          mod,
				Version:       ver,
				Source:        "go_module",
				InstalledPath: filepath.Dir(path),
			})
		}
	}
	return items
}

func parseGoSumFile(path string) []types.SoftwareItem {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var items []types.SoftwareItem
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		version := parts[1]
		if strings.HasSuffix(version, "/go.mod") {
			continue // skip pseudo-entries
		}
		items = append(items, types.SoftwareItem{
			Name:          parts[0],
			Version:       version,
			Source:        "go_module",
			InstalledPath: filepath.Dir(path),
		})
	}
	return items
}

// CollectInstalled walks user home directories looking for npm lock files that
// have an adjacent node_modules/ directory — meaning npm install was actually run.
// It reads the installed packages directly from node_modules, not from lock files.
// This is the full-scan equivalent of what the FSEvents watcher does in real-time.
func CollectInstalled() ([]types.SoftwareItem, error) {
	return CollectInstalledWithDepth(maxDepth)
}

// CollectInstalledWithDepth is like CollectInstalled but the walk depth is
// controlled by policy so it can be changed without a new release.
func CollectInstalledWithDepth(depth int) ([]types.SoftwareItem, error) {
	var all []types.SoftwareItem
	seen := make(map[string]bool)

	for _, home := range userHomes() {
		walkForInstalled(home, 0, depth, seen, &all)
	}

	return all, nil
}

func walkForInstalled(root string, depth, maxD int, seen map[string]bool, all *[]types.SoftwareItem) {
	if depth > maxD {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}

	hasLockFile := false
	for _, e := range entries {
		if !e.IsDir() && npmSignalFiles[e.Name()] {
			hasLockFile = true
			break
		}
	}

	// If this directory has a lock file, check for node_modules alongside it.
	if hasLockFile {
		nm := filepath.Join(root, "node_modules")
		if info, err := os.Stat(nm); err == nil && info.IsDir() {
			items := collectFromNodeModules(nm, seen)
			*all = append(*all, items...)
		}
	}

	// Recurse into subdirectories (skip node_modules and other noise).
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "node_modules" || skipDirs[name] || strings.HasPrefix(name, ".") && depth > 1 {
			continue
		}
		walkForInstalled(filepath.Join(root, name), depth+1, maxD, seen, all)
	}
}

// collectFromNodeModules reads package.json from each top-level package in node_modules.
// CollectNodeModulesFromDir collects installed npm packages from the node_modules
// directory alongside a specific lock file (for real-time watcher detection).
func CollectNodeModulesFromDir(lockFileDir string) []types.SoftwareItem {
	nm := filepath.Join(lockFileDir, "node_modules")
	if info, err := os.Stat(nm); err != nil || !info.IsDir() {
		return nil
	}
	seen := make(map[string]bool)
	return collectFromNodeModules(nm, seen)
}

func collectFromNodeModules(nodeModules string, seen map[string]bool) []types.SoftwareItem {
	entries, err := os.ReadDir(nodeModules)
	if err != nil {
		return nil
	}
	var items []types.SoftwareItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "@") {
			// Scoped package — one level deeper
			scoped, _ := os.ReadDir(filepath.Join(nodeModules, name))
			for _, s := range scoped {
				if s.IsDir() {
					item := readPkgJSON(filepath.Join(nodeModules, name, s.Name(), "package.json"))
					if item.Name != "" {
						// Include install path in key so the same package in different
						// project node_modules is stored as separate rows with distinct paths.
						key := "npm_packages|" + item.Name + "|" + item.Version + "|" + item.InstalledPath
						if !seen[key] {
							seen[key] = true
							items = append(items, item)
						}
					}
				}
			}
			continue
		}
		item := readPkgJSON(filepath.Join(nodeModules, name, "package.json"))
		if item.Name != "" {
			key := "npm_packages|" + item.Name + "|" + item.Version + "|" + item.InstalledPath
			if !seen[key] {
				seen[key] = true
				items = append(items, item)
			}
		}
	}
	return items
}

var lifecycleKeys = map[string]bool{
	"preinstall": true, "install": true, "postinstall": true,
	"prepare": true, "preprepare": true, "postprepare": true,
}

func readPkgJSON(path string) types.SoftwareItem {
	b, err := os.ReadFile(path)
	if err != nil {
		return types.SoftwareItem{}
	}
	var pkg struct {
		Name    string            `json:"name"`
		Version string            `json:"version"`
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(b, &pkg) != nil || pkg.Name == "" {
		return types.SoftwareItem{}
	}
	hasLifecycle := false
	for key := range pkg.Scripts {
		if lifecycleKeys[key] {
			hasLifecycle = true
			break
		}
	}
	return types.SoftwareItem{
		Name:                pkg.Name,
		Version:             pkg.Version,
		Source:              "npm_packages",
		InstalledPath:       filepath.Dir(path),
		HasLifecycleScripts: hasLifecycle,
	}
}

// Collect walks user home directories for lock files and probes known MCP
// config paths, returning all found packages as SoftwareItems.
// Deduplicates by (name, version, source) across all files so the same
// package found in 50 different go.sum files is stored only once.
func Collect() ([]types.SoftwareItem, error) {
	var all []types.SoftwareItem

	homes := userHomes()

	// 1. MCP config probing (targeted — no walk needed).
	for _, home := range homes {
		all = append(all, collectMCP(home)...)
		all = append(all, collectAgentSkills(home)...)
	}

	// 2. Lock file walk.
	for _, home := range homes {
		all = append(all, walkForLockfiles(home, 0)...)
	}

	// Deduplicate by (name, version, source) — same dep across many lock files = 1 row.
	seen := make(map[string]bool, len(all))
	deduped := make([]types.SoftwareItem, 0, len(all))
	for _, item := range all {
		key := item.Source + "|" + item.Name + "|" + item.Version
		if !seen[key] {
			seen[key] = true
			item.InstalledPath = "" // don't store individual lock file paths after dedup
			deduped = append(deduped, item)
		}
	}
	return deduped, nil
}

// userHomes returns the home directories of all human users on the system.
func userHomes() []string {
	entries, err := os.ReadDir("/Users")
	if err != nil {
		return nil
	}
	var homes []string
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "Shared" || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		homes = append(homes, filepath.Join("/Users", e.Name()))
	}
	return homes
}

// walkForLockfiles recursively walks a directory looking for recognised lock
// file names, up to maxDepth levels deep.
func walkForLockfiles(root string, depth int) []types.SoftwareItem {
	if depth > maxDepth {
		return nil
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}

	var all []types.SoftwareItem

	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(root, name)

		if e.IsDir() {
			if skipDirs[name] || strings.HasPrefix(name, ".") && depth > 2 {
				continue
			}
			// Don't recurse into node_modules — package-lock.json is always at
			// project root (one level above node_modules), so we find it first.
			if name == "node_modules" {
				continue
			}
			all = append(all, walkForLockfiles(path, depth+1)...)
			continue
		}

		if !e.Type().IsRegular() {
			continue
		}

		if parser, ok := lockfileNames[name]; ok {
			items, err := parser(path)
			if err == nil {
				all = append(all, items...)
			}
		}
	}
	return all
}

// readFile reads a file, returning an empty byte slice on error.
func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// dedupeByNameSource removes items with duplicate (name, source, version) within
// the same source file. Across different projects the same package can appear
// multiple times — that's intentional.
func dedupeByNameSource(items []types.SoftwareItem) []types.SoftwareItem {
	seen := make(map[string]bool, len(items))
	out := make([]types.SoftwareItem, 0, len(items))
	for _, it := range items {
		key := it.Source + "|" + it.Name + "|" + it.Version + "|" + it.InstalledPath
		if !seen[key] {
			seen[key] = true
			out = append(out, it)
		}
	}
	return out
}

// walkDir is a lightweight alternative to filepath.WalkDir that skips errors.
func walkDir(root string, fn func(path string, d fs.DirEntry)) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		fn(filepath.Join(root, e.Name()), e)
	}
}
