// Package inventory collects software installed on the endpoint using osquery
// and reports it to the API Gateway for supply-chain attack exposure tracking.
package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"sandwalk/internal/config"
	"sandwalk/internal/types"
)

// osqueryPaths are tried in order — production install first, dev fallback second.
var osqueryPaths = []string{
	"/opt/sandwalk/bin/osqueryi",
	"/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd",
}

func osqueryBin() string {
	for _, p := range osqueryPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func runQuery(bin, sql string) ([]map[string]string, error) {
	out, err := exec.Command(bin, "--json", "--S", sql).Output()
	if err != nil {
		return nil, fmt.Errorf("osquery: %w", err)
	}
	out = bytes.TrimSpace(out)
	if len(out) == 0 || string(out) == "[]" {
		return nil, nil
	}
	var rows []map[string]string
	return rows, json.Unmarshal(out, &rows)
}

func tableExists(bin, table string) bool {
	sql := fmt.Sprintf(
		"SELECT 1 FROM osquery_registry WHERE active = true AND registry = 'table' AND name = '%s'",
		table,
	)
	rows, err := runQuery(bin, sql)
	return err == nil && len(rows) > 0
}

// defaultQueries are used when the policy has no inventory_queries configured.
var defaultQueries = []config.InventoryQuery{
	// ── Tier 1: Always-present tables, no FDA required ──────────────────────
	{
		Name: "main",
		SQL: `
WITH cached_users AS (
  SELECT uid, username FROM users
  WHERE type != 'special'
    AND shell NOT LIKE '%nologin'
    AND shell NOT LIKE '%/false'
)
SELECT
  COALESCE(
    NULLIF(display_name,''),
    NULLIF(bundle_name,''),
    CASE WHEN lower(name) LIKE '%.app' THEN substr(name,1,length(name)-4) ELSE name END
  ) AS name,
  COALESCE(NULLIF(bundle_short_version,''), bundle_version) AS version,
  bundle_identifier AS bundle_identifier,
  'apps' AS source,
  '' AS extension_id,
  path AS installed_path
FROM apps
WHERE path NOT LIKE '%.app/Contents/%'

UNION
SELECT name AS name, version AS version, '' AS bundle_identifier,
  CASE type WHEN 'cask' THEN 'homebrew_cask' ELSE 'homebrew_formula' END AS source,
  '' AS extension_id, path AS installed_path
FROM homebrew_packages

UNION
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'npm_packages' AS source, '' AS extension_id, path AS installed_path
FROM npm_packages

UNION
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'chrome_ext_' || browser_type AS source, identifier AS extension_id,
  path AS installed_path
FROM cached_users CROSS JOIN chrome_extensions USING (uid)

UNION
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'firefox_addon' AS source, identifier AS extension_id, path AS installed_path
FROM cached_users CROSS JOIN firefox_addons USING (uid)
WHERE active = 1 AND type = 'extension'`,
	},
	{
		Name: "python_packages",
		SQL: `
WITH cached_users AS (
  SELECT uid, username FROM users
  WHERE type != 'special'
    AND shell NOT LIKE '%nologin'
    AND shell NOT LIKE '%/false'
)
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'python_packages' AS source, '' AS extension_id, path AS installed_path
FROM cached_users CROSS JOIN python_packages USING (uid)`,
	},
	{
		Name: "pkg_receipts",
		SQL: `
SELECT package_id AS name, version AS version, '' AS bundle_identifier,
  'pkg_receipt' AS source, '' AS extension_id, location AS installed_path
FROM package_receipts`,
	},
	{
		Name: "system_extensions",
		SQL: `
SELECT identifier AS name, version AS version, identifier AS bundle_identifier,
  'system_ext' AS source, UUID AS extension_id, bundle_path AS installed_path
FROM system_extensions
WHERE state = 'activated_enabled'`,
	},
	{
		Name: "kernel_extensions",
		SQL: `
SELECT name AS name, version AS version, name AS bundle_identifier,
  'kext' AS source, '' AS extension_id, path AS installed_path
FROM kernel_extensions
WHERE name NOT LIKE 'com.apple.%' AND name != '__kernel__'`,
	},
	{
		Name: "startup_items",
		SQL: `
SELECT name AS name, '' AS version, '' AS bundle_identifier,
  REPLACE(LOWER(REPLACE(type, ' ', '_')), ',', '') AS source,
  '' AS extension_id, path AS installed_path
FROM startup_items
WHERE type NOT LIKE '%legacy%'
  AND LOWER(type) NOT IN ('app', 'unknown')`,
	},
	// ── Tier 2: Discovery-gated — need FDA on osqueryi for safari_extensions ─
	{
		Name:           "vscode_extensions",
		DiscoveryTable: "vscode_extensions",
		SQL: `
WITH cached_users AS (
  SELECT uid, username FROM users
  WHERE type != 'special'
    AND shell NOT LIKE '%nologin'
    AND shell NOT LIKE '%/false'
)
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'vscode_ext_' || vscode_edition AS source, uuid AS extension_id,
  path AS installed_path
FROM cached_users CROSS JOIN vscode_extensions USING (uid)`,
	},
	{
		Name:           "jetbrains_plugins",
		DiscoveryTable: "jetbrains_plugins",
		SQL: `
WITH cached_users AS (
  SELECT uid, username FROM users
  WHERE type != 'special'
    AND shell NOT LIKE '%nologin'
    AND shell NOT LIKE '%/false'
)
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'jetbrains_' || LOWER(product_type) AS source, '' AS extension_id,
  path AS installed_path
FROM cached_users CROSS JOIN jetbrains_plugins USING (uid)`,
	},
	{
		Name: "safari_extensions",
		SQL: `
WITH cached_users AS (
  SELECT uid, username FROM users
  WHERE type != 'special'
    AND shell NOT LIKE '%nologin'
    AND shell NOT LIKE '%/false'
)
SELECT name AS name, version AS version, '' AS bundle_identifier,
  'safari_ext' AS source, identifier AS extension_id, path AS installed_path
FROM cached_users CROSS JOIN safari_extensions USING (uid)`,
	},
	// ── Tier 3: Discovery-gated / daemon-dependent ───────────────────────────
	{
		Name:           "docker_images",
		DiscoveryTable: "docker_images",
		SQL: `
SELECT COALESCE(tags, id) AS name, '' AS version, '' AS bundle_identifier,
  'docker_image' AS source, id AS extension_id, '' AS installed_path
FROM docker_images`,
	},
	// package_install_history provides a forensic audit log of every .pkg installer
	// run on the machine — useful for detecting backdated or suspicious PKG installs.
	{
		Name:           "pkg_install_history",
		DiscoveryTable: "package_install_history",
		SQL: `
SELECT package_id AS name, package_version AS version, '' AS bundle_identifier,
  'pkg_install_history' AS source, '' AS extension_id,
  COALESCE(install_location, '') AS installed_path
FROM package_install_history`,
	},
}

const launchdQuery = `
SELECT label, program, run_at_load, keep_alive, username, path
FROM launchd
WHERE run_at_load = 'true'
  AND (disabled IS NULL OR disabled != 'true')
  AND program IS NOT NULL
  AND program NOT LIKE '/System/%'
  AND program NOT LIKE '/usr/libexec/%'
  AND program NOT LIKE '/usr/sbin/%'
  AND program NOT LIKE '/opt/sandwalk/%'`

// isBlankName reports whether a name has no visible character: empty, or made
// only of whitespace, control (Cc) and format (Cf) characters.
func isBlankName(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) && !unicode.Is(unicode.Cc, r) && !unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// itemName returns the name to report for an osquery row.
//
// Some bundles name themselves with invisible characters only: Apple's
// MediaRemoteUI.app and MediaRemoteUIService.app set CFBundleDisplayName to a single
// U+200E (left-to-right mark) on every Mac. A plain == "" check passes it, and
// so does strings.TrimSpace — U+200E is a format character, not a space — so
// the dashboard showed one blank row per machine.
//
// A blank name falls back to the bundle identifier, then the last segment of
// the install path. "" means "skip the row", as before.
func itemName(name, bundleID, installedPath string) string {
	if !isBlankName(name) {
		return name
	}
	if !isBlankName(bundleID) {
		return strings.TrimSpace(bundleID)
	}
	if p := strings.TrimRight(strings.TrimSpace(installedPath), "/"); !isBlankName(p) {
		return filepath.Base(p)
	}
	return ""
}

func toItems(rows []map[string]string) []types.SoftwareItem {
	items := make([]types.SoftwareItem, 0, len(rows))
	for _, r := range rows {
		name := itemName(r["name"], r["bundle_identifier"], r["installed_path"])
		if name == "" {
			continue
		}
		items = append(items, types.SoftwareItem{
			Name:             name,
			Version:          r["version"],
			Source:           r["source"],
			BundleIdentifier: r["bundle_identifier"],
			ExtensionID:      r["extension_id"],
			InstalledPath:    r["installed_path"],
		})
	}
	return items
}

// Collect runs inventory queries (from policy, falling back to defaults) and
// returns the combined software list. Returns nil, nil if osqueryi not installed.
// Collect returns the inventory plus a per-source completeness map.
//
// The map is the safety contract for the key-list reap. A source maps to true
// ONLY when every query that can emit it ran to completion — meaning an empty
// result for that source is real evidence the software is gone, not evidence
// that we could not look. A source that is absent from the map, or maps to
// false, must never have a key list sent for it: the server reaps by set
// difference, so a truncated view deletes live rows.
//
// Failures inside the loop below are logged and skipped (an unreadable table
// should not lose the other fifteen), which is exactly why completeness has to
// be reported separately rather than inferred from the error return.
func Collect(queries []config.InventoryQuery) ([]types.SoftwareItem, map[string]bool, error) {
	bin := osqueryBin()
	if bin == "" {
		return nil, nil, fmt.Errorf("osqueryi not found (install to /opt/sandwalk/bin/osqueryi)")
	}
	complete := map[string]bool{}
	// mark records a source's completeness, and never upgrades false back to
	// true — two queries can emit the same source, and if either failed the
	// combined view is partial.
	mark := func(sources []string, ok bool) {
		for _, src := range sources {
			if prev, seen := complete[src]; seen {
				complete[src] = prev && ok
			} else {
				complete[src] = ok
			}
		}
	}

	if len(queries) == 0 {
		queries = defaultQueries
	}

	start := time.Now()
	var all []types.SoftwareItem

	for _, q := range queries {
		if q.DiscoveryTable != "" && !tableExists(bin, q.DiscoveryTable) {
			// The table does not exist on this host, so the software it would
			// report cannot be installed either. That is a complete view of an
			// empty source, not a failure — safe to reap.
			log.Printf("inventory: skipping %s (table %s not present)", q.Name, q.DiscoveryTable)
			mark(q.Sources, true)
			continue
		}
		rows, err := runQuery(bin, q.SQL)
		if err != nil {
			log.Printf("inventory: query %s failed: %v", q.Name, err)
			mark(q.Sources, false)
			continue
		}
		mark(q.Sources, true)
		all = append(all, toItems(rows)...)
	}

	// Python packages from all tool-managed venvs and toolchains.
	// NOTE: uses direct glob paths — NOT subject to the secret scanner's
	// skipDirNames (.pyenv, .cargo, etc.). Those skip rules only apply to
	// the secrets sweep; inventory collectors access tool dirs directly.
	if pyItems := collectPythonPackages(); len(pyItems) > 0 {
		all = append(all, pyItems...)
		log.Printf("inventory: +%d python packages (uv/pipx/pyenv/brew-bundled)", len(pyItems))
	}

	// Conda/Mamba environments — reads conda-meta JSON, no dist-info.
	if condaItems := collectCondaPackages(); len(condaItems) > 0 {
		all = append(all, condaItems...)
		log.Printf("inventory: +%d conda packages", len(condaItems))
	}

	// VS Code fork extensions (Cursor, Windsurf, VSCodium) — not in vscode_extensions table.
	if editorExts := collectEditorExtensions(); len(editorExts) > 0 {
		all = append(all, editorExts...)
		log.Printf("inventory: +%d editor fork extensions", len(editorExts))
	}

	// Cargo crates from ~/.cargo/registry — no osquery table exists for Rust.
	if cargoItems := collectCargoCrates(); len(cargoItems) > 0 {
		all = append(all, cargoItems...)
		log.Printf("inventory: +%d cargo crates", len(cargoItems))
	}

	log.Printf("inventory: collected %d items in %s (%d source(s) reapable)",
		len(all), time.Since(start).Truncate(time.Second), countTrue(complete))
	return all, complete, nil
}

func countTrue(m map[string]bool) int {
	n := 0
	for _, v := range m {
		if v {
			n++
		}
	}
	return n
}

// collectPythonPackages collects Python packages from all tool-managed locations
// that osquery python_packages misses. Single pattern-driven function covering:
// uv tools, pipx venvs, pyenv versions, Homebrew formula venvs, system paths.
// Each pattern maps to a source label. The inventory scanner has its own access
// rules — NOT blocked by the secret scanner's .pyenv/.cargo/etc skipDirNames.
func collectPythonPackages() []types.SoftwareItem {
	type root struct{ pattern, source string }

	var roots []root

	// Per-user paths — expanded for each user home
	for _, home := range userHomes() {
		roots = append(roots,
			// uv tool installs
			root{filepath.Join(home, ".local", "share", "uv", "tools", "*", "lib", "python*", "site-packages"), "python_uv"},
			// pipx venvs
			root{filepath.Join(home, ".local", "share", "pipx", "venvs", "*", "lib", "python*", "site-packages"), "python_pipx"},
			// pyenv versions — covers all Python versions managed by pyenv
			root{filepath.Join(home, ".pyenv", "versions", "*", "lib", "python*", "site-packages"), "python_pyenv"},
			// asdf python plugin versions
			root{filepath.Join(home, ".asdf", "installs", "python", "*", "lib", "python*", "site-packages"), "python_pyenv"},
			// mise (formerly rtx) python installations
			root{filepath.Join(home, ".local", "share", "mise", "installs", "python", "*", "lib", "python*", "site-packages"), "python_pyenv"},
		)
	}

	// System-wide paths (not per-user)
	roots = append(roots,
		root{"/opt/homebrew/Cellar/*/*/libexec/lib/python*/site-packages", "python_brew_bundled"},
		root{"/opt/homebrew/Cellar/*/*/lib/python*/site-packages", "python_brew_bundled"},
		root{"/opt/homebrew/lib/python*/site-packages", "python_brew_bundled"},
		root{"/usr/local/Cellar/*/*/libexec/lib/python*/site-packages", "python_brew_bundled"},
		root{"/Library/Python/*/site-packages", "python_system"},
	)

	var items []types.SoftwareItem
	for _, r := range roots {
		siteDirs, _ := filepath.Glob(r.pattern)
		for _, siteDir := range siteDirs {
			items = append(items, scanPythonSitePackages(siteDir, r.source)...)
		}
	}
	return items
}

// collectCondaPackages collects packages from conda/mamba environments.
// Each installed package has a JSON file in <env>/conda-meta/<name>-<ver>-<build>.json.
// No dist-info, so this cannot reuse scanPythonSitePackages.
func collectCondaPackages() []types.SoftwareItem {
	// Known conda base install locations (miniforge, miniconda, anaconda)
	var envRoots []string
	for _, home := range userHomes() {
		for _, base := range []string{"miniforge3", "miniconda3", "anaconda3", "opt/conda"} {
			envRoots = append(envRoots, filepath.Join(home, base))
		}
		// Read ~/.conda/environments.txt for additional named envs
		envFile := filepath.Join(home, ".conda", "environments.txt")
		if data, err := os.ReadFile(envFile); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					envRoots = append(envRoots, line)
				}
			}
		}
	}
	// Also check system-level conda
	envRoots = append(envRoots, "/opt/homebrew/Caskroom/miniforge/*/base", "/opt/miniconda3")

	var items []types.SoftwareItem
	seen := map[string]bool{}
	for _, base := range envRoots {
		// Expand globs (e.g. Caskroom path)
		expanded, _ := filepath.Glob(base)
		if expanded == nil {
			expanded = []string{base}
		}
		for _, envDir := range expanded {
			// Base environment + all named envs under envs/
			candidates := []string{envDir}
			if subenvs, err := os.ReadDir(filepath.Join(envDir, "envs")); err == nil {
				for _, e := range subenvs {
					if e.IsDir() {
						candidates = append(candidates, filepath.Join(envDir, "envs", e.Name()))
					}
				}
			}
			for _, env := range candidates {
				metaDir := filepath.Join(env, "conda-meta")
				entries, err := os.ReadDir(metaDir)
				if err != nil {
					continue
				}
				for _, e := range entries {
					if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
						continue
					}
					name, version := parseCondaMeta(filepath.Join(metaDir, e.Name()))
					if name == "" {
						continue
					}
					key := name + "@" + version
					if seen[key] {
						continue
					}
					seen[key] = true
					items = append(items, types.SoftwareItem{
						Name:          name,
						Version:       version,
						Source:        "conda_package",
						InstalledPath: env,
					})
				}
			}
		}
	}
	return items
}

func parseCondaMeta(path string) (name, version string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	var meta struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	json.Unmarshal(data, &meta)
	return meta.Name, meta.Version
}

// scanPythonSitePackages reads METADATA files from *.dist-info directories
// inside a site-packages directory. Reads RFC-822 Name/Version headers and the
// adjacent INSTALLER file — same approach as the reference inventory tool's pypi collector.
func scanPythonSitePackages(siteDir, defaultSource string) []types.SoftwareItem {
	distInfoDirs, _ := filepath.Glob(filepath.Join(siteDir, "*.dist-info"))
	var items []types.SoftwareItem
	for _, di := range distInfoDirs {
		metaPath := filepath.Join(di, "METADATA")
		name, version := readPythonMetadata(metaPath)
		if name == "" {
			// Fallback: parse name-version from directory name
			name, version = parseDistInfoDirName(filepath.Base(di))
		}
		if name == "" {
			continue
		}
		source := defaultSource
		if installer, err := os.ReadFile(filepath.Join(di, "INSTALLER")); err == nil {
			switch strings.TrimSpace(string(installer)) {
			case "uv":
				source = "python_uv"
			case "pipx":
				source = "python_pipx"
			case "poetry":
				source = "python_poetry"
			case "brew":
				source = "python_brew_bundled"
			}
		}
		items = append(items, types.SoftwareItem{
			Name:          name,
			Version:       version,
			Source:        source,
			InstalledPath: di,
		})
	}
	return items
}

// readPythonMetadata reads Name and Version from a PEP 566 RFC-822 METADATA file.
// Stops at the first blank line (before the long description payload).
func readPythonMetadata(path string) (name, version string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break // end of headers
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			key := strings.ToLower(strings.TrimSpace(line[:idx]))
			val := strings.TrimSpace(line[idx+1:])
			switch key {
			case "name":
				if name == "" {
					name = val
				}
			case "version":
				if version == "" {
					version = val
				}
			}
		}
		if name != "" && version != "" {
			break
		}
	}
	return name, version
}

// collectEditorExtensions scans VS Code fork extension directories that
// osquery vscode_extensions does not cover: Cursor, Windsurf, and VSCodium.
// Each extension is a subdirectory with a package.json containing name/version/publisher.
func collectEditorExtensions() []types.SoftwareItem {
	var items []types.SoftwareItem
	userDirs, _ := filepath.Glob("/Users/*")
	for _, home := range userDirs {
		for _, ext := range []struct{ dir, source string }{
			{filepath.Join(home, ".cursor", "extensions"), "cursor_ext"},
			{filepath.Join(home, ".windsurf", "extensions"), "windsurf_ext"},
			{filepath.Join(home, ".vscodium", "extensions"), "vscodium_ext"},
			{filepath.Join(home, ".vscode-server", "extensions"), "vscode_ext_server"},
		} {
			entries, err := os.ReadDir(ext.dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				pkgPath := filepath.Join(ext.dir, e.Name(), "package.json")
				var pkg struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Publisher string `json:"publisher"`
				}
				data, err := os.ReadFile(pkgPath)
				if err != nil {
					continue
				}
				if json.Unmarshal(data, &pkg) != nil || pkg.Name == "" {
					continue
				}
				fullName := pkg.Name
				if pkg.Publisher != "" {
					fullName = pkg.Publisher + "." + pkg.Name
				}
				items = append(items, types.SoftwareItem{
					Name:          fullName,
					Version:       pkg.Version,
					Source:        ext.source,
					InstalledPath: filepath.Join(ext.dir, e.Name()),
				})
			}
		}
	}
	return items
}

// collectCargoCrates scans ~/.cargo/registry/src/ for installed Rust crates.
// Each crate directory contains a Cargo.toml with [package] name and version.
func collectCargoCrates() []types.SoftwareItem {
	var items []types.SoftwareItem
	userDirs, _ := filepath.Glob("/Users/*")
	for _, home := range userDirs {
		registryDir := filepath.Join(home, ".cargo", "registry", "src")
		indexes, err := os.ReadDir(registryDir)
		if err != nil {
			continue
		}
		for _, idx := range indexes {
			if !idx.IsDir() {
				continue
			}
			crates, err := os.ReadDir(filepath.Join(registryDir, idx.Name()))
			if err != nil {
				continue
			}
			for _, crate := range crates {
				if !crate.IsDir() {
					continue
				}
				cargoPath := filepath.Join(registryDir, idx.Name(), crate.Name(), "Cargo.toml")
				name, version := parseCargoToml(cargoPath)
				if name == "" {
					continue
				}
				items = append(items, types.SoftwareItem{
					Name:          name,
					Version:       version,
					Source:        "cargo_crate",
					InstalledPath: filepath.Join(registryDir, idx.Name(), crate.Name()),
				})
			}
		}
	}
	return items
}

func parseCargoToml(path string) (name, version string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	inPackage := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "[package]" {
			inPackage = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inPackage = false
			continue
		}
		if !inPackage {
			continue
		}
		if idx := strings.IndexByte(line, '='); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := strings.Trim(strings.TrimSpace(line[idx+1:]), `"`)
			switch key {
			case "name":
				name = val
			case "version":
				version = val
			}
		}
		if name != "" && version != "" {
			break
		}
	}
	return name, version
}

// userHomes returns real user home directories under /Users (macOS).
func userHomes() []string {
	entries, _ := os.ReadDir("/Users")
	var homes []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != "Shared" && !strings.HasPrefix(e.Name(), ".") {
			homes = append(homes, filepath.Join("/Users", e.Name()))
		}
	}
	return homes
}

func parseDistInfoDirName(base string) (name, version string) {
	base = strings.TrimSuffix(base, ".dist-info")
	if i := strings.LastIndex(base, "-"); i > 0 {
		return strings.ReplaceAll(base[:i], "_", "-"), base[i+1:]
	}
	return base, ""
}

// CollectLaunchd returns suspicious persistence LaunchDaemon/Agent entries.
func CollectLaunchd() ([]types.LaunchdItem, error) {
	bin := osqueryBin()
	if bin == "" {
		return nil, fmt.Errorf("osqueryi not found")
	}
	rows, err := runQuery(bin, launchdQuery)
	if err != nil {
		return nil, err
	}
	items := make([]types.LaunchdItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, types.LaunchdItem{
			Label:     r["label"],
			Program:   r["program"],
			RunAtLoad: r["run_at_load"] == "true" || r["run_at_load"] == "1",
			KeepAlive: r["keep_alive"] == "true" || r["keep_alive"] == "1",
			Username:  r["username"],
			Path:      r["path"],
		})
	}
	return items, nil
}
