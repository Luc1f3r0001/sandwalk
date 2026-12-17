package lockfile

import (
	"bufio"
	"encoding/json"
	"strings"

	"sandwalk/internal/types"
)

// ── npm: package-lock.json ────────────────────────────────────────────────────

type pkgLockV1 struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Dependencies    map[string]pkgLockV1Dep    `json:"dependencies"`
	Packages        map[string]pkgLockV2Entry  `json:"packages"` // v2/v3
}

type pkgLockV1Dep struct {
	Version      string                  `json:"version"`
	Dev          bool                    `json:"dev"`
	Dependencies map[string]pkgLockV1Dep `json:"dependencies"`
}

type pkgLockV2Entry struct {
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
}

func parsePackageLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var lock pkgLockV1
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}

	var items []types.SoftwareItem

	if lock.LockfileVersion >= 2 && len(lock.Packages) > 0 {
		// v2/v3: iterate the packages map (keys like "node_modules/foo")
		for key, entry := range lock.Packages {
			if key == "" {
				continue // root package
			}
			name := key
			// strip "node_modules/" prefix and scope handling
			if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
				name = key[idx+len("node_modules/"):]
			}
			if name == "" || entry.Version == "" {
				continue
			}
			items = append(items, types.SoftwareItem{
				Name:          name,
				Version:       entry.Version,
				Source:        "npm_lockfile",
				InstalledPath: path,
			})
		}
	} else {
		// v1: flatten recursive dependencies map
		flattenV1Deps(lock.Dependencies, &items, path)
	}

	return dedupeByNameSource(items), nil
}

func flattenV1Deps(deps map[string]pkgLockV1Dep, items *[]types.SoftwareItem, path string) {
	for name, dep := range deps {
		if dep.Version != "" {
			*items = append(*items, types.SoftwareItem{
				Name:          name,
				Version:       dep.Version,
				Source:        "npm_lockfile",
				InstalledPath: path,
			})
		}
		if len(dep.Dependencies) > 0 {
			flattenV1Deps(dep.Dependencies, items, path)
		}
	}
}

// ── pnpm: pnpm-lock.yaml ──────────────────────────────────────────────────────
// Line-oriented parser — no YAML library needed. pnpm lock files use a strict
// 2-space / 4-space indentation invariant that the reference inventory tool proved is reliable.

func parsePnpmLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	scanner := bufio.NewScanner(strings.NewReader(string(b)))

	inPackages := false
	var currentPkg, currentVer string

	for scanner.Scan() {
		line := scanner.Text()

		// Section headers
		if line == "packages:" {
			inPackages = true
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && strings.HasSuffix(strings.TrimSpace(line), ":") {
			if line != "packages:" {
				inPackages = false
			}
			continue
		}

		if !inPackages {
			continue
		}

		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))

		// 2-space indent: top-level package entry header like:
		//   /lodash/4.17.21:          (v5)
		//   /lodash@4.17.21:          (v6)
		//   lodash@4.17.21:           (v9)
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			// save previous
			if currentPkg != "" && currentVer != "" {
				items = append(items, types.SoftwareItem{
					Name:          currentPkg,
					Version:       currentVer,
					Source:        "pnpm_lockfile",
					InstalledPath: path,
				})
			}
			currentPkg, currentVer = parsePnpmEntryKey(strings.TrimSuffix(trimmed, ":"))
		} else if indent == 4 && strings.HasPrefix(trimmed, "version: ") {
			currentVer = strings.TrimPrefix(trimmed, "version: ")
			currentVer = strings.Trim(currentVer, "'\"")
		}
	}
	// flush last
	if currentPkg != "" && currentVer != "" {
		items = append(items, types.SoftwareItem{
			Name:          currentPkg,
			Version:       currentVer,
			Source:        "pnpm_lockfile",
			InstalledPath: path,
		})
	}

	return dedupeByNameSource(items), nil
}

// parsePnpmEntryKey extracts name and version from a pnpm packages block key.
// Handles v5 (/name/version), v6 (/name@version), v9 (name@version).
func parsePnpmEntryKey(key string) (name, version string) {
	key = strings.TrimPrefix(key, "/")
	key = strings.ReplaceAll(key, "+", "/") // pnpm stores @scope+name as @scope/name

	// Find last @ that separates name from version
	if idx := strings.LastIndex(key, "@"); idx > 0 {
		rawName := key[:idx]
		ver := key[idx+1:]
		// strip peer dep suffix like _react@18.0.0
		if pi := strings.Index(ver, "_"); pi > 0 {
			ver = ver[:pi]
		}
		return rawName, ver
	}

	// v5 style: /name/version → split on last /
	if idx := strings.LastIndex(key, "/"); idx > 0 {
		return key[:idx], key[idx+1:]
	}
	return key, ""
}

// ── Yarn: yarn.lock ───────────────────────────────────────────────────────────

func parseYarnLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	scanner := bufio.NewScanner(strings.NewReader(string(b)))

	var currentNames []string
	var currentVer string

	for scanner.Scan() {
		line := scanner.Text()

		// Skip comments and __metadata
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "__metadata") {
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			// Blank line: flush current entry
			if len(currentNames) > 0 && currentVer != "" {
				for _, name := range currentNames {
					items = append(items, types.SoftwareItem{
						Name:          name,
						Version:       currentVer,
						Source:        "yarn_lockfile",
						InstalledPath: path,
					})
				}
			}
			currentNames = nil
			currentVer = ""
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))

		if indent == 0 && strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed, " ") {
			// Top-level entry header: `"name@version", "name@^1.0":` or `name@version:`
			header := strings.TrimSuffix(trimmed, ":")
			currentNames = extractYarnNames(header)
		} else if indent > 0 && strings.HasPrefix(trimmed, "version ") {
			// `  version "1.2.3"` or `  version: "1.2.3"`
			ver := strings.TrimPrefix(trimmed, "version ")
			ver = strings.TrimPrefix(ver, ": ")
			currentVer = strings.Trim(ver, `"'`)
		}
	}
	// flush last entry
	if len(currentNames) > 0 && currentVer != "" {
		for _, name := range currentNames {
			items = append(items, types.SoftwareItem{
				Name:          name,
				Version:       currentVer,
				Source:        "yarn_lockfile",
				InstalledPath: path,
			})
		}
	}

	return dedupeByNameSource(items), nil
}

// extractYarnNames parses yarn lock entry headers like:
//   "lodash@^4.0.0, lodash@4.17.21"  → ["lodash"]
//   name@version:                     → ["name"]
func extractYarnNames(header string) []string {
	seen := map[string]bool{}
	var names []string
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"'`)
		// Extract package name: everything before the last @
		if idx := strings.LastIndex(part, "@"); idx > 0 {
			name := part[:idx]
			if name != "" && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}

// ── Bun: bun.lock (JSONC) ─────────────────────────────────────────────────────

func parseBunLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	// Strip JSONC: line comments (//) and block comments (/* */)
	stripped := stripJSONC(string(b))

	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stripped), &raw); err != nil {
		return nil, err
	}

	pkgsRaw, ok := raw["packages"]
	if !ok {
		return nil, nil
	}

	// packages can be map of arrays or map of objects
	var pkgMap map[string]json.RawMessage
	if err := json.Unmarshal(pkgsRaw, &pkgMap); err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	for _, val := range pkgMap {
		// Array form: ["name@version", {...}]
		var arr []json.RawMessage
		if json.Unmarshal(val, &arr) == nil && len(arr) > 0 {
			var nameVer string
			if json.Unmarshal(arr[0], &nameVer) == nil {
				name, ver := splitAtLastAt(nameVer)
				if name != "" && ver != "" {
					items = append(items, types.SoftwareItem{
						Name:          name,
						Version:       ver,
						Source:        "bun_lockfile",
						InstalledPath: path,
					})
				}
			}
		}
	}
	return dedupeByNameSource(items), nil
}

func splitAtLastAt(s string) (name, ver string) {
	idx := strings.LastIndex(s, "@")
	if idx <= 0 {
		return s, ""
	}
	return s[:idx], s[idx+1:]
}

// stripJSONC removes // line comments and /* */ block comments from JSON-like text.
func stripJSONC(src string) string {
	var sb strings.Builder
	sb.Grow(len(src))
	inStr := false
	i := 0
	for i < len(src) {
		c := src[i]
		if inStr {
			sb.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				sb.WriteByte(src[i])
			} else if c == '"' {
				inStr = false
			}
			i++
			continue
		}
		if c == '"' {
			inStr = true
			sb.WriteByte(c)
			i++
			continue
		}
		// Line comment
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String()
}
