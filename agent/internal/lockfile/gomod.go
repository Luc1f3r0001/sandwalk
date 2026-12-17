package lockfile

import (
	"bufio"
	"strings"

	"sandwalk/internal/types"
)

// ── Go: go.sum ────────────────────────────────────────────────────────────────
// Each line: <module> <version>[/go.mod] <hash>
// We skip /go.mod pseudo-entries to avoid duplicates.

func parseGoSum(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		module := parts[0]
		version := parts[1]
		// Skip go.mod pseudo-entries
		if strings.HasSuffix(version, "/go.mod") {
			continue
		}
		items = append(items, types.SoftwareItem{
			Name:          module,
			Version:       version,
			Source:        "go_module",
			InstalledPath: path,
		})
	}
	return dedupeByNameSource(items), nil
}

// ── Go: go.mod ────────────────────────────────────────────────────────────────
// Parses require blocks (direct and indirect) and single-line require statements.

func parseGoMod(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	scanner := bufio.NewScanner(strings.NewReader(string(b)))

	inRequire := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}

		if trimmed == "require (" {
			inRequire = true
			continue
		}
		if inRequire && trimmed == ")" {
			inRequire = false
			continue
		}

		if inRequire {
			// Line inside require block: "module version [// indirect]"
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				source := "go_module"
				if strings.Contains(trimmed, "// indirect") {
					source = "go_module_indirect"
				}
				items = append(items, types.SoftwareItem{
					Name:          parts[0],
					Version:       parts[1],
					Source:        source,
					InstalledPath: path,
				})
			}
			continue
		}

		// Single-line require: "require module version [// indirect]"
		if strings.HasPrefix(trimmed, "require ") {
			rest := strings.TrimPrefix(trimmed, "require ")
			parts := strings.Fields(rest)
			if len(parts) >= 2 {
				source := "go_module"
				if strings.Contains(trimmed, "// indirect") {
					source = "go_module_indirect"
				}
				items = append(items, types.SoftwareItem{
					Name:          parts[0],
					Version:       parts[1],
					Source:        source,
					InstalledPath: path,
				})
			}
		}
	}
	return dedupeByNameSource(items), nil
}
