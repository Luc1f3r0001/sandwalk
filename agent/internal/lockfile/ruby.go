package lockfile

import (
	"bufio"
	"strings"

	"sandwalk/internal/types"
)

// ── Ruby: Gemfile.lock ───────────────────────────────────────────────────────
// Bundler lock file. Top-level gem entries are at exactly 4-space indent.
// 6+-space lines are transitive deps — skipped.
// Sections: GEM, GIT, PATH each have a specs: block.

func parseGemfileLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	scanner := bufio.NewScanner(strings.NewReader(string(b)))

	inSpecs := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" {
			// Blank lines appear within specs: blocks between GIT/PATH/GEM sections.
			// Don't reset inSpecs — only a non-indented section header does that.
			continue
		}
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		// A non-indented, non-blank line is a section header (GEM, GIT, PATH,
		// BUNDLED WITH, DEPENDENCIES, RUBY VERSION) — exit the specs block.
		if len(line) == len(trimmed) {
			inSpecs = false
			continue
		}
		if !inSpecs {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))
		// 4-space = top-level spec; 6+ = transitive dep (skip)
		if indent != 4 {
			continue
		}

		// Format: "    name (version)"
		if idx := strings.Index(trimmed, " ("); idx > 0 {
			name := trimmed[:idx]
			ver := strings.TrimSuffix(trimmed[idx+2:], ")")
			// Strip platform from version like "1.2.3-x86_64-linux"
			if di := strings.Index(ver, "-"); di > 0 {
				// Only strip if it looks like a platform suffix
				candidate := ver[:di]
				if isVersionLike(candidate) {
					ver = candidate
				}
			}
			items = append(items, types.SoftwareItem{
				Name:          name,
				Version:       ver,
				Source:        "ruby_gem",
				InstalledPath: path,
			})
		}
	}
	return dedupeByNameSource(items), nil
}

func isVersionLike(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}
