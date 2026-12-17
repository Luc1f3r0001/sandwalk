package lockfile

import (
	"encoding/json"
	"os"
	"path/filepath"

	"sandwalk/internal/types"
)

// ParseSkillsLock is the exported version for use by the watcher.
func ParseSkillsLock(path string) ([]types.SoftwareItem, error) {
	return parseSkillsLock(path)
}

// ParseSwiftPM is the exported version for use by the watcher.
func ParseSwiftPM(path string) ([]types.SoftwareItem, error) {
	return parseSwiftPM(path)
}

// parseSkillsLock parses AI agent skill manager lock files.
// Covers: ~/.agents/.skill-lock.json (global) and project-local skills-lock.json.
// Schema supports v1 and v3 formats.
func parseSkillsLock(path string) ([]types.SoftwareItem, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var lock struct {
		Version int                    `json:"version"`
		Skills  map[string]skillEntry  `json:"skills"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	for alias, skill := range lock.Skills {
		name := skill.Source
		if name == "" {
			name = alias
		}
		if skill.SourceType == "local" {
			name = alias // don't leak local paths
		}
		version := skill.Ref
		if version == "" {
			version = "latest"
		}
		items = append(items, types.SoftwareItem{
			Name:          name,
			Version:       version,
			Source:        "agent_skill",
			ExtensionID:   alias, // local alias
			InstalledPath: filepath.Dir(path),
		})
	}
	return items, nil
}

type skillEntry struct {
	Source     string `json:"source"`
	SourceType string `json:"sourceType"` // github|mintlify|huggingface|local
	Ref        string `json:"ref"`
	SkillPath  string `json:"skillPath"`
}

// collectAgentSkills probes known global skill lock file paths and the
// Claude Code plugin cache directory (where plugins installed by name live).
func collectAgentSkills(home string) []types.SoftwareItem {
	probes := []string{
		filepath.Join(home, ".agents", ".skill-lock.json"),
		filepath.Join(home, ".local", "state", "skills", ".skill-lock.json"),
	}
	var all []types.SoftwareItem
	for _, path := range probes {
		items, err := parseSkillsLock(path)
		if err == nil {
			all = append(all, items...)
		}
	}
	// Also collect plugins installed directly by name into the Claude Code cache.
	// These live at ~/.claude/plugins/cache/<org>/<plugin>/<version>/
	// and are not present in the marketplaces/ directory walked by collectMCP.
	all = append(all, collectCachedPluginSkills(home)...)
	return all
}

// collectCachedPluginSkills walks ~/.claude/plugins/cache/ looking for
// plugin.json manifests. Each manifest contributes one agent_skill entry
// so Sandwalk surfaces plugins installed directly (e.g. example-org/example-plugin) even
// when they lack a marketplace repo clone under marketplaces/.
func collectCachedPluginSkills(home string) []types.SoftwareItem {
	cacheDir := filepath.Join(home, ".claude", "plugins", "cache")
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil
	}

	var all []types.SoftwareItem
	for _, org := range entries {
		if !org.IsDir() {
			continue
		}
		orgDir := filepath.Join(cacheDir, org.Name())
		plugins, err := os.ReadDir(orgDir)
		if err != nil {
			continue
		}
		for _, plugin := range plugins {
			if !plugin.IsDir() {
				continue
			}
			pluginDir := filepath.Join(orgDir, plugin.Name())
			// Versions are subdirectories; pick the newest (last alphabetically)
			versions, err := os.ReadDir(pluginDir)
			if err != nil {
				continue
			}
			var latestDir string
			for _, v := range versions {
				if v.IsDir() {
					latestDir = filepath.Join(pluginDir, v.Name())
				}
			}
			if latestDir == "" {
				continue
			}
			manifestPath := filepath.Join(latestDir, ".claude-plugin", "plugin.json")
			b, err := os.ReadFile(manifestPath)
			if err != nil {
				continue
			}
			var manifest struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if err := json.Unmarshal(b, &manifest); err != nil {
				continue
			}
			name := manifest.Name
			if name == "" {
				name = org.Name() + "/" + plugin.Name()
			}
			version := manifest.Version
			if version == "" {
				// Use the directory name as the version (e.g. "4.0.1")
				version = filepath.Base(latestDir)
			}
			all = append(all, types.SoftwareItem{
				Name:          org.Name() + "/" + name,
				Version:       version,
				Source:        "agent_skill",
				InstalledPath: latestDir,
			})
		}
	}
	return all
}

// parseSwiftPM parses Swift Package Manager Package.resolved files.
// Supports v1 and v2 format.
func parseSwiftPM(path string) ([]types.SoftwareItem, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// Try v2 format first: {"pins": [...]}
	var v2 struct {
		Pins []struct {
			Identity string `json:"identity"`
			Location string `json:"location"`
			State    struct {
				Version  string `json:"version"`
				Revision string `json:"revision"`
			} `json:"state"`
		} `json:"pins"`
	}
	if json.Unmarshal(b, &v2) == nil && len(v2.Pins) > 0 {
		var items []types.SoftwareItem
		for _, pin := range v2.Pins {
			ver := pin.State.Version
			if ver == "" {
				ver = pin.State.Revision[:min(8, len(pin.State.Revision))]
			}
			items = append(items, types.SoftwareItem{
				Name:          pin.Identity,
				Version:       ver,
				Source:        "swift_package",
				InstalledPath: filepath.Dir(path),
			})
		}
		return items, nil
	}

	// Try v1 format: {"object": {"pins": [...]}}
	var v1 struct {
		Object struct {
			Pins []struct {
				Package       string `json:"package"`
				RepositoryURL string `json:"repositoryURL"`
				State         struct {
					Version  string `json:"version"`
					Revision string `json:"revision"`
				} `json:"state"`
			} `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(b, &v1) == nil && len(v1.Object.Pins) > 0 {
		var items []types.SoftwareItem
		for _, pin := range v1.Object.Pins {
			ver := pin.State.Version
			if ver == "" {
				ver = pin.State.Revision[:min(8, len(pin.State.Revision))]
			}
			items = append(items, types.SoftwareItem{
				Name:          pin.Package,
				Version:       ver,
				Source:        "swift_package",
				InstalledPath: filepath.Dir(path),
			})
		}
		return items, nil
	}

	return nil, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// parseBunLockBinary is called for bun.lockb (binary format, Bun v0.x).
// We cannot parse the binary format — emit nothing, the full scan
// will handle node_modules/ via CollectInstalled instead.
func parseBunLockBinary(_ string) ([]types.SoftwareItem, error) {
	return nil, nil
}
