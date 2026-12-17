package lockfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"sandwalk/internal/types"
)

// collectMCP probes all known MCP config file locations for a given user home
// directory and returns discovered MCP server entries as SoftwareItems.
func collectMCP(home string) []types.SoftwareItem {
	probes := []string{
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".claude", ".mcp.json"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(home, ".mcp.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, "mcp.json"),
		filepath.Join(home, "mcp_settings.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), // Linux
		// Cline (saoudrizwan.claude-dev) — most-installed AI coding VS Code extension
		filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage",
			"saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
		filepath.Join(home, ".config", "Code", "User", "globalStorage",
			"saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), // Linux
		// Roo Code (roo-cline fork)
		filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage",
			"rooveterinaryinc.roo-cline", "settings", "cline_mcp_settings.json"),
	}

	var all []types.SoftwareItem
	for _, path := range probes {
		items := parseMCPConfig(path)
		all = append(all, items...)
	}

	// Claude Code plugin marketplace installs MCP servers into ~/.claude/plugins/.
	// Each plugin directory may contain a .mcp.json or package.json describing
	// the server. Walk both the marketplaces/ and the cache/ subdirectory —
	// cache/ holds plugins installed directly by name (e.g. example-org/example-plugin) rather
	// than via a marketplace repo clone, so they are absent from marketplaces/.
	for _, subdir := range []string{"marketplaces", "cache"} {
		dir := filepath.Join(home, ".claude", "plugins", subdir)
		all = append(all, walkMCPPluginsDir(dir, 0)...)
	}

	return all
}

// walkMCPPluginsDir recursively walks a plugins directory looking for *.mcp.json
// files and extracts MCP server entries. Depth-limited to 6 to avoid runaway walks.
func walkMCPPluginsDir(dir string, depth int) []types.SoftwareItem {
	if depth > 6 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var all []types.SoftwareItem
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			all = append(all, walkMCPPluginsDir(path, depth+1)...)
			continue
		}
		if strings.HasSuffix(e.Name(), ".mcp.json") || e.Name() == "mcp.json" {
			all = append(all, parseMCPConfig(path)...)
		}
	}
	return all
}

// parseMCPConfig reads a single MCP config file and extracts server entries.
// Deliberately drops env block values to avoid capturing secrets.
func parseMCPConfig(path string) []types.SoftwareItem {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil
	}

	var servers map[string]json.RawMessage

	// Detect envelope format
	if v, ok := raw["mcpServers"]; ok {
		json.Unmarshal(v, &servers)
	} else if v, ok := raw["servers"]; ok {
		json.Unmarshal(v, &servers)
	} else {
		// Flat format: top-level keys are server IDs if they have command/url
		servers = raw
	}

	if len(servers) == 0 {
		return nil
	}

	// .claude.json also has per-project scopes under projects.<dir>.mcpServers
	if v, ok := raw["projects"]; ok {
		var projects map[string]map[string]json.RawMessage
		if json.Unmarshal(v, &projects) == nil {
			for _, proj := range projects {
				if ms, ok := proj["mcpServers"]; ok {
					var projServers map[string]json.RawMessage
					if json.Unmarshal(ms, &projServers) == nil {
						for k, v := range projServers {
							servers[k] = v
						}
					}
				}
			}
		}
	}

	var items []types.SoftwareItem
	for serverID, raw := range servers {
		var entry struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
			URL     string   `json:"url"`
			// Deliberately skip: env (may contain secrets)
		}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		// Must have command or url to be a real server entry
		if entry.Command == "" && entry.URL == "" {
			continue
		}

		name, version := mcpPackageName(serverID, entry.Command, entry.Args, entry.URL)
		if name == "" {
			continue
		}

		items = append(items, types.SoftwareItem{
			Name:          name,
			Version:       version,
			Source:        "mcp_server",
			ExtensionID:   serverID,
			InstalledPath: path,
		})
	}
	return items
}

// mcpPackageName extracts a meaningful package name from an MCP server entry.
// Supports: npx, uvx, python -m, docker run, plain binary.
// IMPORTANT: does not record env block values.
func mcpPackageName(serverID, command string, args []string, url string) (name, version string) {
	// Remote HTTP/SSE server — use the server ID as name
	if url != "" || command == "" {
		if url != "" {
			// Strip credentials/query from URL
			if idx := strings.Index(url, "://"); idx >= 0 {
				rest := url[idx+3:]
				if si := strings.Index(rest, "/"); si >= 0 {
					rest = rest[:si]
				}
				return "mcp-remote:" + rest, ""
			}
		}
		return serverID, ""
	}

	allArgs := append([]string{command}, args...)

	switch command {
	case "npx":
		// npx [-y] [-p <pkg>] [@scope/]package[@version]
		// Use an explicit index loop: i++ inside a range loop is a no-op in Go
		// because the range iterator advances its own counter independently.
		for i := 1; i < len(allArgs); i++ {
			a := allArgs[i]
			if a == "-y" || a == "--yes" {
				continue
			}
			if a == "-p" {
				i++ // correctly skips the package name after -p in an index loop
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			// This is the target package arg.
			pkg, ver := splitAtLastAt(a)
			if pkg == "" {
				pkg = a
			}
			return pkg, ver
		}

	case "uvx", "pipx":
		// uvx mcp-server-time
		for _, a := range allArgs[1:] {
			if !strings.HasPrefix(a, "-") {
				pkg, ver := splitAtLastAt(a)
				if pkg == "" {
					pkg = a
				}
				return pkg, ver
			}
		}

	case "python", "python3":
		// python -m module.server
		for i, a := range allArgs[1:] {
			if a == "-m" && i+2 < len(allArgs) {
				return "python:" + allArgs[i+2], ""
			}
		}

	case "docker":
		// docker run [flags] image:tag
		if len(allArgs) > 1 && allArgs[1] == "run" {
			for _, a := range allArgs[2:] {
				if strings.HasPrefix(a, "-") {
					continue
				}
				// This is the image
				if idx := strings.LastIndex(a, ":"); idx > 0 {
					return a[:idx], a[idx+1:]
				}
				return a, ""
			}
		}

	case "uv":
		// uv run --from package entry
		for i, a := range allArgs[1:] {
			if a == "--from" && i+2 < len(allArgs) {
				return allArgs[i+2], ""
			}
		}
	}

	// Fallback: use the server ID as the name
	return serverID, ""
}
