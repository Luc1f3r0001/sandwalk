package lockfile

import (
	"encoding/json"
	"os"
	"strings"

	"sandwalk/internal/types"
)

// parsePodfileLock parses CocoaPods Podfile.lock files.
// Format:
//
//	PODS:
//	  - Alamofire (5.8.0)
//	  - Charts (5.1.0):
//	    - Charts/Core (= 5.1.0)
func parsePodfileLock(path string) ([]types.SoftwareItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var items []types.SoftwareItem
	inPods := false
	for _, line := range strings.Split(string(data), "\n") {
		if line == "PODS:" {
			inPods = true
			continue
		}
		if inPods && (line == "" || (len(line) > 0 && line[0] != ' ')) {
			break // end of PODS block
		}
		if !inPods {
			continue
		}
		// Direct pod lines: "  - Name (version)" or "  - Name (version):"
		trimmed := strings.TrimLeft(line, " ")
		if !strings.HasPrefix(trimmed, "- ") {
			continue
		}
		// Skip sub-spec lines (deeper indentation — 4+ spaces before -)
		if len(line)-len(strings.TrimLeft(line, " ")) > 2 {
			continue
		}
		rest := strings.TrimPrefix(trimmed, "- ")
		rest = strings.TrimSuffix(rest, ":") // remove trailing colon for pods with deps
		openParen := strings.LastIndex(rest, " (")
		if openParen < 0 {
			continue
		}
		name := rest[:openParen]
		ver := strings.Trim(rest[openParen+2:], "()")
		if name == "" || ver == "" {
			continue
		}
		items = append(items, types.SoftwareItem{
			Name:    name,
			Version: ver,
			Source:  "cocoapods",
		})
	}
	return items, nil
}

// parsePubspecLock parses Dart/Flutter pubspec.lock files.
// Format (YAML subset):
//
//	packages:
//	  http:
//	    dependency: "direct main"
//	    version: "1.2.2"
func parsePubspecLock(path string) ([]types.SoftwareItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var items []types.SoftwareItem
	inPackages := false
	currentPkg := ""
	for _, line := range strings.Split(string(data), "\n") {
		if line == "packages:" {
			inPackages = true
			continue
		}
		if !inPackages {
			continue
		}
		// Package name: 2-space indented key with no leading spaces beyond 2
		if len(line) >= 3 && line[0] == ' ' && line[1] == ' ' && line[2] != ' ' {
			currentPkg = strings.TrimRight(strings.TrimSpace(line), ":")
			continue
		}
		// version field: 4-space indented
		if currentPkg != "" && strings.HasPrefix(line, "    version:") {
			ver := strings.TrimSpace(strings.TrimPrefix(line, "    version:"))
			ver = strings.Trim(ver, `"'`)
			if ver != "" {
				items = append(items, types.SoftwareItem{
					Name:    currentPkg,
					Version: ver,
					Source:  "dart_pub",
				})
			}
			currentPkg = ""
		}
	}
	return items, nil
}

// parseFlakeLock parses Nix flake.lock files.
// Format: JSON with a "nodes" map; each node (except "root") has a "locked" block.
func parseFlakeLock(path string) ([]types.SoftwareItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lock struct {
		Nodes map[string]struct {
			Locked *struct {
				Rev          string `json:"rev"`
				Type         string `json:"type"`
				Owner        string `json:"owner"`
				Repo         string `json:"repo"`
				LastModified int64  `json:"lastModified"`
			} `json:"locked"`
		} `json:"nodes"`
		Root string `json:"root"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var items []types.SoftwareItem
	for name, node := range lock.Nodes {
		if name == lock.Root || name == "root" || node.Locked == nil {
			continue
		}
		// Use rev as version; fall back to repo name
		ver := node.Locked.Rev
		if len(ver) > 12 {
			ver = ver[:12] // truncate long git SHAs
		}
		pkgName := name
		if node.Locked.Owner != "" && node.Locked.Repo != "" {
			pkgName = node.Locked.Owner + "/" + node.Locked.Repo
		}
		items = append(items, types.SoftwareItem{
			Name:    pkgName,
			Version: ver,
			Source:  "nix_flake",
		})
	}
	return items, nil
}
