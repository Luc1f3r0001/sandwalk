package lockfile

import (
	"encoding/json"
	"os"
	"path/filepath"

	"sandwalk/internal/types"
)

// ── Composer: composer.lock + vendor/composer/installed.json ─────────────────

type composerLock struct {
	Packages    []composerPkg `json:"packages"`
	PackagesDev []composerPkg `json:"packages-dev"`
}

type composerPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func parseComposerLock(path string) ([]types.SoftwareItem, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var lock composerLock
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}

	var items []types.SoftwareItem
	for _, pkg := range append(lock.Packages, lock.PackagesDev...) {
		if pkg.Name == "" {
			continue
		}
		items = append(items, types.SoftwareItem{
			Name:          pkg.Name,
			Version:       pkg.Version,
			Source:        "composer_pkg",
			InstalledPath: path,
		})
	}

	// Also probe vendor/composer/installed.json alongside composer.lock.
	// This is the installation receipt — what was actually unpacked on disk.
	installedPath := filepath.Join(filepath.Dir(path), "vendor", "composer", "installed.json")
	if extra, err := parseComposerInstalled(installedPath); err == nil {
		items = append(items, extra...)
	}

	return dedupeByNameSource(items), nil
}

// parseComposerInstalled reads vendor/composer/installed.json (v1 and v2 format).
func parseComposerInstalled(path string) ([]types.SoftwareItem, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// v2: {"packages": [...]}
	var v2 struct {
		Packages []composerPkg `json:"packages"`
	}
	if json.Unmarshal(b, &v2) == nil && len(v2.Packages) > 0 {
		var items []types.SoftwareItem
		for _, pkg := range v2.Packages {
			if pkg.Name != "" {
				items = append(items, types.SoftwareItem{
					Name:          pkg.Name,
					Version:       pkg.Version,
					Source:        "composer_installed",
					InstalledPath: filepath.Dir(path),
				})
			}
		}
		return items, nil
	}
	// v1: root array
	var v1 []composerPkg
	if json.Unmarshal(b, &v1) == nil && len(v1) > 0 {
		var items []types.SoftwareItem
		for _, pkg := range v1 {
			if pkg.Name != "" {
				items = append(items, types.SoftwareItem{
					Name:          pkg.Name,
					Version:       pkg.Version,
					Source:        "composer_installed",
					InstalledPath: filepath.Dir(path),
				})
			}
		}
		return items, nil
	}
	return nil, nil
}
