// Package config loads agent configuration and the central policy fetched from
// the API Gateway, and maps policy fields onto Kingfisher behavior.
package config

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	apiGateway       = "https://api.sandwalk.example.com"
	defaultServer    = apiGateway
	defaultDashboard = "https://dashboard.sandwalk.example.com"
)

// InventoryQuery is one osquery SQL query to run during inventory collection.
// Fetched from the policy endpoint so new tables can be added without a new pkg.
type InventoryQuery struct {
	Name           string `json:"name"`
	SQL            string `json:"sql"`
	DiscoveryTable string `json:"discovery_table"` // if set, run discovery check first
	// Sources lists every `source` value this query can emit. It exists so the
	// agent can tell "this source is genuinely empty now" apart from "this
	// query failed, so I cannot see this source" — the first is reapable, the
	// second must never be.
	//
	// Source is read off the osquery ROW (r["source"]), not the query config,
	// so a failed query gives no clue what it would have produced. Without a
	// declaration the only safe assumption is that we did not enumerate it, so
	// an undeclared source is never reaped. Declaring more sources here (this
	// is fetched from the S3 policy) turns reaping on for them with no new pkg.
	Sources []string `json:"sources,omitempty"`
}

// InventoryConfig controls software inventory behaviour — all fields are optional
// with sensible defaults so old policy JSONs continue to work unchanged.
type InventoryConfig struct {
	// Watcher toggles — which package manager signal files to watch in real-time.
	WatcherNPMEnabled  *bool `json:"watcher_npm_enabled"`  // default true
	WatcherPipEnabled  *bool `json:"watcher_pip_enabled"`  // default true
	WatcherBrewEnabled *bool `json:"watcher_brew_enabled"` // default true
	WatcherGoEnabled   *bool `json:"watcher_go_enabled"`   // default true

	// CollectInstalledNPM controls whether full/baseline scan checks node_modules.
	CollectInstalledNPM *bool `json:"collect_installed_npm"` // default true

	// CollectGoModules controls whether full/baseline scan walks go.sum files.
	CollectGoModules *bool `json:"collect_go_modules"` // default true

	// MaxNodeModulesDepth is how deep into project trees we look for lock files.
	MaxNodeModulesDepth *int `json:"max_node_modules_depth"` // default 8

	// BatchSize is the number of software items per inventory POST to API Gateway.
	BatchSize *int `json:"inventory_batch_size"` // default 500

	// ExtraMCPPaths are additional paths to probe for MCP server configs.
	ExtraMCPPaths []string `json:"extra_mcp_paths"`
}

// Policy mirrors the JSON under "policies" returned by the config endpoint.
type Policy struct {
	Version                string                   `json:"version"`
	ExcludeDetectors       []string                 `json:"exclude_detectors"`
	ExcludePaths           []string                 `json:"exclude_paths"`
	VerifyCredentials      bool                     `json:"verify_credentials"`
	SSHRequireNoPassphrase bool                     `json:"ssh_require_no_passphrase"`
	GitRequireVerified     bool                     `json:"git_require_verified"`
	Patterns               map[string]patternToggle `json:"patterns"`
	InventoryQueries       []InventoryQuery         `json:"inventory_queries"`
	Inventory              InventoryConfig          `json:"inventory"`
	// SkipAWSAccounts are AWS account IDs whose keys are never validated:
	// canary-token accounts, where the validation call itself sets off the
	// canary. Keys from these accounts are still detected, never sent to AWS.
	SkipAWSAccounts []string `json:"skip_aws_accounts"`
}

type patternToggle struct {
	Enabled bool `json:"enabled"`
}

// configResponse is the full body from /sandwalk/config.
type configResponse struct {
	LatestVersion string `json:"latest_version"`
	NeedsUpdate   bool   `json:"needs_update"`
	DownloadURL   string `json:"download_url"`
	Policies      Policy `json:"policies"`
}

// Config is the agent's runtime configuration.
type Config struct {
	ServerURL    string // upload target (API Gateway)
	DashboardURL string // rescan / validate-all polling
	AgentKey     string
	MachineID    string // stable UUID sent on every config/policy request for beta routing

	mu     sync.RWMutex
	policy Policy
}

// Load builds a Config from the environment.
func Load() *Config {
	c := &Config{
		ServerURL:    env("SCANNER_SERVER_URL", defaultServer),
		DashboardURL: env("DASHBOARD_URL", defaultDashboard),
		AgentKey:     os.Getenv("AGENT_KEY"),
	}
	// Sensible defaults until the first policy fetch succeeds.
	c.policy = Policy{
		VerifyCredentials:      true,
		SSHRequireNoPassphrase: true,
		GitRequireVerified:     true,
	}
	return c
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// FetchPolicy queries the config endpoint and stores the policy. It also returns
// update info (latest version, needs-update, download URL) for the updater.
func (c *Config) FetchPolicy(currentVersion string) (latest string, needsUpdate bool, downloadURL string, err error) {
	req, err := http.NewRequest("GET", apiGateway+"/sandwalk/config?version="+currentVersion, nil)
	if err != nil {
		return "", false, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.AgentKey)
	req.Header.Set("X-Machine-ID", c.MachineID)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false, "", fmt.Errorf("config endpoint returned HTTP %d", resp.StatusCode)
	}

	var cr configResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return "", false, "", err
	}
	c.mu.Lock()
	c.policy = cr.Policies
	c.mu.Unlock()
	return cr.LatestVersion, cr.NeedsUpdate, cr.DownloadURL, nil
}

// ---- Policy accessors (used to drive Kingfisher) ----

// DisabledPatterns returns the set of our pattern IDs disabled by policy.
func (c *Config) DisabledPatterns() map[string]bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := map[string]bool{}
	for id, tog := range c.policy.Patterns {
		if !tog.Enabled {
			out[id] = true
		}
	}
	return out
}

// ExcludePaths returns absolute path prefixes to skip during the filesystem walk.
func (c *Config) ExcludePaths() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.policy.ExcludePaths...)
}

// Validate reports whether live credential validation is enabled.
func (c *Config) Validate() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policy.VerifyCredentials
}

// SkipAWSAccounts returns the canary AWS account IDs whose keys must never be
// validated. Only well-formed 12-digit IDs are returned, trimmed and
// deduplicated, so a typo in the policy cannot reach Kingfisher's command line.
func (c *Config) SkipAWSAccounts() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := []string{}
	seen := map[string]bool{}
	for _, a := range c.policy.SkipAWSAccounts {
		a = strings.TrimSpace(a)
		if len(a) != 12 || seen[a] || strings.Trim(a, "0123456789") != "" {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// SSHRequireNoPassphrase reports whether passphrase-protected SSH keys should be
// dropped (only passphrase-less keys are reported).
func (c *Config) SSHRequireNoPassphrase() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policy.SSHRequireNoPassphrase
}

// PolicyVersion returns the currently applied policy version.
func (c *Config) PolicyVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policy.Version
}

// InventoryQueries returns the osquery SQL queries to run during inventory collection.
func (c *Config) InventoryQueries() []InventoryQuery {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]InventoryQuery(nil), c.policy.InventoryQueries...)
}

func boolVal(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func intVal(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

// WatcherNPMEnabled reports whether the FSEvents watcher should detect npm installs.
func (c *Config) WatcherNPMEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.WatcherNPMEnabled, true)
}

// WatcherPipEnabled reports whether the FSEvents watcher should detect pip installs.
func (c *Config) WatcherPipEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.WatcherPipEnabled, true)
}

// WatcherBrewEnabled reports whether the FSEvents watcher should detect Homebrew installs.
func (c *Config) WatcherBrewEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.WatcherBrewEnabled, true)
}

// WatcherGoEnabled reports whether the FSEvents watcher should detect Go module changes.
func (c *Config) WatcherGoEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.WatcherGoEnabled, true)
}

// CollectInstalledNPM reports whether full/baseline scan should check node_modules.
func (c *Config) CollectInstalledNPM() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.CollectInstalledNPM, true)
}

// CollectGoModules reports whether full/baseline scan should walk go.sum files.
func (c *Config) CollectGoModules() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return boolVal(c.policy.Inventory.CollectGoModules, true)
}

// MaxNodeModulesDepth returns how deep into project trees to walk for lock files.
func (c *Config) MaxNodeModulesDepth() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return intVal(c.policy.Inventory.MaxNodeModulesDepth, 8)
}

// InventoryBatchSize returns the number of software items per inventory POST.
func (c *Config) InventoryBatchSize() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return intVal(c.policy.Inventory.BatchSize, 500)
}

// ExtraMCPPaths returns additional MCP config paths to probe per user.
func (c *Config) ExtraMCPPaths() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.policy.Inventory.ExtraMCPPaths...)
}
