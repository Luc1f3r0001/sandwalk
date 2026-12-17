// Package types holds data structures shared across the agent.
package types

// Finding is the normalized representation of a detected secret, matching the
// dashboard's /sandwalk/findings payload schema exactly so the server/DB/UI are unchanged.
type Finding struct {
	PatternID        string   `json:"pattern_id"`
	PatternName      string   `json:"pattern_name"`
	Severity         string   `json:"severity"`
	Category         string   `json:"category"`
	SourceType       string   `json:"source_type"` // "machine" | "git"
	FilePath         string   `json:"file_path"`
	FilePaths        []string `json:"file_paths,omitempty"`
	LineNumber       int      `json:"line_number"`
	ValueHash        string   `json:"value_hash"`
	ValuePreview     string   `json:"value_preview"`
	ContextLine      string   `json:"context_line,omitempty"`
	VerifiedActive   *bool    `json:"verified_active"` // true=active, false=rotated, nil=unverified
	SSHHasPassphrase *bool    `json:"ssh_has_passphrase,omitempty"`
	CommitHash       string   `json:"commit_hash,omitempty"`
	CommitAuthor     string   `json:"commit_author,omitempty"`
	CommitDate       string   `json:"commit_date,omitempty"`

	// Internal only — not serialized to the dashboard, used for lifecycle logic.
	Value string `json:"-"`
}

// MachineInfo identifies the host. Mirrors the v1 get_machine_info() shape.
type MachineInfo struct {
	MachineID    string `json:"machine_id"`
	Hostname     string `json:"hostname"`
	Username     string `json:"username"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	// FDAGranted is the Full Disk Access self-check result: true=granted,
	// false=denied (TCC EPERM), nil=could not determine. A root daemon never
	// gets a TCC prompt, so this is the only reliable signal the MDM PPPC is live.
	//
	// It is the AND of every binary in FDADetail, not just the daemon's own
	// access. The PPPC profile grants three binaries — sandwalk, kingfisher and
	// osqueryi — and they can be scoped independently by MDM. The old check
	// probed only the daemon, so osqueryi silently losing its grant would have
	// left this reporting true while software inventory quietly degraded to
	// whatever is readable without FDA.
	FDAGranted *bool `json:"fda_granted,omitempty"`
	// FDADetail names which binary holds which grant, so a false FDAGranted is
	// actionable rather than just alarming. Keys are the binary basenames.
	FDADetail map[string]bool `json:"fda_detail,omitempty"`
}

// SoftwareItem is one installed package entry in the software inventory.
type SoftwareItem struct {
	Name                string `json:"name"`
	Version             string `json:"version"`
	Source              string `json:"source"`
	BundleIdentifier    string `json:"bundle_identifier,omitempty"`
	ExtensionID         string `json:"extension_id,omitempty"`
	InstalledPath       string `json:"installed_path,omitempty"`
	HasLifecycleScripts bool   `json:"has_lifecycle_scripts,omitempty"`
}

// LaunchdItem is one LaunchDaemon/Agent persistence entry.
type LaunchdItem struct {
	Label     string `json:"label"`
	Program   string `json:"program,omitempty"`
	RunAtLoad bool   `json:"run_at_load"`
	KeepAlive bool   `json:"keep_alive"`
	Username  string `json:"username,omitempty"`
	Path      string `json:"path,omitempty"`
}

// InventoryPayload is POSTed to /sandwalk/inventory.
type InventoryPayload struct {
	Machine  MachineInfo    `json:"machine"`
	Software []SoftwareItem `json:"software"`
	Launchd  []LaunchdItem  `json:"launchd,omitempty"`
	Flush    bool           `json:"flush,omitempty"`
	ScanID   string         `json:"scan_id,omitempty"`
	// Key-list protocol (1.4.35+). When both are set the server reaps by set
	// difference against Keys instead of sweeping on ScanID, and Software
	// carries only the rows it has not seen. omitempty keeps the wire format
	// byte-identical to the old protocol when unused, so a mixed fleet works.
	KeySource string   `json:"key_source,omitempty"`
	Keys      []string `json:"keys,omitempty"`
}

// InventoryReconcilePayload marks packages removed if not seen in this scan.
type InventoryReconcilePayload struct {
	MachineID        string   `json:"machine_id"`
	ScanID           string   `json:"scan_id"`
	CompletedSources []string `json:"completed_sources"`
	Action           string   `json:"action"` // "reconcile"
}

// ScanPayload is the body POSTed to /sandwalk/findings.
type ScanPayload struct {
	Machine             MachineInfo `json:"machine"`
	Scope               string      `json:"scope"`
	ScannedAt           string      `json:"scanned_at"`
	DurationMs          int         `json:"duration_ms"`
	DropHashes          []string    `json:"drop_hashes"`
	RemovedActiveHashes []string    `json:"removed_active_hashes,omitempty"`
	Findings            []Finding   `json:"findings"`
}
