export type Severity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "fixed" | "rotated" | "removed_active";

export interface ValidateAllResult {
  dispatched: boolean;
  request_id?: string;
  message: string;
}
export type Category =
  | "cloud" | "vcs" | "payment" | "database" | "saas" | "ai" | "crypto" | "auth" | "generic";

export interface Machine {
  id: string;
  hostname: string;
  username: string;
  os: string;
  first_seen: string;
  last_seen: string;
  scan_count: number;
  open_critical: number;
  open_high: number;
  open_medium: number;
  open_low: number;
  total_open: number;
  agent_version?: string;
  fda_granted?: boolean | null;
  /** Per-binary PPPC grants (agents 1.4.38+). Undefined on older agents. */
  fda_detail?: Record<string, boolean> | null;
  agent_status?: string;
}

export interface Finding {
  id: string;
  scan_id: string;
  machine_id: string;
  hostname: string;
  username: string;
  pattern_id: string;
  pattern_name: string;
  severity: Severity;
  category: Category;
  source_type: "machine" | "git";
  file_path: string;
  file_paths?: string[];
  line_number: number | null;
  value_hash: string;
  value_preview: string;
  context_line: string | null;
  verified_active: boolean | null;
  ssh_has_passphrase: boolean | null;
  first_seen: string;
  last_seen: string;
  status: FindingStatus;
  remediated_at: string | null;
  notes: string | null;
  commit_hash: string | null;
  commit_author: string | null;
  commit_date: string | null;
  blast_radius: string | null;
  remediation: string | null;
}

export interface SoftwareItem {
  name: string;
  version: string;
  source: string;
  sources?: string[];        // set on machine software endpoint (deduped); absent on search results
  installed_path?: string;
  installed_paths?: string[]; // set on machine software endpoint (deduped)
  extension_id?: string;
  bundle_identifier?: string;
  has_lifecycle_scripts?: boolean;
  hostname: string;
  username: string;
  machine_id: string;
  synced_at: string;
}

export interface SoftwareSource {
  source: string;
  total: number;
  machines: number;
}

export interface SoftwareStats {
  total_packages: number;
  machines_with_inventory: number;
  by_source: SoftwareSource[];
  suspicious_launchd: number;
}


export interface Stats {
  total_machines: number;
  scanned_last_7d: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  machine_findings: number;
  git_findings: number;
  removed_active_count: number;
  rotated_count: number;
  /** Open findings whose credential was exercised and answered. null (not 0)
   *  when the aggregate failed — "0 live" must never be rendered from an error,
   *  because it reads as "clean" rather than "unknown". */
  live_findings: number | null;
  live_machines: number | null;
  findings_by_category: Record<string, number>;
  /** `id` is pattern_id — what the findings filter actually takes. */
  top_finding_types: Array<{ id?: string; name: string; count: number }>;
}

// ── Impact Analysis ──────────────────────────────────────────────────────────
// Response shape of GET /api/impact/lookup. Fields mirror the columns the
// endpoint selects from `software`, `findings` and `machines`.

export interface ImpactMachine {
  machine_id: string;
  hostname: string;
  username: string;
  /** One machine can carry the same package at several paths / from several
   *  sources, so these are merged per machine rather than one row per install. */
  versions: string[];
  sources: string[];
  installed_paths: string[];
  last_seen: string;
  fda_granted: boolean;
  fda_detail?: Record<string, boolean> | null;
  secret_count: number;
}

export interface ImpactSecret {
  finding_id: string;
  machine_id: string;
  hostname: string;
  severity: Severity;
  category: string;
  pattern_name: string;
  file_path: string;
  line_number: number | null;
  value_preview: string;
  /** 'machine' = a file on disk; 'git' = committed to history (harder to remediate). */
  source_type: "machine" | "git";
  verified_active: boolean;
  first_seen: string;
}

export interface ImpactResult {
  query: { name: string; ecosystem: string; version: string };
  /** Which ecosystems the name actually matched. Populated when the request
   *  ecosystem was unknown and the search was therefore widened. */
  matched_ecosystems: string[];
  /** Scope of the answer — "not found" is only meaningful with this alongside. */
  coverage: { machines_with_inventory: number; machines_total: number };
  machines: ImpactMachine[];
  secrets: ImpactSecret[];
}

// ── Agent version channels ───────────────────────────────────────────────────
export interface RolloutInfo {
  stable_channel: string;
  beta_channel: string;
  rollout_pct: number;
  beta_machine_count: number;
  fleet: {
    total: number;
    on_stable: number;
    on_beta: number;
    by_version: Record<string, number>;
  };
}

export interface SoftwareOverview {
  total_packages: number;
  machines_with_inventory: number;
  distinct_sources: number;
  ai_surface: number;
  editor_extensions: number;
  browser_extensions: number;
  by_bucket: Record<string, number>;
}

export type SoftwareBucket = "ai" | "editor" | "browser" | "package";

/** One row per machine from /api/software/totals — the whole fleet, so the
 *  dashboard can rank by package count before slicing to a page. */
/** One row from /api/software/top — a package ranked by how many endpoints
 *  carry it, which is the question a flat install list cannot answer. */
export interface TopSoftware {
  name: string;
  sources: string[];
  machines: number;
  installs: number;
}

export interface SoftwareTotal {
  machine_id: string;
  total: number;
  sources: number;
}

export interface RecentPackage {
  name: string;
  version: string;
  source: string;
  machine_id: string;
  hostname: string | null;
  first_seen: string;
  bucket: SoftwareBucket;
}

/** Every paginated list endpoint returns this envelope. */
export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/** Fleet-wide pending/fulfilled counts for one rescan scope. */
export interface ScanQueueScope {
  scope: string;
  pending: number;
  fulfilled: number;
}

/** One machine's row in the fleet scan queue. */
export interface ScanQueueEntry {
  machine_id: string;
  hostname: string | null;
  scope: string;
  requested_at: string;
  /** null => endpoint has never reported. */
  last_seen: string | null;
  agent_version: string | null;
}

export interface ScanQueue {
  by_scope: ScanQueueScope[];
  pending: ScanQueueEntry[];
  /** The true count — independent of how many rows `pending` carries, since
   *  that list is capped. Never derive this from `pending.length`. */
  total_pending: number;
  recent_fulfilled: ScanQueueEntry[];
}

export interface SoftwareActivityRow {
  machine_id: string;
  hostname: string;
  agent_version: string | null;
  /** null when not computable — never 0. */
  touched: number | null;
  /** null whenever first_seen_available is false. */
  new: number | null;
  removed: number;
  last_write: string | null;
}

export interface SoftwareActivityTotals {
  machines: number;
  touched: number | null;
  new: number | null;
  removed: number;
}

export interface SoftwareActivity {
  window_hours: number;
  /** False until the schema v6 migration lands and backfills first_seen. */
  first_seen_available: boolean;
  totals: SoftwareActivityTotals;
  machines: SoftwareActivityRow[];
}
