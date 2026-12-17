// Source grouping — collapses sub-variants into a single filter chip.
// Package rows still display their exact source type; only the chips are grouped.

// Map from canonical group label → raw source keys (non-prefix members)
const GROUP_MEMBERS: Record<string, string[]> = {
  // Every one of these is Python packages read from a different interpreter's
  // site-packages — user, pip, uv, pyenv, Homebrew-bundled, conda, and Apple's
  // /Library/Python. python_system was previously missing from this list, so it
  // fell through as a raw-key chip and read like a separate ecosystem.
  "Python":      ["python_packages", "pip", "python_uv", "python_brew_bundled", "conda_package", "python_pyenv", "python_system", "python_asdf", "python_mise"],
  "npm":         ["npm_packages", "npm_lockfile"],
  // Casks are GUI apps, formulae are CLI packages — different enough to keep
  // apart, and "Homebrew casks" is its own chip below.
  "Homebrew":    ["homebrew_formula", "homebrew_packages", "homebrew_dependency"],
  "Composer (PHP)": ["composer_pkg", "composer_installed"],
  "Docker images":  ["docker_image", "docker_container"],
  // Persistence mechanisms, not packages: what runs without anyone launching it.
  "Startup items":  ["agent", "daemon", "login_item", "startup_items", "launchd"],
  "pnpm/Yarn":   ["pnpm_lockfile", "yarn_lockfile", "bun_lockfile"],
};

// Sources that should roll up to a group via prefix match
const PREFIX_GROUPS: [prefix: string, label: string][] = [
  ["chrome_ext_",  "Chrome ext"],
  ["vscode_ext_",  "VS Code ext"],
  ["jetbrains_",   "JetBrains plugins"],
];

// AI-editor forks, split out of "VS Code extensions".
//
// They match the vscode_ext_ prefix but belong to the AI bucket, so leaving them
// inside the editor chip meant a chip selection could never line up with a
// bucket: clicking the AI card pre-selected a chip that also pulled in real
// VS Code extensions. Checked BEFORE the prefix groups for that reason.
const AI_EDITOR_LABEL = "AI editor ext";
const AI_EDITOR_MEMBERS = ["cursor_ext", "vscode_ext_cursor", "windsurf_ext", "vscode_ext_windsurf"];

// Display names for sources that are their own chip.
//
// Without this, an ungrouped source falls through to its raw database key and
// the row shows `pkg_receipt` next to `Homebrew` — half UI, half schema. Rules:
// the ecosystem's own name and casing (npm, CocoaPods, pub.dev), sentence case
// and plural for descriptive labels, never an underscore.
const SINGLE_LABELS: Record<string, string> = {
  npm_packages:   "npm",
  npm_lockfile:   "npm (lockfile)",
  pnpm_lockfile:  "pnpm",
  yarn_lockfile:  "Yarn",
  bun_lockfile:   "Bun",
  ruby_gem:       "RubyGems",
  go_module:      "Go modules",
  cargo_crate:    "Rust crates",
  cocoapods:      "CocoaPods",
  dart_pub:       "pub.dev",
  swift_package:  "Swift packages",
  nix_flake:      "Nix flakes",
  homebrew_cask:  "Homebrew casks",
  apps:           "Applications",
  macos_apps:     "Applications",
  // osquery package_receipts: a record that a .pkg was installed. Install
  // history, not proof the software is still present.
  pkg_receipt:    "Installer receipts",
  system_ext:     "System ext",
  kext:           "Kernel ext",
  firefox_addon:  "Firefox add-ons",
  safari_ext:     "Safari ext",
  mcp_server:     "MCP servers",
  agent_skill:    "Agent skills",
};

/** Reverse of SINGLE_LABELS: several keys can share one label (apps/macos_apps). */
function sourcesForLabel(label: string): string[] {
  return Object.entries(SINGLE_LABELS).filter(([, l]) => l === label).map(([k]) => k);
}

// Extra singletons that aren't prefix-matched but share a display group
const SINGLETON_GROUPS: Record<string, string> = {};

/** Returns the canonical group label for any raw source key. */
export function groupForSource(source: string): string {
  if (AI_EDITOR_MEMBERS.includes(source)) return AI_EDITOR_LABEL;
  for (const [prefix, label] of PREFIX_GROUPS) {
    if (source.startsWith(prefix)) return label;
  }
  if (SINGLETON_GROUPS[source]) return SINGLETON_GROUPS[source];
  for (const [label, members] of Object.entries(GROUP_MEMBERS)) {
    if (members.includes(source)) return label;
  }
  // Ungrouped: a curated display name, or the raw key if a new source appears
  // before anyone names it — visible, ugly, and therefore self-reporting.
  return SINGLE_LABELS[source] ?? source;
}

/** Returns all raw source keys that belong to a group label.
 *  Pass the full list of known sources so prefix groups resolve correctly. */
export function sourcesForGroup(groupLabel: string, allSources: string[]): string[] {
  // Intersected with what the fleet reports, like the prefix branch below.
  // Returning the full hardcoded list would ask the server to filter on sources
  // no machine has, which is harmless but means a chip's expansion never equals
  // the bucket it came from — and that difference is exactly what we check.
  if (groupLabel === AI_EDITOR_LABEL) {
    return allSources.length
      ? AI_EDITOR_MEMBERS.filter(m => allSources.includes(m))
      : AI_EDITOR_MEMBERS;
  }
  // Prefix group. AI-editor forks match vscode_ext_ but are their own chip, so
  // they must be excluded here or "VS Code extensions" silently re-absorbs them
  // and a chip selection can never equal a bucket.
  const prefixEntry = PREFIX_GROUPS.find(([, l]) => l === groupLabel);
  if (prefixEntry) {
    const prefix = prefixEntry[0];
    const extras = Object.entries(SINGLETON_GROUPS)
      .filter(([, l]) => l === groupLabel)
      .map(([k]) => k);
    return allSources
      .filter(s => s.startsWith(prefix) && !AI_EDITOR_MEMBERS.includes(s))
      .concat(extras);
  }
  // Explicit member group
  if (GROUP_MEMBERS[groupLabel]) return GROUP_MEMBERS[groupLabel];
  // Curated single-source label
  const singles = sourcesForLabel(groupLabel);
  if (singles.length) return singles;
  // Unknown label — treat it as a raw source key
  return [groupLabel];
}

/** Aggregates a flat `{source, total}[]` list into `{label, total, rawSources}[]`,
 *  sorted by total descending.  Used to build the filter chips. */
export function buildGroupedChips(
  rawSources: { source: string; total: number }[]
): { label: string; total: number; rawSources: string[] }[] {
  const allSourceKeys = rawSources.map(r => r.source);
  const map = new Map<string, { total: number; rawSources: string[] }>();

  for (const { source, total } of rawSources) {
    const label = groupForSource(source);
    const existing = map.get(label);
    if (existing) {
      existing.total += total;
      existing.rawSources.push(source);
    } else {
      map.set(label, { total, rawSources: [source] });
    }
  }

  return Array.from(map.entries())
    .map(([label, v]) => ({ label, ...v }))
    .sort((a, b) => b.total - a.total);
}

/** True if a raw source key belongs to the given group label. */
export function sourceInGroup(source: string, groupLabel: string, allSources: string[]): boolean {
  return sourcesForGroup(groupLabel, allSources).includes(source);
}

// ── Buckets ──────────────────────────────────────────────────────────────────
//
// The dashboard home page groups the fleet's software into four buckets and
// links here with ?bucket=<key>. These lists MUST mirror _bucket_of() in
// server/routers/software.py, including its precedence: a source that matches
// both AI and editor (cursor_ext, vscode_ext_cursor, ...) belongs to AI.
// When the two drift, a card shows one number and the page it links to shows a
// different one — which is worse than not linking at all.
export type Bucket = "ai" | "editor" | "browser" | "package";

const AI_SOURCES = ["mcp_server", "agent_skill"];
const AI_EDITOR_SOURCES = ["cursor_ext", "windsurf_ext", "vscode_ext_cursor", "vscode_ext_windsurf"];
const EDITOR_PREFIXES = ["vscode_ext_", "jetbrains_", "cursor_ext", "windsurf_ext"];
const BROWSER_PREFIXES = ["chrome_ext_", "firefox_addon", "safari_ext"];

export const BUCKET_LABELS: Record<Bucket, string> = {
  ai: "AI surface",
  editor: "Editor extensions",
  browser: "Browser extensions",
  package: "Packages",
};

export const BUCKET_HINTS: Record<Bucket, string> = {
  ai: "MCP servers, agent skills and AI-editor extensions",
  editor: "VS Code, JetBrains and forks",
  browser: "Chrome, Firefox and Safari",
  package: "Everything else — npm, pip, Homebrew, cargo…",
};

export function isBucket(v: string | null): v is Bucket {
  return v === "ai" || v === "editor" || v === "browser" || v === "package";
}

/** Which bucket a raw source key belongs to. Mirrors the server's _bucket_of. */
export function bucketForSource(source: string): Bucket {
  if (AI_SOURCES.includes(source) || AI_EDITOR_SOURCES.includes(source)) return "ai";
  if (EDITOR_PREFIXES.some(p => source.startsWith(p))) return "editor";
  if (BROWSER_PREFIXES.some(p => source.startsWith(p))) return "browser";
  return "package";
}

/**
 * Raw source keys in `known` that belong to `bucket`.
 *
 * Derived from the sources the fleet actually reports rather than a hardcoded
 * list, so a newly-appearing editor fork or agent runtime lands in the right
 * bucket without a frontend change — the same reason the inventory keeps
 * catch-all queries alongside declared ones.
 */
export function sourcesForBucket(bucket: Bucket, known: string[]): string[] {
  return known.filter(s => bucketForSource(s) === bucket);
}

/**
 * The chip labels that cover a bucket's sources.
 *
 * A chip is a display group, so it can be BROADER than the bucket: selecting
 * "VS Code ext" pulls in vscode_ext_vscode, which is an editor extension rather
 * than an AI one. That widening is deliberate — the chips are the visible
 * filter, so what is highlighted must be exactly what is being filtered on.
 * Showing a chip as half-selected would be worse: the user cannot act on it.
 */
export function chipsForBucket(bucket: Bucket, known: string[]): string[] {
  const labels = new Set<string>();
  for (const s of sourcesForBucket(bucket, known)) labels.add(groupForSource(s));
  return [...labels];
}

/**
 * Display name for a single raw source, for per-row badges.
 *
 * Distinct from groupForSource: a row shows its exact source ("Cursor
 * extensions"), while the chip above groups it ("AI editor extensions").
 * The row must stay precise — that is how someone tells cursor_ext from
 * vscode_ext_cursor when both are AI editor extensions.
 */
export function labelForSource(source: string): string {
  if (SINGLE_LABELS[source]) return SINGLE_LABELS[source];
  if (source.startsWith("chrome_ext_")) {
    const b = source.replace("chrome_ext_", "").replace(/_/g, " ");
    return b.charAt(0).toUpperCase() + b.slice(1) + " ext";
  }
  if (source.startsWith("vscode_ext_")) {
    const e = source.replace("vscode_ext_", "").replace(/_/g, " ");
    // vscode_ext_vscode is plain VS Code, and title-casing it produced
    // "Vscode ext" — which read as a different ecosystem from the "VS Code
    // ext" chip directly above it. Editors get their own casing.
    const EDITOR_NAMES: Record<string, string> = {
      vscode: "VS Code", cursor: "Cursor", windsurf: "Windsurf",
    };
    if (EDITOR_NAMES[e]) return EDITOR_NAMES[e] + " ext";
    return e.charAt(0).toUpperCase() + e.slice(1) + " ext";
  }
  if (source === "cursor_ext") return "Cursor ext";
  if (source === "windsurf_ext") return "Windsurf ext";
  if (source.startsWith("jetbrains_")) {
    const p = source.replace("jetbrains_", "").replace(/_/g, " ");
    return p.replace(/\b\w/g, c => c.toUpperCase()) + " plugins";
  }
  if (source.startsWith("python_") || source === "pip" || source === "conda_package") {
    return "Python packages";
  }
  if (source.startsWith("homebrew_")) return "Homebrew";
  if (source.startsWith("composer_")) return "Composer (PHP)";
  if (source.startsWith("docker_")) return "Docker images";
  if (["agent", "daemon", "login_item", "startup_items", "launchd"].includes(source)) {
    return { agent: "Launch agents", daemon: "Launch daemons", login_item: "Login items",
             startup_items: "Startup items", launchd: "Launch daemons" }[source]!;
  }
  return source;
}
