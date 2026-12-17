/* ─────────────────────────────────────────────────────────────────────────────
   Impact Analysis — pure logic, no React.
   Split out of ImpactPage.tsx so it can be exercised without a DOM: parseTarget
   is the part most likely to be subtly wrong, and a silent misparse here
   produces a false all-clear.

   Resolution and CSV generation both live server-side (GET /api/impact/lookup
   and /api/impact/export.csv) — the CSV so that exports reach the audit log,
   the lookup because the ecosystem→source mapping has to sit next to the query.
   ───────────────────────────────────────────────────────────────────────────── */

// ── purl / registry-URL / name@version parser ────────────────────────────────

export type Target = { ecosystem: string; name: string; version: string; raw: string } | null;

/** Strip a leading v / ^ / ~ / = before comparing versions. */
export function normVersion(s: string): string {
  return s.replace(/^[v^~=]+/, "").trim();
}

const REGISTRY_HOSTS: Record<string, { eco: string; seg: string }> = {
  "npmjs.com":     { eco: "npm",      seg: "package" },
  "pypi.org":      { eco: "pypi",     seg: "project" },
  "rubygems.org":  { eco: "gem",      seg: "gems" },
  "crates.io":     { eco: "cargo",    seg: "crates" },
  "pkg.go.dev":    { eco: "golang",   seg: "" },
  "packagist.org": { eco: "composer", seg: "packages" },
  "hex.pm":        { eco: "hex",      seg: "packages" },
  "nuget.org":     { eco: "nuget",    seg: "packages" },
};

export function parseTarget(input: string): Target {
  const raw = input.trim();
  if (!raw) return null;

  // 1. purl — pkg:type/namespace/name@version
  if (raw.startsWith("pkg:")) {
    const body = raw.slice(4);
    const at = body.lastIndexOf("@");
    const version = at > 0 ? body.slice(at + 1) : "";
    const path = at > 0 ? body.slice(0, at) : body;
    const parts = path.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    const ecosystem = parts[0];
    const name = parts.length > 2
      ? `${parts[1]}/${parts.slice(2).join("/")}`   // scoped: @ctrl/tinycolor
      : parts[1];
    return { ecosystem, name: decodeURIComponent(name), version, raw };
  }

  // 2. registry URL
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    try {
      const u = new URL(raw);
      const host = u.hostname.replace(/^www\./, "");
      const reg = REGISTRY_HOSTS[host];
      if (!reg) return null;
      let segs = u.pathname.split("/").filter(Boolean);
      if (reg.seg && segs[0] === reg.seg) segs = segs.slice(1);
      if (!segs.length) return null;
      // npm scoped packages appear as /package/@scope/name
      const name = segs[0].startsWith("@") && segs.length > 1
        ? `${segs[0]}/${segs[1]}`
        : segs[0];
      const rest = segs.slice(name.split("/").length);
      const version = rest.find(s => /^v?\d/.test(s))?.replace(/^v/, "") ?? "";
      return { ecosystem: reg.eco, name, version, raw };
    } catch { return null; }
  }

  // 3. bare name@version — careful: npm scopes start with @
  const scoped = raw.startsWith("@");
  const at = raw.lastIndexOf("@");
  if (at > 0 && !(scoped && at === 0)) {
    return { ecosystem: "", name: raw.slice(0, at), version: raw.slice(at + 1), raw };
  }
  return { ecosystem: "", name: raw, version: "", raw };
}

// ── Download helper ──────────────────────────────────────────────────────────
// CSV content itself is built server-side (GET /api/impact/export.csv) so the
// export lands in the audit log. This only saves the bytes the server returned.
export function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a); URL.revokeObjectURL(url);
}

export function sourceLabel(s: string): string {
  const map: Record<string, string> = {
    npm_packages: "npm", npm_lockfile: "npm lock", python_packages: "Python",
    pip: "pip", python_uv: "uv",
  };
  return map[s] ?? s.replace(/_/g, " ");
}

