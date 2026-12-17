import type { Machine, Finding, Stats, FindingStatus, ImpactResult, RolloutInfo, SoftwareOverview, RecentPackage, Page } from "../types";


const BASE = "/api";

/** Local development only — see server/auth.py's APP_ENV gate.
 *
 * `import.meta.env.VITE_LOCAL_AUTH` is statically replaced at build time, so in
 * a production bundle this is the literal `false`: no Basic header is ever
 * built and no credential is ever read or written. It cannot be flipped at
 * runtime on a deployed dashboard.
 *
 * The helper bodies below DO survive into the prod bundle — `api` is an
 * exported object literal, so rollup keeps its properties even when every
 * branch inside is unreachable. Verified: the login form is tree-shaken out
 * (it reads the constant directly), these are not. That is cosmetic, not a
 * weakness: the server refuses to start with a password set unless
 * APP_ENV=local, so an inert client helper has nothing to talk to. */
const LOCAL_AUTH = import.meta.env.VITE_LOCAL_AUTH === "1";

function authHeaders(): Record<string, string> {
  if (!LOCAL_AUTH) return {};
  const user = localStorage.getItem("sw-local-user");
  const pass = localStorage.getItem("sw-local-pass");
  if (!user || !pass) return {};
  return { Authorization: "Basic " + btoa(`${user}:${pass}`) };
}

async function get<T>(path: string, params?: Record<string, string>): Promise<T> {
  const url = new URL(BASE + path, window.location.origin);
  if (params) {
    Object.entries(params).forEach(([k, v]) => v && url.searchParams.set(k, v));
  }
  const res = await fetch(url.toString(), {
    credentials: "include",
    headers: authHeaders(),
  });
  if (res.status === 401) throw new Error("UNAUTHORIZED");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(BASE + path, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("UNAUTHORIZED");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

async function del<T>(path: string): Promise<T> {
  const res = await fetch(BASE + path, {
    method: "DELETE",
    credentials: "include",
    headers: authHeaders(),
  });
  if (res.status === 401) throw new Error("UNAUTHORIZED");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

async function patch<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(BASE + path, {
    method: "PATCH",
    credentials: "include",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("UNAUTHORIZED");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

import type { ValidateAllResult } from "../types";

export const api = {
  // ── admin membership ──────────────────────────────────────────────────────
  // Paths are relative to BASE ("/api"), like every other method here.
  listAdmins: () => get<{ email: string; added_by: string | null; added_at: string }[]>("/settings/admins"),
  addAdmin: (email: string) => post<{ ok: boolean; email: string }>("/settings/admins", { email }),
  removeAdmin: (email: string) =>
    del<{ ok: boolean; removed: string }>(`/settings/admins/${encodeURIComponent(email)}`),


  getMachines: () => get<Machine[]>("/machines"),

  validateAll: (machineId: string) =>
    post<ValidateAllResult>(`/machines/${machineId}/validate-all`, {}),

  getMachine: (id: string) =>
    get<{ machine: Machine; recent_scans: unknown[] }>(`/machines/${id}`),

  getFindings: (params?: {
    machine_id?: string;
    severity?: string;
    status?: string;
    category?: string;
    source_type?: string;
    pattern_id?: string;
    /** 'true' = credential answered, 'false' = it did not, 'null' = never tried. */
    verified?: string;
    limit?: number;
    offset?: number;
  }) =>
    get<Finding[]>("/findings", {
      ...(params?.machine_id  ? { machine_id:  params.machine_id }          : {}),
      ...(params?.severity    ? { severity:    params.severity }             : {}),
      ...(params?.status      ? { status:      params.status }               : {}),
      ...(params?.category    ? { category:    params.category }             : {}),
      ...(params?.source_type ? { source_type: params.source_type }         : {}),
      ...(params?.pattern_id  ? { pattern_id:  params.pattern_id }          : {}),
      ...(params?.verified    ? { verified:    params.verified }            : {}),
      ...(params?.limit       ? { limit:       String(params.limit) }       : {}),
      ...(params?.offset      ? { offset:      String(params.offset) }      : {}),
    }),

  getStats: () => get<Stats>("/findings/stats"),

  updateFinding: (id: string, status: FindingStatus, notes?: string) =>
    patch(`/findings/${id}`, { status, notes }),

  reverifyFinding: (id: string) =>
    post<{ dispatched: boolean; message: string }>(`/findings/${id}/verify`, {}),

  requestRescan: (machineId: string, scope = "full") =>
    post(`/machines/${machineId}/rescan`, { scope }),

  scanAll: (scope = "incremental") =>
    post<{ ok: boolean; queued: number }>("/machines/scan-all", { scope }),

  getRescanStatus: (machineId: string) =>
    get<{ status: string; requested_at?: string; fulfilled_at?: string; scope?: string }>(
      `/machines/${machineId}/rescan-status`
    ),

  // Settings / admin actions
  deleteMachine: (machineId: string) => del<{ ok: boolean }>(`/machines/${machineId}`),
  cleanupBlankMachines: () => del<{ ok: boolean; deleted: string[] }>("/machines/cleanup/blank"),
  clearAllFindings: () => del<{ ok: boolean; deleted: number }>("/findings/clear-all"),
  deleteNonActiveFindings: () => del<{ deleted: number; remaining: number }>("/findings/non-active"),

  // Software inventory
  searchSoftware: (q: string, source?: string, limit = 200, offset = 0) =>
    get<{ total: number; results: import("../types").SoftwareItem[] }>("/software/search", {
      ...(q ? { q } : {}),
      ...(source ? { source } : {}),
      limit: String(limit),
      offset: String(offset),
    }),

  getSoftwareSources: () => get<import("../types").SoftwareSource[]>("/software/sources"),

  getSoftwareStats: () => get<import("../types").SoftwareStats>("/software/stats"),

  getMachineSoftware: (machineId: string, source?: string, status = "installed") =>
    get<{ software: import("../types").SoftwareItem[]; by_source: Record<string, import("../types").SoftwareItem[]>; launchd: unknown[]; total: number }>(
      `/software/machines/${machineId}`,
      { ...(source ? { source } : {}), status },
    ),

  getMachineSoftwareSummary: (machineId: string) =>
    get<{ by_source: Record<string, number>; total: number }>(
      `/software/machines/${machineId}/summary`,
    ),

  // Batch: fetch summaries for one page of machines in one DB query.
  // Returns {[machineId]: {by_source, total}}. Uses POST so IDs stay out of logs.
  // Sliced to 25 to match the server cap — callers pass a page, never the whole
  // fleet, because the underlying GROUP BY only stays fast at page scale.
  getBatchSoftwareSummaries: (machineIds: string[]) =>
    post<Record<string, { by_source: Record<string, number>; total: number }>>(
      "/software/summaries",
      machineIds.slice(0, 25),
    ),

  // Impact Analysis
  lookupImpact: (q: { name: string; ecosystem: string; version: string }): Promise<ImpactResult> =>
    get<ImpactResult>("/impact/lookup", q),

  // CSV is generated server-side so the export is recorded in the audit log.
  // Fetched rather than linked directly so the response can be error-checked
  // and the filename read off Content-Disposition.
  exportImpactCsv: async (
    q: { name: string; ecosystem: string; version: string; include_previews: boolean },
  ): Promise<{ blob: Blob; filename: string }> => {
    const url = new URL(BASE + "/impact/export.csv", window.location.origin);
    Object.entries(q).forEach(([k, v]) => url.searchParams.set(k, String(v)));
    const res = await fetch(url.toString(), {
      credentials: "include",
      headers: authHeaders(),
    });
    if (res.status === 401) throw new Error("UNAUTHORIZED");
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    const disp = res.headers.get("Content-Disposition") || "";
    const m = disp.match(/filename="?([^"]+)"?/);
    return { blob: await res.blob(), filename: m ? m[1] : "impact.csv" };
  },

  // Settings
  getRollout: () => get<RolloutInfo>("/settings/rollout"),

  getPolicy: () => get<Record<string, unknown>>("/settings/policy"),

  // Local development sign-in. Every one of these is unreachable in a prod
  // build (LOCAL_AUTH is the literal `false` there) though not stripped — see
  // the note on LOCAL_AUTH above.
  localAuthEnabled: LOCAL_AUTH,

  localSignIn: async (user: string, pass: string): Promise<boolean> => {
    if (!LOCAL_AUTH) return false;
    const res = await fetch(BASE + "/machines", {
      headers: { Authorization: "Basic " + btoa(`${user}:${pass}`) },
    });
    if (!res.ok) return false;
    localStorage.setItem("sw-local-user", user);
    localStorage.setItem("sw-local-pass", pass);
    return true;
  },

  localSignOut: () => {
    localStorage.removeItem("sw-local-user");
    localStorage.removeItem("sw-local-pass");
  },

  hasLocalSession: () => LOCAL_AUTH && !!localStorage.getItem("sw-local-user"),

  exportCsvUrl: (status = "open") => `/api/export/csv?status=${status}`,
  exportSarifUrl: () => `/api/export/sarif`,

  getSoftwareOverview: () => get<SoftwareOverview>("/software/overview"),

  // Whole-fleet package totals. Ranking endpoints by package count means
  // sorting all of them before paging, which the 25-id batch endpoint cannot do.
  // Ranked by endpoints carrying each package. `source` is a comma-separated
  // list because a bucket (AI surface, editor extensions) spans several.
  getTopSoftware: (source?: string, limit = 25) =>
    get<import("../types").TopSoftware[]>("/software/top", {
      ...(source ? { source } : {}),
      limit: String(limit),
    }),

  getSoftwareTotals: () => get<import("../types").SoftwareTotal[]>("/software/totals"),

  // getRecentSoftware held back — see the note on /api/software/recent.

  // Fleet-wide scan queue. Answers "did the refresh I kicked off finish", which
  // previously needed one request per machine against /rescan-status.
  getScanQueue: () => get<import("../types").ScanQueue>("/rescan/queue"),

  // What the recent inventory scans actually wrote, per endpoint.
  getSoftwareActivity: (hours = 24) =>
    get<import("../types").SoftwareActivity>("/software/activity", { hours: String(hours) }),
};
