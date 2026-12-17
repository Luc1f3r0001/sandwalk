/**
 * What the fleet can execute.
 *
 * Beyond the palette, three substantive changes:
 *
 * 1. THE HARDCODED DEMO DATASET IS GONE. Two constants held seven real
 *    hostnames and usernames plus invented package counts, and `useMachineData`
 *    checked them FIRST — so any real machine whose UUID happened to start with
 *    one of those eight hex characters would have silently rendered fabricated
 *    inventory. It was scaffolding from building the metrics locally that
 *    should never have survived the commit.
 * 2. THE SOURCE RAINBOW IS GONE. Twenty-five ecosystems had twenty-five hues,
 *    which encoded nothing — npm being orange tells you nothing npm's name does
 *    not. Sources are now type, and the ink is spent on counts instead.
 * 3. Chips, view switch and search are text, not filled controls.
 */
import { useState, useMemo, useEffect, useRef } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { timeAgo } from "../utils/time";
import { displayName } from "../utils/softwareName";
import {
  buildGroupedChips, sourcesForGroup, sourcesForBucket, chipsForBucket,
  isBucket, BUCKET_LABELS, BUCKET_HINTS, labelForSource,
} from "../utils/sourceGroups";
import type { Bucket } from "../utils/sourceGroups";
import { Pager } from "../components/Pager";
import { PageHead, Panel, Tile, TileRow, Chip, Toggle, Action, SearchField, CursorPager, Empty, fmt } from "../components/console";
import type { Machine, SoftwareItem } from "../types";

const PAGE_SIZE = 25;
const MACHINE_PAGE_SIZE = 20;

type Summary = { by_source: Record<string, number>; total: number };

/* ── Machines view ───────────────────────────────────────────────────────── */

/**
 * One endpoint's inventory, as a row.
 *
 * The 2px stacked bar stays. It is not a chart in the sense the redesign is
 * against — there are no axes, no legend and no ceremony — it is a single line
 * that answers "is this laptop mostly npm, or mostly something surprising"
 * without the reader parsing eight numbers. Shade carries rank; the labels
 * underneath carry identity.
 */
function MachineRow({ m, summary, navigate }: {
  m: Machine;
  summary?: Summary;
  navigate: (to: string) => void;
}) {
  const entries = Object.entries(summary?.by_source ?? {}).sort(([, a], [, b]) => b - a);
  const total = summary?.total ?? 0;
  const top = entries.slice(0, 6);
  const rest = entries.length - top.length;
  const shades = [0.9, 0.68, 0.5, 0.36, 0.26, 0.18, 0.13, 0.09, 0.06, 0.04];

  return (
    <div onClick={() => navigate(`/machines/${m.id}?tab=software`)}
      className="tr tr-hover cursor-pointer" style={{ padding: "14px 0" }}>
      <div className="flex items-baseline justify-between gap-4 mb-1.5">
        <div className="flex items-baseline gap-2.5 min-w-0">
          <span className="truncate" style={{ fontSize: 14, fontWeight: 500, color: "var(--text)" }}>{m.hostname}</span>
          <span className="mono flex-shrink-0" style={{ fontSize: 11, color: "var(--text-4)" }}>
            {m.username} · {m.agent_version} · {timeAgo(m.last_seen)}
          </span>
        </div>
        {summary
          ? <span className="mono flex-shrink-0" style={{ fontSize: 18, color: "var(--text)" }}>{total.toLocaleString()}</span>
          : <span className="mono flex-shrink-0" style={{ fontSize: 12, color: "var(--text-4)" }}>—</span>}
      </div>

      {total > 0 && (
        <div className="flex w-full overflow-hidden mb-2" style={{ height: 2, background: "var(--line)" }}>
          {entries.slice(0, 10).map(([src, count], i) => (
            <div key={src} title={`${labelForSource(src)}: ${count.toLocaleString()}`}
              style={{ width: `${(count / total) * 100}%`, background: "var(--text-2)", opacity: shades[i] ?? 0.04, minWidth: 2 }} />
          ))}
        </div>
      )}

      {top.length > 0 && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 mono" style={{ fontSize: 11 }}>
          {top.map(([src, count]) => (
            <span key={src} style={{ color: "var(--text-3)" }}>
              {labelForSource(src)} <span style={{ color: "var(--text-4)" }}>{count.toLocaleString()}</span>
            </span>
          ))}
          {rest > 0 && <span style={{ color: "var(--text-4)" }}>+{rest} more</span>}
        </div>
      )}
    </div>
  );
}

function MachinesInventoryView({ machines, navigate }: { machines: Machine[]; navigate: (to: string) => void }) {
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);

  // 1.3.x agents carry no inventory module at all, so listing them here would
  // report "0 packages" for machines that were never asked.
  const withInventory = machines.filter(m =>
    m.agent_status !== "uninstalled" && m.agent_version?.startsWith("1.4"));

  const filtered = useMemo(() => {
    const lq = q.trim().toLowerCase();
    if (!lq) return withInventory;
    return withInventory.filter(m =>
      m.hostname.toLowerCase().includes(lq) || m.username.toLowerCase().includes(lq));
  }, [withInventory, q]);

  const page = filtered.slice(offset, offset + MACHINE_PAGE_SIZE);

  // Batch-fetch summaries for the CURRENT PAGE only — 20 IDs, one request.
  // Passing every inventory machine exceeded the endpoint's cap, so the request
  // 422'd and every distribution bar sat as a permanent skeleton. Page-scoped is
  // also what the query plan wants: it degrades badly past ~30 IDs.
  const pageIds = page.map(m => m.id);
  const { data: summaries = {} } = useQuery({
    queryKey: ["sw-summaries-batch", pageIds.join(",")],
    queryFn: () => api.getBatchSoftwareSummaries(pageIds),
    staleTime: 5 * 60 * 1000,
    enabled: pageIds.length > 0,
  });

  return (
    <div className="space-y-5">
      <SearchField value={q} onChange={v => { setQ(v); setOffset(0); }}
        placeholder="hostname or username…" />
      {filtered.length === 0 ? (
        <Empty>{q ? "NO MACHINES MATCH" : "NO MACHINES WITH INVENTORY"}</Empty>
      ) : (
        <>
          <div>
            {page.map(m => (
              <MachineRow key={m.id} m={m} summary={summaries[m.id]} navigate={navigate} />
            ))}
          </div>
          <Pager offset={offset} pageSize={MACHINE_PAGE_SIZE} total={filtered.length}
            onChange={o => { setOffset(o); window.scrollTo({ top: 0, behavior: "smooth" }); }}
            noun="endpoints" />
        </>
      )}
    </div>
  );
}

/* ── Page ────────────────────────────────────────────────────────────────── */

export function SoftwarePage() {
  const navigate = useNavigate();
  type View = "packages" | "machines" | "top";

  // Multi-select: chips union together. Kept as a sorted array rather than a Set
  // so the query key stays stable across renders.
  const [activeSources, setActiveSources] = useState<string[]>([]);
  const [offset, setOffset] = useState(0);

  // ?bucket=ai|editor|browser|package — set by the home-page figures. Held in
  // the URL rather than state so the filter survives a refresh, can be shared,
  // and the back button returns to the unfiltered view.
  const [searchParams, setSearchParams] = useSearchParams();
  const vp = searchParams.get("view");
  const viewMode: View = vp === "machines" ? "machines" : vp === "top" ? "top" : "packages";
  function setViewMode(v: View) {
    const next = new URLSearchParams(searchParams);
    if (v === "packages") next.delete("view"); else next.set("view", v);
    setSearchParams(next, { replace: true });
    setOffset(0);
  }
  // Search lives in the URL like every other filter on this console. It was
  // local state, so /software?q=flutter — which is where a row in the ranked
  // view sends you — rendered the entire unfiltered list. The link changed the
  // address bar and nothing else.
  const search = searchParams.get("q") || "";
  function setSearch(v: string) {
    const next = new URLSearchParams(searchParams);
    if (v) next.set("q", v); else next.delete("q");
    setSearchParams(next, { replace: true });
    setOffset(0);
  }
  const bucketParam = searchParams.get("bucket");
  const bucket: Bucket | null = isBucket(bucketParam) ? bucketParam : null;

  function clearBucket() {
    const next = new URLSearchParams(searchParams);
    next.delete("bucket");
    setSearchParams(next, { replace: true });
    setOffset(0);
  }

  // staleTime: 2 min — inventory, not secrets. Never set staleTime on findings.
  const { data: stats } = useQuery({ queryKey: ["software-stats"], queryFn: api.getSoftwareStats, staleTime: 2 * 60 * 1000 });
  // Bucket totals come from the rollup-backed overview, not from /stats — the
  // two answer different questions and only this one knows about buckets.
  const { data: overview } = useQuery({ queryKey: ["software-overview"], queryFn: api.getSoftwareOverview, staleTime: 5 * 60 * 1000, retry: 1 });
  const { data: sources } = useQuery({ queryKey: ["software-sources"], queryFn: api.getSoftwareSources, staleTime: 2 * 60 * 1000 });
  const { data: machines = [] } = useQuery({ queryKey: ["machines"], queryFn: api.getMachines, staleTime: 2 * 60 * 1000 });

  // For a group label, pass all its raw sources comma-separated; the server
  // accepts source=a,b,c with IN (...). Unioned and de-duplicated because two
  // chips can legitimately resolve to overlapping raw sources.
  const sourceParam = useMemo(() => {
    if (activeSources.length === 0) return undefined;
    const known = (sources ?? []).map(x => x.source);
    const all = new Set<string>();
    for (const label of activeSources) for (const src of sourcesForGroup(label, known)) all.add(src);
    return [...all].join(",");
  }, [activeSources, sources]);

  // Derived from the sources the fleet ACTUALLY reports, so a new editor fork
  // or agent runtime lands in the right bucket with no frontend change.
  const bucketParamValue = useMemo(() => {
    if (!bucket) return undefined;
    const inBucket = sourcesForBucket(bucket, (sources ?? []).map(s => s.source));
    return inBucket.length ? inBucket.join(",") : undefined;
  }, [bucket, sources]);

  // Arriving with ?bucket=, reflect it in the chips so the filter is visible
  // where the user would go to change it.
  //
  // This used to guard on `prev.length === 0` to avoid fighting a manual chip
  // selection. That guard also swallowed a CHANGE of bucket: once AI surface
  // had populated three chips, clicking Editor ext set ?bucket=editor and then
  // did nothing — the chips stayed on AI, and because `effectiveSource` prefers
  // the chip-derived sourceParam over bucketParamValue, the results froze too.
  // The tile looked dead.
  //
  // Track which bucket the chips were last derived from instead: a new bucket
  // always re-populates, while clicking chips inside one bucket is still left
  // alone. Clearing the bucket resets the ref so returning to the same tile
  // applies again.
  const appliedBucket = useRef<Bucket | null>(null);
  useEffect(() => {
    if (!bucket) { appliedBucket.current = null; return; }
    if (!sources || sources.length === 0) return;
    if (appliedBucket.current === bucket) return;
    appliedBucket.current = bucket;
    setActiveSources(chipsForBucket(bucket, sources.map(x => x.source)).sort());
    setOffset(0);
  }, [bucket, sources]);

  const effectiveSource = sourceParam || bucketParamValue;

  const { data: top, isLoading: topLoading, isError: topError } = useQuery({
    queryKey: ["software-top", effectiveSource],
    queryFn: () => api.getTopSoftware(effectiveSource || undefined, 50),
    enabled: viewMode === "top",
    staleTime: 5 * 60 * 1000,
  });

  const { data, isLoading } = useQuery({
    queryKey: ["software-search", search, effectiveSource],
    // 300, not 2000: the table pages at 25, so 2000 fetched 1,975 rows nobody
    // saw, each costing a random row lookup. Narrowing the query beats paging
    // deeper past this point.
    queryFn: () => api.searchSoftware(search, effectiveSource || undefined, 300),
    staleTime: 2 * 60 * 1000,
  });

  // Resolved client-side from the cached machines list: the search endpoint no
  // longer JOINs machines, which avoided a temp-table sort over hundreds of thousands of rows.
  const machineMap = useMemo(() => {
    const m: Record<string, { hostname: string; username: string }> = {};
    for (const machine of machines) m[machine.id] = { hostname: machine.hostname, username: machine.username };
    return m;
  }, [machines]);

  const results = (data?.results ?? []).map((r: SoftwareItem) => ({
    ...r,
    hostname: machineMap[r.machine_id]?.hostname ?? r.machine_id,
    username: machineMap[r.machine_id]?.username ?? "",
  }));
  const page = results.slice(offset, offset + PAGE_SIZE);

  // Results are ordered by package name across every selected source, and MCP
  // server names overwhelmingly begin with "@" — which sorts before every
  // letter. So selecting a second source appends rows far down the list and
  // page 1 does not change at all, which reads as "the chip did nothing".
  // This line is the acknowledgement: it moves the moment a source is added or
  // removed, whether or not the visible rows do.
  const perSource = (() => {
    const c: Record<string, number> = {};
    for (const r of results) {
      for (const s of (r.sources ?? [r.source])) {
        const l = labelForSource(s);
        c[l] = (c[l] ?? 0) + 1;
      }
    }
    return Object.entries(c).sort((a, b) => b[1] - a[1]);
  })();
  // The 300 is the fetch window, not a fleet total — see the query above and
  // the note on the pager. Saying so is the difference between "these are all
  // the matches" and "these are the first 300 of them".
  const windowFull = results.length >= 300;
  const serverTotal: number | undefined = data?.total;

  // Fleet-wide inventory refresh. This is a DIFFERENT scan from the credential
  // sweep on /machines — a different collector on the agent, its own daily
  // timer, its own tables — so it belongs on the page that shows its output.
  //
  // The server queues only 1.4.x agents (rescan.py): earlier builds have no
  // inventory module and would no-op. That makes `queued` legitimately smaller
  // than the fleet, so the confirmation states the denominator rather than a
  // bare count, which would read as a partial failure.
  const [refreshMsg, setRefreshMsg] = useState("");
  const refreshInventory = useMutation({
    mutationFn: () => api.scanAll("inventory"),
    onSuccess: (d) => {
      // Denominator is the whole roster, not machines_with_inventory — the
      // point of the line is to show how many endpoints the 1.4.x filter left
      // out, and an endpoint with no inventory yet is exactly one we want
      // counted in the "out of" figure.
      const total = machines.length;
      setRefreshMsg(`queued on ${d.queued}${total ? ` of ${total}` : ""} endpoints`);
      setTimeout(() => setRefreshMsg(""), 6000);
    },
    onError: () => {
      setRefreshMsg("could not queue — admin access required");
      setTimeout(() => setRefreshMsg(""), 6000);
    },
  });

  function handleSource(label: string) {
    setActiveSources(prev => prev.includes(label) ? prev.filter(l => l !== label) : [...prev, label].sort());
    setOffset(0);
    // Touching a chip means the user is driving the filter by hand, so the
    // bucket note would be describing something no longer true.
    if (bucket) clearBucket();
  }

  const grouped = useMemo(
    () => sources ? buildGroupedChips(sources.map(s => ({ source: s.source, total: s.total }))) : [],
    [sources]);

  return (
    <div className="space-y-3">
      <PageHead
        title="Software"
        sub={
          bucket
            ? <>Filtered to {BUCKET_LABELS[bucket]} — {BUCKET_HINTS[bucket]}.</>
            : stats
              ? <>{fmt(stats.total_packages)} packages across {stats.machines_with_inventory} endpoints — not what leaked, but what can run.</>
              : "Not what leaked, but what can run."
        }
        actions={
          <>
            <Toggle on={viewMode === "top"} onClick={() => setViewMode("top")}>most used</Toggle>
            <Toggle on={viewMode === "packages"} onClick={() => setViewMode("packages")}>all installs</Toggle>
            <Toggle on={viewMode === "machines"} onClick={() => setViewMode("machines")}>by endpoint</Toggle>
            {refreshMsg
              ? <span className="mono" style={{ fontSize: 11, color: "var(--ember)" }}>{refreshMsg}</span>
              : null}
            <Action onClick={() => refreshInventory.mutate()} disabled={refreshInventory.isPending}
              title="Re-collect installed software from every 1.4.x endpoint. Agents pick the request up on their next poll.">
              {refreshInventory.isPending ? "queuing…" : "↺ refresh inventory"}
            </Action>
          </>
        }
      />

      {/* The bucket tiles are the same filters the home page links to, so
          arriving here from either route lands on an identical view. */}
      <TileRow cols={5}>
        <Tile label="Packages" value={fmt(overview?.total_packages ?? stats?.total_packages)}
          to="/software" sub={overview ? `${overview.distinct_sources} sources` : "all ecosystems"} />
        <Tile label="AI surface" value={fmt(overview?.ai_surface)} to="/software?bucket=ai"
          sub="MCP servers, skills, AI editors" />
        <Tile label="Editor ext" value={fmt(overview?.editor_extensions)} to="/software?bucket=editor"
          sub="VS Code, JetBrains" />
        <Tile label="Browser ext" value={fmt(overview?.browser_extensions)} to="/software?bucket=browser"
          sub="Chrome, Firefox, Safari" />
        <Tile label="Inventoried" value={overview?.machines_with_inventory ?? stats?.machines_with_inventory ?? "—"}
          to="/machines" sub="endpoints reporting" />
      </TileRow>

      {stats && stats.suspicious_launchd > 0 && (
        <p className="mono" style={{ fontSize: 12, color: "var(--crit)" }}>
          {stats.suspicious_launchd} launchd item{stats.suspicious_launchd === 1 ? "" : "s"} look suspicious.
        </p>
      )}

      {viewMode === "top" ? (
        <>
          {grouped.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pb-1">
              {grouped.map(g => (
                <Chip key={g.label} label={g.label} count={g.total}
                  on={activeSources.includes(g.label)} onClick={() => handleSource(g.label)} />
              ))}
              {(activeSources.length > 0 || bucket) && (
                <Chip dashed label="clear" on={false}
                  onClick={() => { setActiveSources([]); setOffset(0); if (bucket) clearBucket(); }} />
              )}
            </div>
          )}
          <Panel title={`Most used — top ${top?.length ?? 0}`} pad={false}>
            {topLoading ? <Empty>RANKING<span className="blink">_</span></Empty>
              // A failed ranking must not read as "nothing installed". The
              // server returns 503 when a large source (npm, apps, all) cannot
              // be ranked within its time budget.
              : topError ? <Empty>RANKING UNAVAILABLE FOR THIS SOURCE — PICK A SMALLER SOURCE, OR USE ALL INSTALLS</Empty>
              : !top || top.length === 0 ? <Empty>NOTHING TO RANK</Empty>
              : (
                <table className="w-full" style={{ tableLayout: "fixed" }}>
                  <colgroup><col width="46" /><col /><col width="210" /><col width="150" /><col width="104" /></colgroup>
                  <thead>
                    <tr className="rule">
                      <th className="eyebrow font-normal text-right py-2 pl-4">#</th>
                      <th className="eyebrow font-normal text-left py-2 pl-4">Package</th>
                      <th className="eyebrow font-normal text-left py-2">Source</th>
                      <th className="eyebrow font-normal text-right py-2 pr-4">Endpoints</th>
                      <th className="eyebrow font-normal text-right py-2 px-4">Installs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {top.map((t, i) => {
                      const pct = machines.length ? (t.machines / machines.length) * 100 : 0;
                      return (
                        <tr key={t.name} className="tr tr-hover cursor-pointer"
                          onClick={() => {
                            // Clear chip state too: arriving here to see "who
                            // has flutter" and getting flutter-within-npm is a
                            // different, quieter answer than the one clicked.
                            setActiveSources([]);
                            navigate(`/software?q=${encodeURIComponent(t.name)}`);
                          }}>
                          <td className="py-2.5 pl-4 mono text-right" style={{ fontSize: 11, color: "var(--text-4)" }}>
                            {i + 1}
                          </td>
                          <td className="py-2.5 pl-4 mono truncate" style={{ color: "var(--text)" }} title={t.name}>
                            {displayName(t)}
                          </td>
                          <td className="py-2.5 mono truncate" style={{ fontSize: 11, color: "var(--text-3)" }}>
                            {t.sources.map(labelForSource).join(", ")}
                          </td>
                          {/* The bar is the point of this view: how far across
                              the fleet each package reaches, comparable at a
                              glance without reading every number. */}
                          <td className="py-2.5 pr-4">
                            <div className="flex items-center gap-2 justify-end">
                              <div style={{ width: 62, height: 4, borderRadius: 2, background: "var(--raise)" }}>
                                <div style={{ width: `${Math.max(3, pct)}%`, height: 4, borderRadius: 2, background: "var(--text-4)" }} />
                              </div>
                              <span className="mono" style={{ minWidth: 34, textAlign: "right", color: "var(--text)" }}>
                                {t.machines}
                              </span>
                            </div>
                          </td>
                          <td className="py-2.5 px-4 mono text-right" style={{ fontSize: 11, color: "var(--text-3)" }}>
                            {t.installs.toLocaleString()}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
          </Panel>
        </>
      ) : viewMode === "machines"
        ? <MachinesInventoryView machines={machines} navigate={navigate} />
        : (
          <>
            {grouped.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pb-1">
                {grouped.map(g => (
                  <Chip key={g.label} label={g.label} count={g.total}
                    on={activeSources.includes(g.label)}
                    onClick={() => handleSource(g.label)} />
                ))}
                {(activeSources.length > 0 || bucket) && (
                  <Chip dashed label={activeSources.length > 1 ? `clear ${activeSources.length}` : "clear"}
                    on={false}
                    onClick={() => { setActiveSources([]); setOffset(0); if (bucket) clearBucket(); }} />
                )}
              </div>
            )}

            <SearchField value={search} onChange={setSearch}
              placeholder="package name — chalk, lodash, react…" />

            {isLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
              : results.length === 0 ? (
                <Empty>{search || activeSources.length ? "NO MATCHES" : "NO INVENTORY — RUN A FULL SCAN"}</Empty>
              ) : (
                <>
                  {(perSource.length > 1 || windowFull) && (
                    <div className="mono flex items-center flex-wrap gap-x-3 gap-y-1 pt-3"
                      style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {perSource.slice(0, 6).map(([label, n]) => (
                        <span key={label}>
                          {label}{" "}
                          <span style={{ color: "var(--text-2)" }}>{n.toLocaleString()}</span>
                        </span>
                      ))}
                      {windowFull && (
                        <span style={{ color: "var(--text-4)" }}>
                          first {results.length.toLocaleString()}
                          {serverTotal && serverTotal > results.length
                            ? ` of ${serverTotal.toLocaleString()} scanned` : ""} — narrow the filter to see the rest
                        </span>
                      )}
                    </div>
                  )}
                  <table className="w-full" style={{ fontSize: 13, tableLayout: "fixed" }}>
                    <colgroup><col /><col width="110" /><col width="230" /><col width="190" /><col width="96" /></colgroup>
                    <thead>
                      <tr className="rule">
                        {["Package", "Version", "Source", "Endpoint", "Synced"].map((h, i) => (
                          <th key={h} className="eyebrow pb-2.5 pr-4 font-normal"
                            style={{ textAlign: i === 4 ? "right" : "left" }}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {page.map((item, i) => (
                        <tr key={`${item.machine_id}-${item.name}-${i}`} className="tr tr-hover cursor-pointer"
                          onClick={() => navigate(`/machines/${item.machine_id}`)}>
                          <td className="py-2.5 pr-4 mono truncate" style={{ color: "var(--text)" }} title={displayName(item)}>
                            {displayName(item)}
                          </td>
                          <td className="py-2.5 pr-4 mono truncate" style={{ fontSize: 11, color: "var(--text-3)" }}>
                            {item.version || "—"}
                          </td>
                          <td className="py-2.5 pr-4 mono truncate" style={{ fontSize: 11, color: "var(--text-3)" }}>
                            {(item.sources ?? [item.source]).map(labelForSource).join(", ")}
                          </td>
                          <td className="py-2.5 pr-4 truncate" style={{ color: "var(--text-2)" }}>
                            {item.hostname}
                          </td>
                          <td className="py-2.5 mono text-right" style={{ fontSize: 11, color: "var(--text-4)" }}>
                            {timeAgo(item.synced_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <Pager offset={offset} pageSize={PAGE_SIZE} total={results.length}
                    onChange={o => { setOffset(o); window.scrollTo({ top: 0, behavior: "smooth" }); }}
                    noun={search || activeSources.length ? "matches" : "packages"} />
                </>
              )}
          </>
        )}
    </div>
  );
}
