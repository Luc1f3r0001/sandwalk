/**
 * Fleet overview.
 *
 * Laid out the way security consoles actually lay out an overview: a row of
 * metric tiles, a severity chip row with one stacked bar, category and coverage
 * panels side by side, then the prioritised queue. No line chart, no pie, no
 * trend delta — none of those consoles leads with them either, and we have no
 * historical series that would make a trend truthful.
 *
 * The tiles lead with VERIFIED-LIVE credentials rather than open findings.
 * Every scanner can count matches; Sandwalk exercises each credential against
 * its provider and keeps the ones that answer, and that is the only number here
 * that maps directly to an action.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate, Link, useSearchParams } from "react-router-dom";
import { timeAgo, parseUTC } from "../utils/time";
import { api } from "../api/client";
import { FdaBadge } from "../components/FdaBadge";
import {
  PageHead, Tile, TileRow, Panel, SevChips, SevBar, SevChip, LiveChip, Tag,
  Toggle, CursorPager, fmt, Empty,
} from "../components/console";
import type { Machine } from "../types";

const PAGE = 8;
const STALE_MS = 72 * 60 * 60 * 1000;

type Rank = "credentials" | "packages";

export function DashboardPage() {
  const navigate = useNavigate();
  const [offset, setOffset] = useState(0);
  const [sp, setSp] = useSearchParams();
  const rank: Rank = sp.get("rank") === "packages" ? "packages" : "credentials";

  function setRank(r: Rank) {
    const next = new URLSearchParams(sp);
    if (r === "packages") next.set("rank", "packages"); else next.delete("rank");
    setSp(next, { replace: true });
    setOffset(0);
  }

  const { data: stats, isLoading } = useQuery({ queryKey: ["stats"], queryFn: api.getStats, refetchInterval: 30_000 });
  const { data: machines } = useQuery({ queryKey: ["machines"], queryFn: api.getMachines, refetchInterval: 30_000 });
  // Not gated behind isLoading: a slow inventory aggregate must never hold up
  // the credential metrics, which are why anyone opens this page.
  const { data: sw } = useQuery({ queryKey: ["software-overview"], queryFn: api.getSoftwareOverview, refetchInterval: 300_000, retry: 1 });
  // Fetched unconditionally: the packages ranking needs it to sort, and the
  // coverage panel needs the machine-id list to compute inventory gaps as a set
  // difference rather than by subtracting two independently-sourced counts.
  const { data: swTotals } = useQuery({
    queryKey: ["software-totals"],
    queryFn: api.getSoftwareTotals,
    staleTime: 5 * 60 * 1000,
    retry: 1,
  });

  if (isLoading) return <Empty>LOADING<span className="blink">_</span></Empty>;

  const sev = {
    critical: stats?.critical_findings ?? 0,
    high: stats?.high_findings ?? 0,
    medium: stats?.medium_findings ?? 0,
    low: stats?.low_findings ?? 0,
  };

  const pkgByMachine = new Map((swTotals ?? []).map(t => [t.machine_id, t]));

  // Ranked over the WHOLE fleet before slicing, so page 1 really is the top
  // eight rather than the top eight of an arbitrary page.
  //
  // credentials: severity, using the exact per-machine counts the machines
  //   endpoint already returns.
  //
  //   This used to rank by a per-machine "live" tally derived from a 500-row
  //   sample of /api/findings. With a few thousand open findings the sample truncates,
  //   so a machine's live count — and therefore its position in this list —
  //   depended on which findings the sample happened to reach. Worse, the
  //   column sat beside OPEN, a full count, inviting a comparison between a
  //   sampled number and an exact one. Validate-or-remove also means every open
  //   finding is verified live in production, so the column was reporting
  //   sampling error about a distinction that does not exist.
  // packages: biggest developer surface first. Machines with no inventory sort
  //   last rather than to the top, which is what a missing value would do.
  const ranked = [...(machines ?? [])].sort((a, b) =>
    rank === "packages"
      ? (pkgByMachine.get(b.id)?.total ?? -1) - (pkgByMachine.get(a.id)?.total ?? -1)
      : b.open_critical - a.open_critical || b.open_high - a.open_high || b.total_open - a.total_open);
  const page = ranked.slice(offset, offset + PAGE);

  const now = Date.now();
  const stale = (machines ?? []).filter(m => now - parseUTC(m.last_seen).getTime() > STALE_MS).length;
  const legacy = (machines ?? []).filter(m => (m.agent_version ?? "").startsWith("1.3")).length;
  const noFda = (machines ?? []).filter(m => m.fda_granted === false).length;
  const freshest = (machines ?? []).reduce<string | null>(
    (best, m) => (!best || parseUTC(m.last_seen) > parseUTC(best) ? m.last_seen : best), null);

  // Inventory coverage as a SET DIFFERENCE, not `total - machines_with_inventory`.
  //
  // Those two counts come from different tables, so subtracting them quietly
  // assumes every rollup row belongs to a live machine. One does not: machine
  // <machine-id> uploads inventory and has never registered a roster row, because
  // the consumer's inventory path never calls _upsert_machine. Subtraction
  // reported N-1 where the true answer is N, and hid the orphan entirely.
  const invIds = new Set((swTotals ?? []).map(t => t.machine_id));
  const machineIds = new Set((machines ?? []).map(m => m.id));
  const noInventory = (machines ?? []).filter(m => !invIds.has(m.id));
  const orphanRollups = (swTotals ?? []).filter(t => !machineIds.has(t.machine_id)).length;
  // The 1.3.x agent has no inventory module, which is why these are missing —
  // but that is a claim about the data, so it is measured rather than asserted.
  const noInvLegacy = noInventory.filter(m => (m.agent_version ?? "").startsWith("1.3")).length;

  const liveN = stats?.live_findings;
  const total = stats?.total_machines ?? 0;

  // Category counts carry no severity split from the API, so the panel shows
  // the count and links through rather than inventing a breakdown.
  const cats = Object.entries(stats?.findings_by_category ?? {}).sort(([, a], [, b]) => b - a).slice(0, 6);
  const catMax = cats.length ? cats[0][1] : 1;

  return (
    <div className="space-y-3">
      <PageHead
        title="Fleet exposure"
        sub={<>{total} endpoints · last check-in {freshest ? timeAgo(freshest) : "—"}</>}
        actions={
          liveN ? <LiveChip count={liveN} label="credentials live" to="/findings?verified=true" /> : undefined
        }
      />

      {/* ── Metric tiles ─────────────────────────────────────────────────── */}
      {/* No "live credentials" tile: validate-or-remove means production only
          keeps findings it has confirmed active, so verified_active is true of
          every open finding and the tile was a second copy of "Open findings". */}
      <TileRow cols={4}>
        <Tile label="Secrets found" value={fmt(stats?.open_findings)} to="/findings"
          sub={`${fmt(stats?.machine_findings)} on disk · ${fmt(stats?.git_findings)} in git`} />
        <Tile label="Removed · live" value={fmt(stats?.removed_active_count)} to="/findings?status=removed_active"
          sub="file gone, rotate it" />
        <Tile label="Endpoints" value={total} to="/machines"
          sub={`${stats?.scanned_last_7d ?? 0} reported this week`} />
        <Tile label="Inventoried" value={sw ? sw.machines_with_inventory : "—"} to="/software"
          sub={sw ? `${fmt(sw.total_packages)} packages` : "unavailable"} />
      </TileRow>

      {/* ── Severity ─────────────────────────────────────────────────────── */}
      <div className="tile px-4 py-3.5 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <span className="eyebrow">Severity</span>
          <SevChips counts={sev} base="/findings?" />
        </div>
        <SevBar counts={sev} />
      </div>

      {/* ── Category + coverage ──────────────────────────────────────────── */}
      <div className="grid gap-2.5" style={{ gridTemplateColumns: "minmax(0,1.25fr) minmax(0,1fr)" }}>
        <Panel title="By category" action="all secrets" actionTo="/findings" pad={false}>
          <div className="px-4 py-2">
            {cats.length === 0 ? <Empty>NO OPEN FINDINGS</Empty> : cats.map(([cat, n]) => (
              <div key={cat} className="tr flex items-center gap-3 py-2 cursor-pointer tr-hover"
                onClick={() => navigate(`/findings?category=${cat}`)}>
                <span style={{ width: 88, flex: "none", color: "var(--text-2)" }}>{catLabel(cat)}</span>
                <div className="flex-1" style={{ height: 4, borderRadius: 2, background: "var(--raise)" }}>
                  <div style={{ width: `${Math.max(2, (n / catMax) * 100)}%`, height: 4, borderRadius: 2, background: "var(--text-4)" }} />
                </div>
                <span className="mono" style={{ width: 52, textAlign: "right", color: "var(--text-2)" }}>
                  {n.toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Coverage gaps" action="machines" actionTo="/machines" pad={false}>
          <div className="px-4 py-2">
            <Gap n={stale} total={total} label="silent over 72 hours"
              note="cannot receive a scan or an upgrade" warn={stale > 0}
              to="/machines?view=stale" />
            <Gap n={noFda} total={total} label="without full-disk access"
              note="their scans are partial" warn={noFda > 0}
              to="/machines?view=no-access" />
            {/* One row, not two. Every endpoint without inventory is a 1.3.x
                agent and every 1.4.x agent reports, so "on 1.3.x" and "not
                reporting inventory" were the same 18 machines listed twice —
                which read as 36 problems. */}
            <Gap n={noInventory.length} total={total} label="report no software inventory"
              note={noInvLegacy === noInventory.length
                ? "all on 1.3.x agents — excluded from impact analysis"
                : `${noInvLegacy} on 1.3.x agents — excluded from impact analysis`}
              warn={noInventory.length > 0} to="/machines?view=no-inventory" />
            {orphanRollups > 0 && (
              <Gap n={orphanRollups} total={total} label="upload inventory but never registered"
                note="no roster row — invisible on every view that joins machines"
                warn />
            )}
          </div>
        </Panel>
      </div>

      {/* ── Developer surface ────────────────────────────────────────────── */}
      <Panel title="Developer surface" action="software" actionTo="/software">
        {!sw ? <Empty>SOFTWARE METRICS UNAVAILABLE</Empty> : (
          <TileRow cols={4}>
            <Tile label="AI surface" value={fmt(sw.ai_surface)} to="/software?view=top&bucket=ai"
              sub="MCP servers, skills, AI editors" />
            <Tile label="Editor ext" value={fmt(sw.editor_extensions)} to="/software?view=top&bucket=editor"
              sub="VS Code, JetBrains" />
            <Tile label="Browser ext" value={fmt(sw.browser_extensions)} to="/software?view=top&bucket=browser"
              sub="Chrome, Firefox, Safari" />
            <Tile label="Packages" value={fmt(sw.total_packages)} to="/software?view=top"
              sub={`${sw.distinct_sources} sources`} />
          </TileRow>
        )}
      </Panel>

      {/* ── Endpoint ranking ─────────────────────────────────────────────────
          One list, two orderings. "Most exposed" is the triage question;
          "largest surface" is the supply-chain one, and they rank the fleet
          very differently — a laptop with thousands of packages and no live keys never
          surfaces in the first view, which is exactly why the second exists. */}
      <Panel
        title={rank === "packages" ? "Endpoints by developer surface" : "Endpoints by exposure"}
        action="all machines" actionTo="/machines" pad={false}>
        <div className="flex items-center gap-2 px-4 py-2.5 rule">
          <span className="eyebrow" style={{ color: "var(--text-4)" }}>rank by</span>
          <Toggle on={rank === "credentials"} onClick={() => setRank("credentials")}>credentials</Toggle>
          <Toggle on={rank === "packages"} onClick={() => setRank("packages")}>packages</Toggle>
        </div>

        {page.length === 0 ? <Empty>NO ENDPOINTS REPORTING</Empty> : (
          <>
            <table className="w-full" style={{ tableLayout: "fixed" }}>
              <colgroup>
                <col /><col width="84" /><col width="150" /><col width="86" /><col width="106" /><col width="84" />
              </colgroup>
              <thead>
                <tr className="rule">
                  <th className="eyebrow font-normal text-left px-4 py-2">Endpoint</th>
                  {rank === "packages" ? (
                    <>
                      <th className="eyebrow font-normal text-right py-2">Packages</th>
                      <th className="eyebrow font-normal text-right py-2 pr-4">Sources</th>
                      <th className="eyebrow font-normal text-right py-2">Open</th>
                    </>
                  ) : (
                    <>
                      <th className="eyebrow font-normal text-left py-2 pl-4">Severity</th>
                      <th className="eyebrow font-normal text-right py-2">Open</th>
                      <th className="eyebrow font-normal text-right py-2">Medium</th>
                    </>
                  )}
                  <th className="eyebrow font-normal text-left py-2 pl-4">Access</th>
                  <th className="eyebrow font-normal text-right py-2 px-4">Seen</th>
                </tr>
              </thead>
              <tbody>
                {page.map(m => {
                  const pkg = pkgByMachine.get(m.id);
                  return (
                    <tr key={m.id} className="tr tr-hover cursor-pointer"
                      // Ranked by packages, so open the endpoint on its software
                      // tab — arriving at its secrets list would answer a
                      // different question than the one that was clicked.
                      onClick={() => navigate(
                        rank === "packages" ? `/machines/${m.id}?tab=software` : `/machines/${m.id}`)}>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span style={{ color: "var(--text)", fontWeight: 500 }}>{m.hostname}</span>
                          <StateTag machine={m} now={now} />
                        </div>
                        <div className="mono mt-0.5" style={{ fontSize: 11, color: "var(--text-4)" }}>
                          {m.username} · {m.agent_version ?? "—"}
                        </div>
                      </td>

                      {rank === "packages" ? (
                        <>
                          <td className="py-2.5 mono text-right"
                            style={{ color: pkg ? "var(--text)" : "var(--text-4)", fontWeight: pkg ? 600 : 400 }}>
                            {/* undefined and 0 are different facts: no inventory
                                reported at all, versus inventory reporting none. */}
                            {pkg ? pkg.total.toLocaleString() : "no inventory"}
                          </td>
                          <td className="py-2.5 pr-4 mono text-right" style={{ color: "var(--text-3)" }}>
                            {pkg ? pkg.sources : "—"}
                          </td>
                          <td className="py-2.5 mono text-right"
                            style={{ color: m.total_open ? "var(--text-2)" : "var(--text-4)" }}>
                            {m.total_open || "—"}
                          </td>
                        </>
                      ) : (
                        <>
                          <td className="py-2.5 pl-4" onClick={e => e.stopPropagation()}>
                            <div className="flex gap-1.5">
                              {m.open_critical > 0 && (
                                <SevChip sev="critical" count={m.open_critical} compact
                                  to={`/machines/${m.id}?severity=critical`} />
                              )}
                              {m.open_high > 0 && (
                                <SevChip sev="high" count={m.open_high} compact
                                  to={`/machines/${m.id}?severity=high`} />
                              )}
                              {m.open_critical === 0 && m.open_high === 0 && (
                                <span className="mono" style={{ fontSize: 11, color: "var(--text-4)" }}>—</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 mono text-right"
                            style={{ color: m.total_open ? "var(--text)" : "var(--text-4)" }}>
                            {m.total_open || "—"}
                          </td>
                          <td className="py-2.5 mono text-right"
                            style={{ color: m.open_medium ? "var(--text-3)" : "var(--text-4)" }}>
                            {m.open_medium || "—"}
                          </td>
                        </>
                      )}

                      <td className="py-2.5 pl-4">
                        <FdaBadge granted={m.fda_granted} detail={m.fda_detail} quiet />
                      </td>
                      <td className="py-2.5 px-4 mono text-right" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {timeAgo(m.last_seen)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <CursorPager offset={offset} pageSize={PAGE} shown={page.length}
              hasMore={offset + PAGE < ranked.length} onChange={setOffset} noun="endpoints" />
          </>
        )}
      </Panel>

    </div>
  );
}

/* ── helpers ─────────────────────────────────────────────────────────────── */

/** `capitalize` turns "saas" into "Saas" and "vcs" into "Vcs". These are
 *  acronyms and read as typos when title-cased. */
const CAT_LABEL: Record<string, string> = {
  saas: "SaaS", vcs: "VCS", ai: "AI", cloud: "Cloud", payment: "Payment",
  database: "Database", crypto: "Crypto", auth: "Auth", generic: "Generic",
};
function catLabel(c: string) {
  return CAT_LABEL[c] ?? c.charAt(0).toUpperCase() + c.slice(1);
}

function Gap({ n, total, label, note, warn, to }: {
  n: number; total: number; label: string; note: string; warn: boolean; to?: string;
}) {
  const body = (
    <div className={`tr flex items-baseline gap-3 py-2 ${to ? "tr-hover cursor-pointer" : ""}`}>
      <span className="mono" style={{ width: 52, flex: "none", fontSize: 15, color: n > 0 && warn ? "var(--high)" : "var(--text-3)" }}>
        {n}
      </span>
      <div className="min-w-0">
        <div style={{ color: "var(--text-2)" }}>
          {label} <span style={{ color: "var(--text-4)" }}>/ {total}</span>
        </div>
        <div style={{ fontSize: 11, color: "var(--text-4)" }}>{note}</div>
      </div>
    </div>
  );
  // Only the gaps that map onto a roster filter are links. "on a 1.3.x agent"
  // has no filter behind it yet, and a link that lands on an unfiltered list is
  // worse than plain text — it reads as broken.
  return to ? <Link to={to} className="block">{body}</Link> : body;
}

/** Rendered only when the endpoint is in a state someone should act on. */
function StateTag({ machine, now }: { machine: Machine; now: number }) {
  if (machine.agent_status === "uninstalled") return <Tag tone="warn">uninstalled</Tag>;
  if (now - parseUTC(machine.last_seen).getTime() > STALE_MS) return <Tag>stale</Tag>;
  return null;
}
