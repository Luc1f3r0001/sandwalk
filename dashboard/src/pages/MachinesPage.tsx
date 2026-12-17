/**
 * The fleet roster.
 *
 * Every figure on this page is a link into the list it describes. That is not
 * decoration: a count you cannot click is a dead end — you read "N without
 * full-disk access", and then have to go and reconstruct that filter by hand.
 * The tiles set the same URL parameters the filter row does, so the two can
 * never disagree, and any view is shareable.
 */
import { useState, useMemo } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useNavigate, useSearchParams } from "react-router-dom";
import { timeAgo, parseUTC } from "../utils/time";
import { api } from "../api/client";
import { FdaBadge } from "../components/FdaBadge";
import { RescanButton } from "../components/RescanButton";
import {
  PageHead, Panel, Tile, TileRow, SevChip, Toggle, Action,
  SearchField, CursorPager, Tag, Empty,
} from "../components/console";
import type { Machine } from "../types";

const PAGE_SIZE = 20;
const OFFLINE_MS = 24 * 60 * 60 * 1000;

export function MachinesPage() {
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const [scanAllMsg, setScanAllMsg] = useState("");
  const [offset, setOffset] = useState(0);

  const view = sp.get("view") || "";           // clean | dirty | no-access | stale | uninstalled
  const q = sp.get("q") || "";

  function setView(v: string) {
    const next = new URLSearchParams(sp);
    if (!v || next.get("view") === v) next.delete("view");
    else next.set("view", v);
    setSp(next, { replace: true });
    setOffset(0);
  }
  function setQ(v: string) {
    const next = new URLSearchParams(sp);
    if (v) next.set("q", v); else next.delete("q");
    setSp(next, { replace: true });
    setOffset(0);
  }

  const { data: machines, isLoading } = useQuery({ queryKey: ["machines"], queryFn: api.getMachines, refetchInterval: 30_000 });
  // Which endpoints have any software inventory. Needed for the no-inventory
  // view the dashboard's coverage panel links to; cheap (one row per machine,
  // read from the rollup) and cached for five minutes.
  const { data: swTotals } = useQuery({
    queryKey: ["software-totals"], queryFn: api.getSoftwareTotals,
    staleTime: 5 * 60 * 1000, retry: 1,
  });

  const scanAll = useMutation({
    mutationFn: (scope: string) => api.scanAll(scope),
    onSuccess: (data, scope) => {
      setScanAllMsg(`${scope === "revalidate" ? "revalidating" : "scanning"} ${data.queued}`);
      setTimeout(() => setScanAllMsg(""), 4000);
    },
  });

  const all = machines ?? [];
  const isStale = (m: Machine) => Date.now() - parseUTC(m.last_seen).getTime() > OFFLINE_MS;
  const invIds = new Set((swTotals ?? []).map(t => t.machine_id));
  // Undefined while the totals are still loading — treated as "unknown", not
  // "missing", so the filter cannot briefly claim the whole fleet lacks
  // inventory on first paint.
  const hasInvData = (swTotals ?? []).length > 0;

  const counts = useMemo(() => ({
    all: all.length,
    clean: all.filter(m => m.total_open === 0).length,
    dirty: all.filter(m => m.total_open > 0).length,
    noAccess: all.filter(m => !m.fda_granted && m.agent_status !== "uninstalled").length,
    noInventory: hasInvData ? all.filter(m => !invIds.has(m.id)).length : 0,
    stale: all.filter(isStale).length,
    uninstalled: all.filter(m => m.agent_status === "uninstalled").length,
  }), [all, swTotals]);

  const filtered = useMemo(() => {
    let list = all;
    if (view === "clean") list = list.filter(m => m.total_open === 0);
    if (view === "dirty") list = list.filter(m => m.total_open > 0);
    if (view === "no-access") list = list.filter(m => !m.fda_granted && m.agent_status !== "uninstalled");
    if (view === "stale") list = list.filter(isStale);
    if (view === "uninstalled") list = list.filter(m => m.agent_status === "uninstalled");
    if (view === "no-inventory" && hasInvData) list = list.filter(m => !invIds.has(m.id));
    const lq = q.trim().toLowerCase();
    if (lq) list = list.filter(m => m.hostname.toLowerCase().includes(lq) || m.username.toLowerCase().includes(lq));
    // Worst first. A roster sorted alphabetically makes you read every row
    // to find the one that matters.
    return [...list].sort((a, b) =>
      b.open_critical - a.open_critical || b.open_high - a.open_high || b.total_open - a.total_open);
  }, [all, view, q, swTotals]);

  const page = filtered.slice(offset, offset + PAGE_SIZE);

  const VIEW_LABEL: Record<string, string> = {
    clean: "clean", dirty: "with findings", "no-access": "without full-disk access",
    stale: "silent over 24 hours", uninstalled: "uninstalled",
    "no-inventory": "reporting no software inventory",
  };

  return (
    <div className="space-y-3">
      <PageHead
        title="Endpoints"
        sub={view
          ? <>Showing {VIEW_LABEL[view]} — {filtered.length} of {all.length}.</>
          : "Every machine reporting to Sandwalk, worst exposure first."}
        actions={
          <>
            {scanAllMsg && <span className="mono" style={{ fontSize: 11, color: "var(--live)" }}>{scanAllMsg}</span>}
            <Action onClick={() => scanAll.mutate("revalidate")} disabled={scanAll.isPending}>
              {scanAll.isPending ? "queuing…" : "revalidate all"}
            </Action>
            <Action onClick={() => scanAll.mutate("incremental")} disabled={scanAll.isPending}>
              {scanAll.isPending ? "queuing…" : "scan all"}
            </Action>
            {/* Fleet-wide inventory refresh deliberately lives on /software,
                not here. This page is the credential roster; the inventory is
                a separate scan feeding a separate page, and putting both
                scanners behind adjacent identical-looking buttons invites
                firing the wrong one. */}
          </>
        }
      />

      {/* Each tile is the filter it describes. */}
      <TileRow cols={5}>
        <Tile label="Reporting" value={counts.all} to="/machines" sub="all endpoints" />
        <Tile label="Clean" value={counts.clean} to="/machines?view=clean" sub="no open findings" />
        <Tile label="No full-disk access" value={counts.noAccess} to="/machines?view=no-access" sub="scans are partial" />
        <Tile label="Silent > 24h" value={counts.stale} to="/machines?view=stale" sub="cannot be reached" />
        <Tile label="Uninstalled" value={counts.uninstalled} to="/machines?view=uninstalled" sub="agent removed" />
      </TileRow>

      <Panel title={view ? `Filtered — ${filtered.length}` : `Roster — ${filtered.length}`} pad={false}>
        <div className="flex items-center gap-3 px-4 py-2.5 rule flex-wrap">
          <div className="flex-1" style={{ minWidth: 220 }}>
            <SearchField value={q} onChange={setQ} placeholder="hostname or username…" />
          </div>
          <Toggle on={view === "dirty"} onClick={() => setView("dirty")} count={counts.dirty}>has findings</Toggle>
          <Toggle on={view === "no-access"} onClick={() => setView("no-access")} count={counts.noAccess}>no access</Toggle>
          <Toggle on={view === "stale"} onClick={() => setView("stale")} count={counts.stale}>silent</Toggle>
          <Toggle on={view === "uninstalled"} onClick={() => setView("uninstalled")} count={counts.uninstalled}>uninstalled</Toggle>
          <Toggle on={view === "no-inventory"} onClick={() => setView("no-inventory")} count={counts.noInventory}>no inventory</Toggle>
        </div>

        {isLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
          : filtered.length === 0 ? <Empty>NOTHING MATCHES THESE FILTERS</Empty>
          : (
            <>
              <table className="w-full" style={{ tableLayout: "fixed" }}>
                <colgroup>
                  {/* The last column is 124, not 46: the rescan control is
                      hover-only but still 114 px wide, and under
                      table-layout:fixed anything wider than its column spills
                      out of the panel instead of being clipped. Reserving the
                      space also stops the row shifting on hover. */}
                  <col /><col width="78" /><col width="186" /><col width="68" /><col width="100" /><col width="90" /><col width="124" />
                </colgroup>
                <thead>
                  <tr className="rule">
                    <th className="eyebrow font-normal text-left px-4 py-2">Endpoint</th>
                    <th className="eyebrow font-normal text-left py-2">Agent</th>
                    <th className="eyebrow font-normal text-left py-2">Severity</th>
                    <th className="eyebrow font-normal text-right py-2">Open</th>
                    <th className="eyebrow font-normal text-left py-2 pl-4">Access</th>
                    <th className="eyebrow font-normal text-right py-2">Seen</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {page.map(m => (
                    <tr key={m.id} className="tr tr-hover cursor-pointer group"
                      onClick={() => navigate(`/machines/${m.id}`)}>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span style={{ color: "var(--text)", fontWeight: 500 }}>{m.hostname}</span>
                          <StateTag machine={m} />
                        </div>
                        <div className="mono mt-0.5" style={{ fontSize: 11, color: "var(--text-4)" }}>{m.username}</div>
                      </td>
                      <td className="py-2.5 mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {m.agent_version ?? "—"}
                      </td>
                      {/* Severity chips deep-link into that machine's findings at
                          that severity — two clicks saved on the most common
                          next question, "which critical ones?". */}
                      <td className="py-2.5" onClick={e => e.stopPropagation()}>
                        <div className="flex gap-1.5 flex-wrap">
                          {m.open_critical > 0 && (
                            <SevChip sev="critical" count={m.open_critical} compact
                              to={`/machines/${m.id}?severity=critical`} />
                          )}
                          {m.open_high > 0 && (
                            <SevChip sev="high" count={m.open_high} compact
                              to={`/machines/${m.id}?severity=high`} />
                          )}
                          {m.open_medium > 0 && (
                            <SevChip sev="medium" count={m.open_medium} compact
                              to={`/machines/${m.id}?severity=medium`} />
                          )}
                          {m.total_open === 0 && (
                            <span className="mono" style={{ fontSize: 11, color: "var(--text-4)" }}>clean</span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 mono text-right" style={{ color: m.total_open ? "var(--text-2)" : "var(--text-4)" }}>
                        {m.total_open || "—"}
                      </td>
                      <td className="py-2.5 pl-4">
                        <FdaBadge granted={m.fda_granted} detail={m.fda_detail} quiet />
                      </td>
                      <td className="py-2.5 mono text-right" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {timeAgo(m.last_seen)}
                      </td>
                      <td className="py-2.5 pr-4 text-right opacity-0 group-hover:opacity-100 transition-opacity"
                        style={{ overflow: "hidden" }}
                        onClick={e => e.stopPropagation()}>
                        <RescanButton machineId={m.id} size="sm" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <CursorPager offset={offset} pageSize={PAGE_SIZE} shown={page.length}
                hasMore={offset + PAGE_SIZE < filtered.length}
                onChange={o => { setOffset(o); window.scrollTo({ top: 0, behavior: "smooth" }); }}
                noun="endpoints" />
            </>
          )}
      </Panel>
    </div>
  );
}

/** Rendered only when the endpoint is in a state someone should act on. */
function StateTag({ machine }: { machine: Machine }) {
  if (machine.agent_status === "uninstalled") return <Tag tone="warn">uninstalled</Tag>;
  if (Date.now() - parseUTC(machine.last_seen).getTime() > OFFLINE_MS) return <Tag>offline</Tag>;
  return null;
}
