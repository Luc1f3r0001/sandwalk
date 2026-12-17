/**
 * Every secret the fleet has reported.
 *
 * Rebuilt around a FACET RAIL, which is what every console in this genre uses
 * for a findings explorer (Datadog's is the closest analogue). Three reasons it
 * beats the row of inline toggles it replaces:
 *
 *   · Facets carry COUNTS. "critical 12" tells you whether a filter is worth
 *     clicking before you click it. A bare toggle labelled "critical" does not,
 *     and on this fleet the difference between a dozen and a thousand is the whole triage
 *     decision.
 *   · They stay visible while you read results, so "what am I actually looking
 *     at" is always answered on screen — the most common way an operator
 *     misreads a filtered list.
 *   · Vertical space is free in a rail; horizontal space above a table is not.
 *     The old layout spent four full rows before the first result.
 *
 * The credential-type facet is the one that matters most here: Google API Key
 * is ~91% of open findings on this fleet, almost all of it public Firebase
 * config. Taking it out of the list in one click is the difference between a
 * queue and a haystack.
 */
import { useState, useEffect, useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams, Link } from "react-router-dom";
import { timeAgo } from "../utils/time";
import { api } from "../api/client";
import { FindingDetailModal } from "../components/FindingDetailModal";
import {
  PageHead, Panel, Tile, TileRow, SevMark, LiveChip, Tag,
  CursorPager, Empty, fmt,
} from "../components/console";
import type { Sev } from "../components/console";
import type { Finding } from "../types";

const PAGE = 50;

const SEV_BAR: Record<Sev, string> = {
  critical: "var(--crit-bar)", high: "var(--high-bar)",
  medium: "var(--med-bar)", low: "var(--low-bar)",
};

export function FindingsPage() {
  const [sp, setSp] = useSearchParams();
  const [offset, setOffset] = useState(0);
  const [sel, setSel] = useState<Finding | null>(null);

  // Filters live in the URL, not in component state. A filtered list of live
  // credentials is exactly the thing someone pastes into a ticket or a Slack
  // thread during an incident, and it has to survive that trip.
  const sev  = sp.get("severity") || "";
  const stat = sp.get("status") ?? "open";
  const src  = sp.get("source") || "";
  const ver  = sp.get("verified") || "";
  const cat  = sp.get("category") || "";
  const pid  = sp.get("pattern_id") || "";

  useEffect(() => { setOffset(0); }, [sp]);

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(sp);
    // Clicking the active facet clears it. A facet rail with no way back out
    // strands people on an empty list.
    if (!value || next.get(key) === value) next.delete(key);
    else next.set(key, value);
    setSp(next, { replace: true });
  }

  const { data: stats } = useQuery({ queryKey: ["stats"], queryFn: api.getStats, refetchInterval: 60_000 });

  const { data, isLoading } = useQuery({
    queryKey: ["findings", sev, stat, cat, src, pid, ver, offset],
    // One row more than the page, so "is there a next page" is answered by the
    // data rather than guessed from a total the endpoint never returns.
    queryFn: () => api.getFindings({
      severity: sev || undefined,
      status: stat || undefined,
      category: cat || undefined,
      source_type: src || undefined,
      pattern_id: pid || undefined,
      verified: ver || undefined,
      limit: PAGE + 1,
      offset,
    }),
    refetchInterval: 30_000,
  });

  const hasMore = (data?.length ?? 0) > PAGE;
  const rows = (data ?? []).slice(0, PAGE);
  const activeCount = [sev, src, ver, cat, pid].filter(Boolean).length + (stat !== "open" ? 1 : 0);

  // Counts come from /findings/stats, which is unfiltered — so a facet shows
  // the size of the whole bucket, not of the current view. That is the honest
  // reading of "critical 12": how many exist. Showing the intersection would
  // need a per-facet aggregate the API does not expose, and guessing it would
  // be worse than omitting it.
  const sevCount: Record<Sev, number | undefined> = {
    critical: stats?.critical_findings,
    high: stats?.high_findings,
    medium: stats?.medium_findings,
    low: stats?.low_findings,
  };
  const types = useMemo(() => (stats?.top_finding_types ?? []).slice(0, 8), [stats]);

  return (
    <div className="space-y-3">
      <PageHead
        title="Secrets"
        sub="Every credential the fleet has reported, and whether it still works."

      />

      {/* Each tile is the filter it names. */}
      <TileRow cols={5}>
        <Tile label="Secrets found" value={fmt(stats?.open_findings)} to="/findings" sub="still present" />
        <Tile label="Critical" value={fmt(stats?.critical_findings)}
          to="/findings?severity=critical" sub="by severity" />
        <Tile label="On disk" value={fmt(stats?.machine_findings)}
          to="/findings?source=machine" sub="delete and rotate" />
        <Tile label="In git history" value={fmt(stats?.git_findings)}
          to="/findings?source=git" sub="cannot be deleted" />
        <Tile label="Removed · live" value={fmt(stats?.removed_active_count)}
          to="/findings?status=removed_active" sub="file gone, rotate it" />
      </TileRow>

      <div className="grid gap-2.5 items-start" style={{ gridTemplateColumns: "228px minmax(0,1fr)" }}>

        {/* ── Facet rail ───────────────────────────────────────────────── */}
        <div className="tile">
          <div className="flex items-center justify-between px-3.5 py-2.5 rule">
            <span className="eyebrow">Filters</span>
            {activeCount > 0 && (
              <button onClick={() => setSp(new URLSearchParams(), { replace: true })}
                className="mono lnk"
                style={{ fontSize: 10, background: "none", border: "none", cursor: "pointer" }}>
                clear {activeCount}
              </button>
            )}
          </div>

          <FacetGroup label="Severity">
            {(["critical", "high", "medium", "low"] as Sev[]).map(s => (
              <Facet key={s} label={s} on={sev === s} onClick={() => setParam("severity", s)}
                count={sevCount[s]} dot={SEV_BAR[s]} />
            ))}
          </FacetGroup>

          <FacetGroup label="Where">
            <Facet label="on disk" on={src === "machine"} onClick={() => setParam("source", "machine")}
              count={stats?.machine_findings} />
            <Facet label="in git" on={src === "git"} onClick={() => setParam("source", "git")}
              count={stats?.git_findings} />
          </FacetGroup>

          <FacetGroup label="State">
            <Facet label="open" on={stat === "open"} onClick={() => setParam("status", "open")}
              count={stats?.open_findings} />
            <Facet label="removed · live" on={stat === "removed_active"} onClick={() => setParam("status", "removed_active")}
              count={stats?.removed_active_count} />
            <Facet label="rotated" on={stat === "rotated"} onClick={() => setParam("status", "rotated")}
              count={stats?.rotated_count} />
            <Facet label="fixed" on={stat === "fixed"} onClick={() => setParam("status", "fixed")} />
          </FacetGroup>

          {/* The facet that actually clears the haystack on this fleet. */}
          {types.length > 0 && (
            <FacetGroup label="Credential type" last>
              {types.map(t => (
                <Facet key={t.name} label={t.name} count={t.count} title={t.name}
                  on={!!t.id && pid === t.id}
                  onClick={() => t.id && setParam("pattern_id", t.id)}
                  disabled={!t.id} />
              ))}
            </FacetGroup>
          )}
        </div>

        {/* ── Results ──────────────────────────────────────────────────── */}
        <Panel title={activeCount > 0 ? "Filtered results" : "All results"} pad={false}>
          {isLoading ? <Empty>SCANNING<span className="blink">_</span></Empty>
            : rows.length === 0 ? <Empty>NOTHING MATCHES THESE FILTERS</Empty>
            : (
              <div className="overflow-x-auto">
                <table className="w-full" style={{ minWidth: 780 }}>
                  <colgroup>
                    <col width="30" /><col /><col width="160" /><col width="188" /><col width="104" /><col width="80" />
                  </colgroup>
                  <thead>
                    <tr className="rule">
                      <th />
                      <th className="eyebrow font-normal text-left py-2">Credential</th>
                      <th className="eyebrow font-normal text-left py-2">Endpoint</th>
                      <th className="eyebrow font-normal text-left py-2">File</th>
                      <th className="eyebrow font-normal text-right py-2">Where</th>
                      <th className="eyebrow font-normal text-right py-2 px-4">Found</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map(f => (
                      <tr key={f.id} className="tr tr-hover cursor-pointer" onClick={() => setSel(f)}>
                        <td className="pl-4 py-2.5"><SevMark sev={f.severity} /></td>
                        <td className="py-2.5 pr-4">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span style={{ color: "var(--text)" }}>{f.pattern_name}</span>
                            {f.status === "removed_active" && <Tag tone="warn">removed</Tag>}
                          </div>
                          {/* The redacted hint sits under the name rather than in
                              its own column: it is identifying detail, not a
                              field anyone scans down. */}
                          <div className="mono mt-0.5 truncate" style={{ fontSize: 10.5, color: "var(--text-4)" }}>
                            {f.value_preview}
                          </div>
                        </td>
                        <td className="py-2.5 pr-4">
                          <div className="flex items-center gap-1.5">
                            <Link to={`/machines/${f.machine_id}`} onClick={e => e.stopPropagation()}
                              className="lnk truncate" style={{ color: "var(--text-2)" }}>
                              {f.hostname}
                            </Link>
                            {f.source_type === "git" && <Tag>git</Tag>}
                          </div>
                        </td>
                        <td className="py-2.5 pr-4 mono truncate" style={{ fontSize: 11, color: "var(--text-3)" }}
                          title={f.file_path}>
                          {f.file_path.replace(/^\/Users\/[^/]+/, "~")}
                        </td>
                        <td className="py-2.5 pr-4 text-right"><Where f={f} /></td>
                        <td className="py-2.5 px-4 mono text-right" style={{ fontSize: 11, color: "var(--text-4)" }}>
                          {timeAgo(f.first_seen)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <CursorPager offset={offset} pageSize={PAGE} shown={rows.length}
                  hasMore={hasMore} onChange={setOffset} noun="secrets" />
              </div>
            )}
        </Panel>
      </div>

      {sel && <FindingDetailModal finding={sel} onClose={() => setSel(null)} />}
    </div>
  );
}

/* ── facet rail pieces ───────────────────────────────────────────────────── */

function FacetGroup({ label, children, last }: { label: string; children: React.ReactNode; last?: boolean }) {
  return (
    <div className={`px-3.5 py-2.5 ${last ? "" : "rule"}`}>
      <div className="eyebrow mb-1.5" style={{ color: "var(--text-4)" }}>{label}</div>
      <div className="flex flex-col gap-px">{children}</div>
    </div>
  );
}

function Facet({
  label, count, on, onClick, dot, muted, title, disabled,
}: {
  label: string;
  count?: number;
  on: boolean;
  onClick: () => void;
  dot?: string;
  muted?: boolean;
  title?: string;
  /** Older servers omit pattern_id from the stats payload. Rather than render a
   *  facet that looks clickable and silently does nothing, mark it inert. */
  disabled?: boolean;
}) {
  return (
    <button onClick={onClick} aria-pressed={on} title={title} disabled={disabled}
      className="flex items-center gap-2 w-full text-left"
      style={{
        background: on ? "var(--raise)" : "transparent",
        border: "none", borderRadius: 4,
        cursor: disabled ? "default" : "pointer",
        padding: "3px 6px", margin: "0 -6px",
        color: on ? "var(--text)" : muted || disabled ? "var(--text-3)" : "var(--text-2)",
        fontSize: 12, transition: "background 110ms ease, color 110ms ease",
      }}
      onMouseEnter={e => { if (!on && !disabled) e.currentTarget.style.background = "var(--row-hover)"; }}
      onMouseLeave={e => { if (!on && !disabled) e.currentTarget.style.background = "transparent"; }}>
      {dot && <span style={{ width: 6, height: 6, borderRadius: 2, background: dot, flex: "none" }} />}
      <span className="truncate flex-1">{label}</span>
      {count !== undefined && (
        <span className="mono" style={{ fontSize: 10.5, color: on ? "var(--text-2)" : "var(--text-4)" }}>
          {count.toLocaleString()}
        </span>
      )}
    </button>
  );
}

/**
 * Replaces the old "liveness" column.
 *
 * That column reported whether the credential still worked — but validate-or-
 * remove means production only keeps findings it has confirmed active, so it
 * read ANSWERED on every row and its filter had one populated value and two
 * permanently empty ones. It was labelling a distinction that does not exist
 * in the data.
 *
 * Where the secret lives does vary, and it changes what you have to do: a
 * secret on disk can be deleted and rotated, one in git history cannot be
 * removed by deleting the file. An SSH key with no passphrase is called out
 * because it is usable as-is by anyone who obtains it.
 */
function Where({ f }: { f: Finding }) {
  const mark = (text: string, color: string) => (
    <span className="mono" style={{ fontSize: 10, letterSpacing: ".06em", textTransform: "uppercase", color }}>{text}</span>
  );
  if (f.pattern_id === "ssh_private_key" && f.ssh_has_passphrase === false) {
    return mark("no passphrase", "var(--crit)");
  }
  return f.source_type === "git"
    ? mark("in git", "var(--high)")
    : mark("on disk", "var(--text-3)");
}
