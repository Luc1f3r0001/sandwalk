/**
 * Scan queue and inventory activity.
 *
 * Two questions this console could not answer before:
 *   "did the fleet refresh I started actually finish?"  — there was no
 *      fleet-wide view of rescan_requests at all, only one machine at a time.
 *   "what did it change?"  — nothing surfaced inserts, updates or reaps.
 *
 * The design rule that shapes this panel: a request pending for six hours
 * against a laptop last seen six hours ago is a CLOSED LID, not a broken
 * agent. Those two must not look the same, so every pending row carries how
 * long it has waited AND how long the machine has been quiet, and the row is
 * called out only when the machine's silence is SHORTER than the request has
 * been outstanding — i.e. it has reported at some point since the request
 * was made and still has not picked up the work. No absolute time floor (D-2):
 * a 10-minute-old request against an endpoint that checked in 5 minutes ago
 * is just as much "awake and ignoring it" as a 6-hour-old one.
 */
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api } from "../api/client";
import { Panel, Toggle, Empty, fmt } from "./console";
import { timeAgo } from "../utils/time";
import type { ScanQueueEntry, SoftwareActivityRow } from "../types";

const SCOPE_LABEL: Record<string, string> = {
  inventory: "Inventory",
  revalidate: "Re-validate credentials",
  incremental: "Credential scan",
  standard: "Credential scan",
  full: "Credential scan (full)",
};
const scopeLabel = (s: string) => SCOPE_LABEL[s] ?? s;

/** Hours between two timestamps, or null if either is unusable. */
function hoursSince(ts?: string | null): number | null {
  if (!ts) return null;
  const t = Date.parse(ts.includes("T") ? ts : ts.replace(" ", "T") + "Z");
  if (Number.isNaN(t)) return null;
  return (Date.now() - t) / 3_600_000;
}

/** The key a pending request is tracked by for "is this row called out". */
const rowKey = (r: { machine_id: string; scope: string }) => `${r.machine_id}::${r.scope}`;

function Num({ v, dim }: { v: number | null; dim?: boolean }) {
  if (v === null) return <span style={{ color: "var(--text-4)" }}>—</span>;
  return (
    <span className="mono" style={{ color: dim && v === 0 ? "var(--text-4)" : "var(--text)" }}>
      {v.toLocaleString()}
    </span>
  );
}

/** Distinct from Empty — an error must never read as "queue is empty" or "0",
 *  since both would imply "clean" when the real answer is "unknown". */
function ErrorState({ children }: { children: ReactNode }) {
  return (
    <div className="mono py-10 text-center" style={{ fontSize: 11.5, color: "var(--high)" }}>
      {children}
    </div>
  );
}

interface ScanQueuePanelProps {
  /** Owned by the parent via the URL (milestone 6). Defaulted here so this
   *  component still renders correctly before that wiring lands — this is
   *  NOT component state, just a fallback for an unsupplied prop. */
  hours?: number;
  onHoursChange?: (hours: number) => void;
}

export function ScanQueuePanel({ hours = 24, onHoursChange }: ScanQueuePanelProps = {}) {
  const { data: queue, isLoading: qLoading, isError: qError } = useQuery({
    queryKey: ["scan-queue"], queryFn: api.getScanQueue, refetchInterval: 60_000,
  });
  // Historical window — re-running this expensive read on a timer would spend
  // it on a number that barely moves. staleTime instead of refetchInterval.
  const { data: act, isLoading: aLoading, isError: aError } = useQuery({
    queryKey: ["software-activity", hours], queryFn: () => api.getSoftwareActivity(hours),
    staleTime: 60_000,
  });

  const pending = queue?.pending ?? [];
  const byScope = queue?.by_scope ?? [];
  const totalPending = queue?.total_pending ?? pending.length;

  // The R2 rule, in one place: a row is called out only when the endpoint's
  // silence is SHORTER than the request's age — it has reported since the
  // request was made and still has not taken the work. R2.2 (silent longer
  // than the request has been outstanding => not called out) falls out of
  // this same comparison rather than needing its own branch. An endpoint that
  // has never reported (last_seen === null) can never be "awake and ignoring
  // work", so hoursSince(null) => null excludes it automatically.
  const stuckKeys = new Set(
    pending
      .filter(p => {
        const waited = hoursSince(p.requested_at);
        const quiet = hoursSince(p.last_seen);
        return waited !== null && quiet !== null && quiet < waited;
      })
      .map(rowKey)
  );

  // A fleet-wide refresh stamps every request with the SAME requested_at, so
  // ordering by it puts hundreds of identical rows in arbitrary order. Called-
  // out rows sort first (R2.4); within each group, most recent check-in first
  // (R2.5) — a laptop awake five minutes ago and still not working is the row
  // worth reading first, and the long-dark machines fall to the bottom.
  const ordered = [...pending].sort((a, b) => {
    const as = stuckKeys.has(rowKey(a)) ? 0 : 1;
    const bs = stuckKeys.has(rowKey(b)) ? 0 : 1;
    if (as !== bs) return as - bs;
    return (hoursSince(a.last_seen) ?? Infinity) - (hoursSince(b.last_seen) ?? Infinity);
  });

  return (
    <div className="space-y-3">
      {/* ── Queue ─────────────────────────────────────────────────────────── */}
      <Panel title="Scan queue"
        right={<span className="mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
          refreshes every 60s
        </span>}>
        {qLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
          : qError ? <ErrorState>COULD NOT LOAD SCAN QUEUE</ErrorState>
          : byScope.length === 0 ? <Empty>NOTHING QUEUED</Empty>
          : (
            <>
              <div className="flex flex-wrap gap-x-8 gap-y-2 pb-3">
                {byScope.map(s => (
                  <div key={s.scope}>
                    <div className="eyebrow" style={{ color: "var(--text-3)" }}>{scopeLabel(s.scope)}</div>
                    <div className="mono flex items-baseline gap-2" style={{ marginTop: 3 }}>
                      <span style={{ fontSize: 19, fontWeight: 600, color: s.pending ? "var(--text)" : "var(--text-3)" }}>
                        {s.pending.toLocaleString()}
                      </span>
                      <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                        waiting · {s.fulfilled.toLocaleString()} done
                      </span>
                    </div>
                  </div>
                ))}
              </div>

              {stuckKeys.size > 0 && (
                <div className="mono" style={{
                  fontSize: 11, color: "var(--high)", background: "var(--high-bg)",
                  border: "1px solid var(--high-bd)", borderRadius: 4,
                  padding: "6px 9px", marginBottom: 10,
                }}>
                  {stuckKeys.size} {stuckKeys.size === 1 ? "request has" : "requests have"} been waiting
                  while the endpoint keeps checking in — not picked up.
                </div>
              )}

              {pending.length === 0
                ? <Empty>QUEUE EMPTY — every request fulfilled</Empty>
                : <QueueTable rows={ordered} stuckIds={stuckKeys} totalPending={totalPending} />}
            </>
          )}
      </Panel>

      {/* ── Activity ──────────────────────────────────────────────────────── */}
      <Panel title="What the inventory scans changed"
        right={
          <div className="flex items-center gap-2">
            {[24, 72, 168].map(h => (
              <Toggle key={h} on={hours === h} onClick={() => onHoursChange?.(h)} caps={false}>
                {h === 168 ? "7d" : `${h}h`}
              </Toggle>
            ))}
          </div>
        }>
        {aLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
          : aError ? <ErrorState>COULD NOT LOAD INVENTORY ACTIVITY</ErrorState>
          : !act || act.machines.length === 0 ? <Empty>NO INVENTORY WRITES IN THIS WINDOW</Empty>
          : (
            <>
              <div className="flex flex-wrap gap-x-8 gap-y-2 pb-3">
                <Stat label="Endpoints" value={act.totals.machines} />
                <Stat label="Re-confirmed" value={act.totals.touched} />
                <Stat label="First seen" value={act.totals.new} />
                <Stat label="Removed" value={act.totals.removed} />
              </div>

              {!act.first_seen_available && (
                <div className="mono" style={{
                  fontSize: 11, color: "var(--text-3)", border: "1px solid var(--line)",
                  borderRadius: 4, padding: "6px 9px", marginBottom: 10,
                }}>
                  <b style={{ color: "var(--text-2)" }}>First seen is unavailable here.</b>{" "}
                  <code>software.first_seen</code> does not exist in this database, so a row
                  written for the first time cannot be told apart from one re-confirmed.
                  Re-confirmed and removed are exact.
                </div>
              )}

              <ActivityTable rows={act.machines} showNew={act.first_seen_available} />
            </>
          )}
      </Panel>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number | null }) {
  return (
    <div>
      <div className="eyebrow" style={{ color: "var(--text-3)" }}>{label}</div>
      <div className="mono" style={{ fontSize: 19, fontWeight: 600, marginTop: 3 }}>
        {value === null ? <span style={{ color: "var(--text-4)" }}>—</span> : fmt(value)}
      </div>
    </div>
  );
}

function QueueTable({ rows, stuckIds, totalPending }: {
  rows: ScanQueueEntry[]; stuckIds: Set<string>; totalPending: number;
}) {
  const shown = rows.slice(0, 60);
  return (
    <div style={{ overflowX: "auto" }}>
      <table className="w-full" style={{ fontSize: 13 }}>
        <thead>
          <tr className="rule">
            {["Endpoint", "Scan", "Agent", "Waiting", "Last check-in"].map((h, i) => (
              <th key={h} className="eyebrow pb-2 pr-4 font-normal"
                style={{ textAlign: i > 2 ? "right" : "left" }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {shown.map(r => {
            const waited = hoursSince(r.requested_at);
            const isStuck = stuckIds.has(rowKey(r));
            return (
              <tr key={rowKey(r) + r.requested_at} className="tr">
                <td className="py-2 pr-4 truncate" style={{ color: "var(--text)" }}>
                  {r.hostname ?? r.machine_id.slice(0, 8)}
                  {isStuck && (
                    <span className="mono" style={{ fontSize: 10, color: "var(--high)", marginLeft: 8 }}>
                      NOT PICKED UP
                    </span>
                  )}
                </td>
                <td className="py-2 pr-4 mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
                  {scopeLabel(r.scope)}
                </td>
                <td className="py-2 pr-4 mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
                  {r.agent_version ?? "—"}
                </td>
                <td className="py-2 pr-4 mono text-right" style={{ fontSize: 11, color: "var(--text-2)" }}>
                  {waited === null ? "—" : waited < 1 ? `${Math.round(waited * 60)}m` : `${waited.toFixed(0)}h`}
                </td>
                <td className="py-2 mono text-right" style={{ fontSize: 11, color: "var(--text-3)" }}>
                  {r.last_seen ? timeAgo(r.last_seen) : "never"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {totalPending > rows.length && (
        <div className="mono" style={{ fontSize: 11, color: "var(--text-4)", paddingTop: 8 }}>
          showing the {shown.length} longest-waiting of {totalPending.toLocaleString()}
        </div>
      )}
    </div>
  );
}

function ActivityTable({ rows, showNew }: { rows: SoftwareActivityRow[]; showNew: boolean }) {
  return (
    <div style={{ overflowX: "auto" }}>
      <table className="w-full" style={{ fontSize: 13 }}>
        <thead>
          <tr className="rule">
            <th className="eyebrow pb-2 pr-4 font-normal text-left">Endpoint</th>
            <th className="eyebrow pb-2 pr-4 font-normal text-right">Re-confirmed</th>
            <th className="eyebrow pb-2 pr-4 font-normal text-right">First seen</th>
            <th className="eyebrow pb-2 pr-4 font-normal text-right">Removed</th>
            <th className="eyebrow pb-2 font-normal text-right">Last write</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(r => (
            <tr key={r.machine_id} className="tr">
              <td className="py-2 pr-4 truncate" style={{ color: "var(--text)" }}>{r.hostname}</td>
              <td className="py-2 pr-4 text-right"><Num v={r.touched} dim /></td>
              <td className="py-2 pr-4 text-right">
                {showNew ? <Num v={r.new} dim /> : <span style={{ color: "var(--text-4)" }}>—</span>}
              </td>
              <td className="py-2 pr-4 text-right">
                <span className="mono" style={{ color: r.removed > 0 ? "var(--high)" : "var(--text-4)" }}>
                  {r.removed.toLocaleString()}
                </span>
              </td>
              <td className="py-2 mono text-right" style={{ fontSize: 11, color: "var(--text-3)" }}>
                {r.last_write ? timeAgo(r.last_write) : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
