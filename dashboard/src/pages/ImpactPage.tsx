/**
 * "Package X is compromised — what does that mean for us?"
 *
 * Restyled into the console vocabulary. The logic is unchanged and deliberately
 * so: the one-pass bucketing, the page-scoped expand, the coverage statement on
 * every result, and the "this is not an all-clear" wording on a failed lookup
 * are all load-bearing and are preserved exactly.
 *
 * The one visual judgement worth stating: the "not present in the fleet" result
 * is no longer a green reassurance panel. This answer is only ever as good as
 * inventory coverage, and dressing it in green invites people to stop reading
 * before the sentence that says how many machines were not searched.
 */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, ChevronDown, ExternalLink } from "lucide-react";
import { api } from "../api/client";
import { parseTarget, downloadBlob, sourceLabel } from "../utils/impact";
import { PageHead, Panel, Tile, TileRow, SevMark, Action, Empty } from "../components/console";
import type { ImpactMachine, ImpactSecret } from "../types";

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const IMPACT_PAGE_SIZE = 25;

/** Secrets for one machine, revealed under its row. */
function SecretList({ secrets }: { secrets: ImpactSecret[] }) {
  if (secrets.length === 0) {
    return (
      <p className="mono py-3" style={{ fontSize: 11, color: "var(--text-4)" }}>
        No live credentials found on this machine.
      </p>
    );
  }
  const sorted = [...secrets].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9));
  return (
    <div className="pt-3 pb-1">
      <div className="eyebrow pb-2" style={{ color: "var(--text-4)" }}>
        open secrets here — {secrets.length}
      </div>
      {sorted.map(s => (
        <div key={s.finding_id} className="flex items-baseline gap-3 py-1.5"
          style={{ borderTop: "1px solid var(--line)" }}>
          <SevMark sev={s.severity} />
          <span className="flex-shrink-0" style={{ fontSize: 12, color: "var(--text)" }}>{s.pattern_name}</span>
          <span className="mono truncate" style={{ fontSize: 11, color: "var(--text-3)", minWidth: 110 }}>
            {s.file_path}
          </span>
          <span className="mono ml-auto flex-shrink-0" style={{ fontSize: 11, color: "var(--text-4)" }}>
            {s.value_preview}
          </span>
          {/* 'git' means committed to history — rotation alone is not enough. */}
          {s.source_type === "git" && (
            <span className="eyebrow flex-shrink-0" style={{ color: "var(--ember)" }}>git</span>
          )}
        </div>
      ))}
    </div>
  );
}

export function ImpactPage() {
  const navigate = useNavigate();
  // Query lives in the URL so a lookup is shareable and bookmarkable — during an
  // incident the same link gets pasted into a ticket or a Slack thread.
  const [params, setParams] = useSearchParams();
  const submitted = params.get("q") ?? "";
  const [input, setInput] = useState(submitted);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  // Secret previews are partial credential material and the exported file lands
  // unencrypted on someone's laptop. Off unless explicitly asked for.
  const [includePreviews, setIncludePreviews] = useState(false);
  const [page, setPage] = useState(1);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const target = submitted ? parseTarget(submitted) : null;


  const { data: result, isFetching, isError, error } = useQuery({
    queryKey: ["impact", target?.ecosystem, target?.name, target?.version],
    queryFn: () => api.lookupImpact({
      name: target!.name, ecosystem: target!.ecosystem, version: target!.version,
    }),
    enabled: !!target,
    // No staleTime, deliberately. This is credential-exposure data read during
    // an incident — always re-read rather than serve a cached answer.
    staleTime: 0,
    retry: false,
  });

  const run = (q: string) => {
    setInput(q);
    setParams(q ? { q } : {});
    setExpanded(new Set());
    setPage(1);
  };

  const toggle = (id: string) => setExpanded(prev => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const secrets = result?.secrets ?? [];

  // Bucket secrets by machine ONCE, then look them up.
  //
  // This was previously a `secrets.filter()` per machine, called from inside a
  // sort comparator. For a fleet-wide package (hundreds of machines, thousands of secrets)
  // that is ~5.5M array iterations for the sort plus ~700K for the render —
  // every render, including every keystroke and every expand toggle. It froze
  // the tab and could take the whole browser down with it.
  const { byMachine, machines, nCritical, nAnswered } = useMemo(() => {
    const bucket = new Map<string, ImpactSecret[]>();
    let crit = 0;
    let answered = 0;
    for (const s of secrets) {
      const arr = bucket.get(s.machine_id);
      if (arr) arr.push(s); else bucket.set(s.machine_id, [s]);
      if (s.severity === "critical") crit++;
      if (s.verified_active) answered++;
    }
    // Precompute the sort key so the comparator does no work beyond comparing
    // numbers — a comparator is called O(n log n) times and must stay cheap.
    const rows = (result?.machines ?? []).map(m => {
      const mine = bucket.get(m.machine_id) ?? [];
      return {
        m,
        criticals: mine.reduce((n, s) => n + (s.severity === "critical" ? 1 : 0), 0),
        count: mine.length,
      };
    });
    rows.sort((a, b) =>
      b.criticals - a.criticals || b.count - a.count || a.m.hostname.localeCompare(b.m.hostname));
    return { byMachine: bucket, machines: rows.map(r => r.m), nCritical: crit, nAnswered: answered };
  }, [result]);

  const secretsFor = (m: ImpactMachine) => byMachine.get(m.machine_id) ?? [];
  const criticalsFor = (m: ImpactMachine) =>
    secretsFor(m).reduce((n, s) => n + (s.severity === "critical" ? 1 : 0), 0);
  const answeredFor = (m: ImpactMachine) =>
    secretsFor(m).reduce((n, s) => n + (s.verified_active ? 1 : 0), 0);

  const cov = result?.coverage;

  // Paginate. A fleet-wide package hits hundreds of machines, and "expand all" nests
  // thousands of credential rows inside them — enough DOM to hang the tab.
  const totalPages = Math.max(1, Math.ceil(machines.length / IMPACT_PAGE_SIZE));
  const pageSafe = Math.min(page, totalPages);
  const pageMachines = machines.slice((pageSafe - 1) * IMPACT_PAGE_SIZE, pageSafe * IMPACT_PAGE_SIZE);
  const allOpen = pageMachines.length > 0 && pageMachines.every(m => expanded.has(m.machine_id));

  return (
    <div className="space-y-3">
      <PageHead
        title="Impact analysis"
        sub="Paste a compromised package identifier — a purl, a registry URL, or name@version. Omit the version to see every version present." />

      {/* Query — one ruled line and one action, matching every other input. */}
      <div>
        <div className="flex items-center gap-4">
          <input
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => e.key === "Enter" && run(input)}
            placeholder="pkg:npm/chalk@5.6.1 · https://npmjs.com/package/chalk · chalk@5.6.1"
            className="flex-1 mono"
            aria-label="Package identifier"
            style={{
              fontSize: 13, background: "transparent", color: "var(--text)",
              border: "none", borderBottom: "1px solid var(--line-2)",
              padding: "9px 0",
            }}
            onFocus={e => (e.currentTarget.style.borderBottomColor = "var(--text-3)")}
            onBlur={e => (e.currentTarget.style.borderBottomColor = "var(--line-2)")}
          />
          <Action onClick={() => run(input)} disabled={!input.trim() || isFetching}>
            {isFetching ? "resolving…" : "analyse →"}
          </Action>
        </div>

        {/* Never query without showing what was understood. When the ecosystem
            is unknown the search widens across all of them and this reports
            which actually matched, so the scope shown can never diverge from
            the scope used. */}
        {submitted && (
          <div className="mt-3 mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
            {target ? (
              <>
                resolved · {target.ecosystem
                  ? target.ecosystem
                  : result?.matched_ecosystems.length
                    ? `any → matched ${result.matched_ecosystems.join(", ")}`
                    : "any ecosystem"}
                {" · "}<span style={{ color: "var(--text)" }}>{target.name}</span>
                {" · "}{target.version || "all versions"}
              </>
            ) : (
              <span style={{ color: "var(--crit)" }}>
                could not parse — enter a purl, a registry URL, or name@version
              </span>
            )}
          </div>
        )}
      </div>

      {!submitted && <Empty>NO PACKAGE ANALYSED YET</Empty>}

      {target && isFetching && !result && (
        <Empty>RESOLVING {target.name.toUpperCase()} ACROSS THE FLEET<span className="blink">_</span></Empty>
      )}

      {isError && (
        <Panel title="Lookup failed">
          <p style={{ fontSize: 13, color: "var(--text-2)", lineHeight: 1.6, maxWidth: 620 }}>
            {(error as Error)?.message || "Unknown error"}
          </p>
          {/* A failed lookup must never read as "nothing found" — that is the
              dangerous failure mode for this feature. */}
          <p className="mt-2" style={{ fontSize: 13, color: "var(--crit)", lineHeight: 1.6, maxWidth: 620 }}>
            This is not an all-clear. The fleet was not successfully searched — retry before
            concluding anything.
          </p>
        </Panel>
      )}

      {result && machines.length === 0 && (
        <Panel title="Not found">
          <p className="lede" style={{ fontSize: 21 }}>
            {result.query.name}{result.query.version ? `@${result.query.version}` : ""} is not on any
            endpoint we have inventory for.
          </p>
          <p className="mt-3 mono" style={{ fontSize: 11, color: "var(--text-3)", lineHeight: 1.7 }}>
            searched {result.query.ecosystem ? `${result.query.ecosystem} only` : "all ecosystems"}
            {result.query.version ? ` · version ${result.query.version} exactly` : " · every version"}
            {cov && ` · ${cov.machines_with_inventory} of ${cov.machines_total} endpoints`}
          </p>
          {cov && cov.machines_total > cov.machines_with_inventory && (
            <p className="mt-2" style={{ fontSize: 13, color: "var(--ember)" }}>
              {cov.machines_total - cov.machines_with_inventory} endpoints report no inventory at all.
              They were not searched, and this answer does not cover them.
            </p>
          )}
        </Panel>
      )}

      {result && machines.length > 0 && (
        <>
          <Panel title="Blast radius">
            <TileRow cols={4}>
              <Tile label="Endpoints affected" value={machines.length} />
              {/* The lookup filters on status='open' only — it never checks
                  verified_active — so a single "live credentials" figure here
                  would be counting every open finding on an affected machine
                  and calling it live. Split into the honest pair. */}
              <Tile label="Open secrets" value={secrets.length} to="/findings" sub="on those endpoints" />
              <Tile label="Answered" value={nAnswered || "—"} tone={nAnswered > 0 ? "live" : undefined}
                to="/findings?verified=true" sub="verified against provider" />
              <Tile label="Critical" value={nCritical || "—"}
                to="/findings?severity=critical" sub="on those endpoints" />
            </TileRow>

            <p className="mt-5" style={{ fontSize: 13, color: "var(--text-2)", lineHeight: 1.6, maxWidth: "66ch" }}>
              Treat every credential on an affected endpoint as exfiltrated — that is how
              credential-harvesting worms operate. Highest exposure first; expand an endpoint to see
              what needs rotating.
            </p>

            <div className="flex items-center gap-5 mt-5">
              <Action disabled={exporting}
                onClick={async () => {
                  setExporting(true);
                  setExportError(null);
                  try {
                    const { blob, filename } = await api.exportImpactCsv({
                      name: result.query.name,
                      ecosystem: result.query.ecosystem,
                      version: result.query.version,
                      include_previews: includePreviews,
                    });
                    downloadBlob(filename, blob);
                  } catch (e) {
                    setExportError((e as Error).message || "Export failed");
                  } finally {
                    setExporting(false);
                  }
                }}>
                {exporting ? "exporting…" : "↓ export csv"}
              </Action>
              <label className="flex items-center gap-2 mono select-none"
                style={{ fontSize: 11, color: "var(--text-3)", cursor: "pointer" }}>
                <input type="checkbox" checked={includePreviews}
                  onChange={e => setIncludePreviews(e.target.checked)} style={{ cursor: "pointer" }} />
                include previews
              </label>
              {exportError && <span className="mono" style={{ fontSize: 11, color: "var(--crit)" }}>{exportError}</span>}
            </div>
          </Panel>

          <Panel title={`Affected endpoints — ${machines.length}`}>
            <div className="flex justify-end pb-2">
              <Action
                // Scoped to the visible page on purpose: expanding every affected endpoint
                // endpoints at once is what makes the DOM unmanageable.
                onClick={() => setExpanded(allOpen ? new Set() : new Set(pageMachines.map(m => m.machine_id)))}>
                {allOpen ? "collapse page" : "expand page"}
              </Action>
            </div>

            {pageMachines.map(mc => {
              const isOpen = expanded.has(mc.machine_id);
              const mine = secretsFor(mc);
              const crit = criticalsFor(mc);
              const ans = answeredFor(mc);
              return (
                <div key={mc.machine_id} className="tr">
                  <div onClick={() => toggle(mc.machine_id)} className="cursor-pointer py-3"
                    style={{ background: isOpen ? "var(--raise)" : "transparent" }}>
                    <div className="flex items-baseline justify-between gap-4 mb-1">
                      <div className="flex items-baseline gap-2 min-w-0 flex-wrap">
                        {isOpen
                          ? <ChevronDown className="w-3.5 h-3.5 flex-shrink-0" style={{ color: "var(--text-3)", transform: "translateY(2px)" }} />
                          : <ChevronRight className="w-3.5 h-3.5 flex-shrink-0" style={{ color: "var(--text-4)", transform: "translateY(2px)" }} />}
                        <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text)" }}>{mc.hostname}</span>
                        <span className="mono" style={{ fontSize: 11, color: "var(--text-4)" }}>{mc.username}</span>
                        {!mc.fda_granted && (
                          <span className="eyebrow" style={{ color: "var(--crit)" }}>no access · partial scan</span>
                        )}
                        {/* Reaching the machine page is an explicit action,
                            since the row click is the expand toggle. */}
                        <button
                          onClick={e => { e.stopPropagation(); navigate(`/machines/${mc.machine_id}?tab=software`); }}
                          title="Open endpoint" aria-label="Open endpoint"
                          style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-4)" }}
                          onMouseEnter={e => (e.currentTarget.style.color = "var(--text)")}
                          onMouseLeave={e => (e.currentTarget.style.color = "var(--text-4)")}>
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      </div>
                      <div className="flex items-baseline gap-3 flex-shrink-0 mono" style={{ fontSize: 12 }}>
                        {crit > 0 && <span style={{ color: "var(--crit)" }}>{crit} critical</span>}
                        {ans > 0 && <span style={{ color: "var(--live)" }}>{ans} answered</span>}
                        <span style={{ color: mine.length > 0 ? "var(--text-2)" : "var(--text-4)" }}>
                          {mine.length} open
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 mono pl-5 min-w-0"
                      style={{ fontSize: 11, color: "var(--text-4)" }}>
                      <span style={{ color: "var(--text-3)" }}>{mc.versions.join(", ")}</span>
                      <span>·</span>
                      <span>{mc.sources.map(sourceLabel).join(", ")}</span>
                      <span>·</span>
                      <span className="truncate">{mc.installed_paths.join(", ")}</span>
                    </div>

                    {isOpen && <div className="pl-5"><SecretList secrets={mine} /></div>}
                  </div>
                </div>
              );
            })}

            {totalPages > 1 && (
              <div className="flex items-center justify-between pt-4">
                <span className="mono" style={{ fontSize: 10, letterSpacing: "0.06em", color: "var(--text-4)" }}>
                  page {pageSafe} of {totalPages}
                </span>
                <div className="flex gap-5">
                  <Action disabled={pageSafe <= 1}
                    onClick={() => { setPage(p => Math.max(1, p - 1)); setExpanded(new Set()); }}>
                    ← prev
                  </Action>
                  <Action disabled={pageSafe >= totalPages}
                    onClick={() => { setPage(p => Math.min(totalPages, p + 1)); setExpanded(new Set()); }}>
                    next →
                  </Action>
                </div>
              </div>
            )}
          </Panel>

          {/* Coverage — stated on every result, not only the empty one. */}
          {cov && (
            <p className="mono" style={{ fontSize: 11, color: "var(--text-4)", lineHeight: 1.7 }}>
              Scope: {cov.machines_with_inventory} of {cov.machines_total} endpoints report software
              inventory; {cov.machines_total - cov.machines_with_inventory} are not covered. Results
              reflect each endpoint's last completed scan.
            </p>
          )}
        </>
      )}
    </div>
  );
}
