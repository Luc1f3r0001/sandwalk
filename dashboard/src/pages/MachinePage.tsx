/**
 * One endpoint, in detail.
 *
 * Same moves as the rest of the console: the source rainbow is gone (a second
 * copy of it lived here, drifting from the one in SoftwarePage), the boxed
 * cards become hairline sections, and the summary leads with the number of
 * credentials that actually answered rather than a raw finding count.
 */
import { useState, useMemo } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useParams, useSearchParams } from "react-router-dom";
import { timeAgo, toLocalTime } from "../utils/time";
import { displayName } from "../utils/softwareName";
import { api } from "../api/client";
import { buildGroupedChips, sourcesForGroup, labelForSource } from "../utils/sourceGroups";
import { FdaDetailPanel, missingBinaries } from "../components/FdaBadge";
import { RescanButton } from "../components/RescanButton";
import { ValidateAllButton } from "../components/ValidateAllButton";
import { FindingDetailModal } from "../components/FindingDetailModal";
import { Pager } from "../components/Pager";
import {
  PageHead, Panel, Tile, TileRow, SevChip, SevMark, LiveChip, Chip, Toggle, Action,
  SearchField, Empty, Modal, DetailRow,
} from "../components/console";
import type { Finding, SoftwareItem } from "../types";

const STATES: [string, string][] = [
  ["open", "open"], ["removed_active", "removed · live"], ["rotated", "rotated"], ["fixed", "fixed"],
];
const SEVERITIES = ["critical", "high", "medium", "low"];
const SW_PAGE_SIZE = 50;

type SwEntry = SoftwareItem & { sources: string[]; installed_paths: string[] };

export function MachinePage() {
  const { id } = useParams<{ id: string }>();
  // Tab and finding filters live in the URL. The roster's severity chips link
  // straight to `?severity=critical` on this page, so these have to be readable
  // from the address bar rather than held in local state — otherwise arriving
  // by link would silently land on the unfiltered list.
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "software" ? "software" : "secrets";
  const state = sp.get("status") ?? "open";
  const sev = sp.get("severity") || "";
  const [sel, setSel] = useState<Finding | null>(null);

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(sp);
    if (!value || next.get(key) === value) next.delete(key);
    else next.set(key, value);
    setSp(next, { replace: true });
  }
  const setTab = (t: string) => {
    const next = new URLSearchParams(sp);
    if (t === "software") next.set("tab", "software"); else next.delete("tab");
    setSp(next, { replace: true });
  };

  const [swSearch, setSwSearch] = useState("");
  const [swSource, setSwSource] = useState("");
  const [swStatus, setSwStatus] = useState<"installed" | "removed">("installed");
  const [swOffset, setSwOffset] = useState(0);
  const [selectedSw, setSelectedSw] = useState<SwEntry | null>(null);
  const [invMsg, setInvMsg] = useState("");

  const refreshInventory = useMutation({
    mutationFn: () => api.requestRescan(id!, "inventory"),
    onSuccess: () => {
      setInvMsg("queued — updates in a few minutes");
      setTimeout(() => setInvMsg(""), 5000);
    },
  });

  const { data: md } = useQuery({ queryKey: ["machine", id], queryFn: () => api.getMachine(id!), refetchInterval: 30_000 });
  const { data: findings, isLoading } = useQuery({
    queryKey: ["findings", id, state, sev],
    queryFn: () => api.getFindings({ machine_id: id, status: state || undefined, severity: sev || undefined, limit: 500 }),
    refetchInterval: 30_000,
    enabled: tab === "secrets",
  });
  const { data: swData, isLoading: swLoading } = useQuery({
    queryKey: ["machine-software", id, swStatus],
    queryFn: () => api.getMachineSoftware(id!, undefined, swStatus),
    enabled: tab === "software",
  });

  // Server deduplicates by (name, version) — the same package in several
  // locations arrives as one entry with merged sources[] and installed_paths[].
  const machineSoftware = (swData?.software ?? []) as SwEntry[];

  const swFiltered = useMemo(() => {
    const allSources = [...new Set(machineSoftware.flatMap(i => i.sources))];
    const groupSources = swSource ? sourcesForGroup(swSource, allSources) : [];
    const q = swSearch.trim().toLowerCase();
    return machineSoftware.filter(item =>
      (!q || item.name.toLowerCase().includes(q)) &&
      (!swSource || item.sources.some(s => groupSources.includes(s))));
  }, [machineSoftware, swSearch, swSource]);

  const m = md?.machine;
  if (!m) return <Empty>LOADING<span className="blink">_</span></Empty>;

  // Aggregates computed by the detail endpoint, not present on the Machine
  // model, so this reaches past the type deliberately.
  const mx = m as unknown as {
    open_findings?: number; removed_active?: number;
    confirmed_active?: number; open_critical?: number;
  };
  // From the endpoint, NOT from the findings list above — that list is narrowed
  // by whichever filter chips are active, so counting it would make the summary
  // change every time someone clicked a filter.
  const live = mx.confirmed_active ?? 0;
  const missing = missingBinaries(m.fda_detail);
  const swPage = swFiltered.slice(swOffset, swOffset + SW_PAGE_SIZE);

  return (
    <div className="space-y-3">
      <PageHead
        title={m.hostname}
        sub={
          <>
            {m.username} · {m.os} · agent {m.agent_version ?? "—"} · seen {timeAgo(m.last_seen)}
            {m.fda_granted === false && (
              <span style={{ color: "var(--crit)" }}>
                {" "}· no full-disk access{missing.length ? ` for ${missing.join(", ")}` : ""}, scan is partial
              </span>
            )}
          </>
        }
        actions={
          <>
            <RescanButton machineId={m.id} />
            <ValidateAllButton machineId={m.id} />
          </>
        }
      />

      {/* Each tile filters the list below it, except live — this page's finding
          query has no verified filter, so that one goes to the fleet-wide view
          rather than pretending to narrow in place. */}
      <TileRow cols={4}>
        <Tile label="Live credentials" tone="live" value={live || "—"}
          to="/findings?verified=true" sub="answered when tried" />
        <Tile label="Open" value={mx.open_findings ?? m.total_open}
          to={`/machines/${m.id}?status=open`} sub="matched in a file" />
        <Tile label="Removed · live" value={mx.removed_active ?? 0}
          to={`/machines/${m.id}?status=removed_active`} sub="file gone, rotate it" />
        <Tile label="Critical" value={mx.open_critical || "—"}
          to={`/machines/${m.id}?severity=critical`} sub="by severity" />
      </TileRow>
      <FdaDetailPanel detail={m.fda_detail} />

      <div className="flex items-center gap-5">
        <Toggle on={tab === "secrets"} onClick={() => setTab("secrets")}>secrets</Toggle>
        <Toggle on={tab === "software"} onClick={() => setTab("software")}>software</Toggle>
      </div>

      {tab === "secrets" ? (
        <Panel title={`Secrets on this endpoint — ${findings?.length ?? 0}`} pad={false}>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5 rule">
            <span className="eyebrow" style={{ color: "var(--text-4)" }}>state</span>
            {STATES.map(([v, l]) => (
              <Toggle key={v} on={state === v} onClick={() => setParam("status", v)}>{l}</Toggle>
            ))}
            <span className="eyebrow ml-2" style={{ color: "var(--text-4)" }}>severity</span>
            {SEVERITIES.map(s => (
              <Toggle key={s} on={sev === s} onClick={() => setParam("severity", s)}>{s}</Toggle>
            ))}
          </div>

          {isLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
            : (findings?.length ?? 0) === 0 ? <Empty>NOTHING MATCHES THESE FILTERS</Empty>
            : (
              <table className="w-full" style={{ fontSize: 13, tableLayout: "fixed" }}>
                <colgroup><col width="210" /><col /><col width="140" /><col width="110" /><col width="92" /><col width="90" /></colgroup>
                <thead>
                  <tr className="rule">
                    {["Type", "File", "Preview", "Liveness", "State", "Found"].map((h, i) => (
                      <th key={h} className={`eyebrow py-2 font-normal ${i === 0 || i === 5 ? "px-4" : "pr-4"}`}
                        style={{ textAlign: i >= 3 ? "right" : "left" }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {findings!.map(f => (
                    <tr key={f.id} className="tr tr-hover cursor-pointer" onClick={() => setSel(f)}>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <SevMark sev={f.severity} />
                          <span className="truncate" style={{ color: "var(--text)" }}>{f.pattern_name}</span>
                        </div>
                      </td>
                      <td className="py-2.5 pr-4 mono truncate" style={{ fontSize: 11, color: "var(--text-3)" }}
                        title={f.file_path}>
                        {f.file_path.replace(/^\/Users\/[^/]+/, "~")}
                        {f.source_type === "git" && <span className="eyebrow ml-2" style={{ color: "var(--text-4)" }}>git</span>}
                      </td>
                      <td className="py-2.5 pr-4 mono truncate" style={{ fontSize: 11, color: "var(--text-2)" }}>
                        {f.value_preview}
                      </td>
                      <td className="py-2.5 pr-4 text-right"><Liveness f={f} /></td>
                      <td className="py-2.5 pr-4 mono text-right" style={{ fontSize: 10, letterSpacing: "0.06em", textTransform: "uppercase", color: f.status === "removed_active" ? "var(--ember)" : "var(--text-3)" }}>
                        {f.status === "removed_active" ? "removed" : f.status}
                      </td>
                      <td className="py-2.5 px-4 mono text-right" style={{ fontSize: 11, color: "var(--text-4)" }}>
                        {timeAgo(f.first_seen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
        </Panel>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <Toggle on={swStatus === "installed"} onClick={() => { setSwStatus("installed"); setSwSource(""); setSwOffset(0); }}>installed</Toggle>
            <Toggle on={swStatus === "removed"} onClick={() => { setSwStatus("removed"); setSwSource(""); setSwOffset(0); }} tone="ember">removed</Toggle>
            {m.agent_version?.startsWith("1.4.") && (
              <>
                <Action onClick={() => refreshInventory.mutate()} disabled={refreshInventory.isPending}>
                  {refreshInventory.isPending ? "queuing…" : "↺ refresh inventory"}
                </Action>
                {invMsg && <span className="mono" style={{ fontSize: 11, color: "var(--ember)" }}>{invMsg}</span>}
              </>
            )}
          </div>

          {swLoading ? <Empty>LOADING<span className="blink">_</span></Empty>
            : (swData?.total ?? 0) === 0 ? <Empty>NO INVENTORY — TRIGGER A FULL SCAN</Empty>
            : (
              <>
                <div className="flex flex-wrap items-center gap-1.5">
                  {buildGroupedChips(
                    Object.entries(swData!.by_source).map(([src, items]) => ({ source: src, total: (items as unknown[]).length }))
                  ).map(g => (
                    <Chip key={g.label} label={g.label} count={g.total} on={swSource === g.label}
                      onClick={() => { setSwSource(swSource === g.label ? "" : g.label); setSwOffset(0); }} />
                  ))}
                  {swSource && (
                    <Chip dashed label="clear" on={false}
                      onClick={() => { setSwSource(""); setSwOffset(0); }} />
                  )}
                </div>

                <SearchField value={swSearch} onChange={v => { setSwSearch(v); setSwOffset(0); }}
                  placeholder="package name…" />

                {swFiltered.length === 0 ? <Empty>NO PACKAGES MATCH</Empty> : (
                  <>
                    <div>
                      {swPage.map((item, i) => (
                        <div key={`${item.name}-${item.version}-${i}`}
                          className="tr tr-hover cursor-pointer flex items-center justify-between gap-4"
                          style={{ padding: "9px 0" }}
                          onClick={() => setSelectedSw(item)}>
                          <div className="flex items-baseline gap-2.5 min-w-0">
                            <span className="mono truncate" style={{ fontSize: 13, color: "var(--text)" }}>{displayName(item)}</span>
                            {item.version && (
                              <span className="mono flex-shrink-0" style={{ fontSize: 11, color: "var(--text-4)" }}>{item.version}</span>
                            )}
                            {item.has_lifecycle_scripts && (
                              <span className="eyebrow flex-shrink-0" style={{ color: "var(--crit)" }}>lifecycle scripts</span>
                            )}
                          </div>
                          <div className="flex items-baseline gap-3 flex-shrink-0 mono" style={{ fontSize: 11, color: "var(--text-3)" }}>
                            <span>{item.sources.map(labelForSource).join(", ")}</span>
                            {item.synced_at && <span style={{ color: "var(--text-4)" }}>{timeAgo(item.synced_at)}</span>}
                          </div>
                        </div>
                      ))}
                    </div>
                    <Pager offset={swOffset} pageSize={SW_PAGE_SIZE} total={swFiltered.length}
                      onChange={o => { setSwOffset(o); window.scrollTo({ top: 0, behavior: "smooth" }); }}
                      noun="packages" />
                  </>
                )}
              </>
            )}
        </div>
      )}

      {sel && <FindingDetailModal finding={sel} onClose={() => setSel(null)} />}

      {selectedSw && (
        <Modal title="Package" onClose={() => setSelectedSw(null)}>
          <div className="pb-4 rule">
            <div className="mono" style={{ fontSize: 15, color: "var(--text)" }}>{displayName(selectedSw)}</div>
            <div className="mono mt-1" style={{ fontSize: 12, color: "var(--text-3)" }}>
              {selectedSw.version ? `${selectedSw.version} · ` : ""}{selectedSw.sources.map(labelForSource).join(", ")}
            </div>
          </div>
          <div className="pt-2">
            <DetailRow label="Install path">
              {selectedSw.installed_paths.length > 0
                ? selectedSw.installed_paths.map((p, i) => (
                    <div key={i} className="mono break-all" style={{ fontSize: 11, color: "var(--text)" }}>{p}</div>
                  ))
                : <span style={{ color: "var(--text-4)" }}>—</span>}
            </DetailRow>
            {selectedSw.bundle_identifier && (
              <DetailRow label="Bundle ID"><span className="mono" style={{ fontSize: 11 }}>{selectedSw.bundle_identifier}</span></DetailRow>
            )}
            {selectedSw.extension_id && (
              <DetailRow label="Extension ID"><span className="mono" style={{ fontSize: 11 }}>{selectedSw.extension_id}</span></DetailRow>
            )}
            <DetailRow label="Last seen">{selectedSw.synced_at ? toLocalTime(selectedSw.synced_at) : "—"}</DetailRow>
            <DetailRow label="Endpoint">{m.hostname} · {m.username}</DetailRow>
            {selectedSw.has_lifecycle_scripts && (
              <DetailRow label="Risk">
                <span style={{ color: "var(--crit)" }}>
                  Runs preinstall / postinstall scripts — a supply-chain execution path.
                </span>
              </DetailRow>
            )}
          </div>
        </Modal>
      )}
    </div>
  );
}

function Liveness({ f }: { f: Finding }) {
  const mark = (text: string, color: string) => (
    <span className="mono" style={{ fontSize: 10, letterSpacing: "0.06em", textTransform: "uppercase", color }}>{text}</span>
  );
  if (f.pattern_id === "ssh_private_key") {
    if (f.ssh_has_passphrase === false) return mark("no passphrase", "var(--crit)");
    if (f.ssh_has_passphrase === true) return mark("protected", "var(--text-3)");
    return mark("—", "var(--text-4)");
  }
  if (f.verified_active === true) return mark("answered", "var(--ember)");
  if (f.verified_active === false) return mark("rejected", "var(--text-3)");
  return mark("—", "var(--text-4)");
}
