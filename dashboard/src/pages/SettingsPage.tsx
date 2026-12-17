import { useState, useEffect, useMemo, useRef } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Trash2, ShieldOff, Users, AlertTriangle, CheckCircle, RefreshCw, FlaskConical, FileJson, Search, X } from "lucide-react";
import { api } from "../api/client";
import type { Machine } from "../types";
import { AdminsPanel } from "../components/AdminsPanel";
import { ScanQueuePanel } from "../components/ScanQueuePanel";
import { PageHead, Toggle } from "../components/console";

const CONFIRM_PHRASE = "DELETE ALL";
// Scans sits last, and Findings is the landing tab, deliberately. The Scans
// panel fires two queries on mount — including the per-window activity
// aggregate — so leading with it made every visit to Settings pay for a
// panel most visits do not open.
const TABS = ["Findings", "Machines", "Beta Channel", "Policy", "Scans"] as const;
type Tab = typeof TABS[number];

// The activity windows the Scans section offers. The selected one lives in the
// URL rather than component state: a filtered view is what gets pasted into a
// ticket during an incident, and local state silently breaks that link.
const ACTIVITY_WINDOWS = [24, 72, 168] as const;
const DEFAULT_WINDOW = 24;

/** Only a window the section actually offers is honoured — an arbitrary ?hours=
 *  from a hand-edited URL falls back rather than requesting a window whose
 *  toggle cannot be un-selected. */
function windowFromParam(raw: string | null): number {
  const parsed = Number(raw);
  return ACTIVITY_WINDOWS.some(w => w === parsed) ? parsed : DEFAULT_WINDOW;
}

// ── Reusable components ───────────────────────────────────────────────────────

function DangerCard({ title, description, buttonLabel, icon: Icon, onConfirm, requirePhrase, loading, result }: {
  title: string; description: string; buttonLabel: string; icon: React.ElementType;
  onConfirm: () => void; requirePhrase?: boolean; loading: boolean; result: string | null;
}) {
  const [phrase, setPhrase] = useState("");
  const [open, setOpen] = useState(false);
  const canSubmit = requirePhrase ? phrase === CONFIRM_PHRASE : true;
  function handle() { if (!canSubmit) return; onConfirm(); setOpen(false); setPhrase(""); }
  return (
    <div className="tile" style={{ padding: "16px 18px" }}>
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div style={{ background: "var(--raise)", border: "1px solid var(--line)", borderRadius: 5, padding: 7 }}>
            <Icon className="w-3.5 h-3.5" style={{ color: "var(--crit)" }} />
          </div>
          <div>
            <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text)", marginBottom: 4 }}>{title}</div>
            <div style={{ fontSize: 12, color: "var(--text-3)", lineHeight: 1.5 }}>{description}</div>
            {result && <div className="flex items-center gap-1.5 mt-2" style={{ fontSize: 12, color: "var(--ok)" }}><CheckCircle className="w-3.5 h-3.5" />{result}</div>}
          </div>
        </div>
        <button onClick={() => setOpen(o => !o)} disabled={loading} style={{ flexShrink: 0, fontSize: 12, fontWeight: 500, padding: "6px 14px", borderRadius: 6, border: "1px solid var(--red)", color: "var(--red)", background: "transparent", cursor: "pointer", opacity: loading ? 0.5 : 1 }}>
          {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : buttonLabel}
        </button>
      </div>
      {open && (
        <div style={{ marginTop: 14, padding: "14px 16px", background: "var(--bg)", border: "1px solid var(--red)", borderRadius: 8 }}>
          <div style={{ fontSize: 12, color: "var(--text-2)", marginBottom: requirePhrase ? 8 : 12 }}>
            {requirePhrase ? <>Type <strong>{CONFIRM_PHRASE}</strong> to confirm.</> : "Are you sure? This cannot be undone."}
          </div>
          {requirePhrase && (
            <input value={phrase} onChange={e => setPhrase(e.target.value)} placeholder={CONFIRM_PHRASE} autoFocus
              style={{ width: "100%", fontSize: 12, padding: "7px 10px", borderRadius: 6, border: `1px solid ${phrase === CONFIRM_PHRASE ? "var(--green)" : "var(--border)"}`, background: "var(--bg-row)", color: "var(--text)", marginBottom: 10, boxSizing: "border-box" }}
              onKeyDown={e => e.key === "Enter" && handle()} />
          )}
          <div className="flex gap-2">
            <button onClick={handle} disabled={!canSubmit} style={{ fontSize: 12, fontWeight: 600, padding: "6px 16px", borderRadius: 6, border: "none", background: canSubmit ? "var(--red)" : "var(--border)", color: canSubmit ? "#fff" : "var(--text-dim)", cursor: canSubmit ? "pointer" : "not-allowed" }}>Confirm</button>
            <button onClick={() => { setOpen(false); setPhrase(""); }} style={{ fontSize: 12, padding: "6px 14px", borderRadius: 6, border: "1px solid var(--border)", background: "transparent", color: "var(--text-3)", cursor: "pointer" }}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}

function MachineSearch({ machines, placeholder, onSelect, exclude }: {
  machines: Machine[]; placeholder: string; onSelect: (m: Machine) => void; exclude?: Set<string>;
}) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => {
    const lq = q.toLowerCase();
    return machines
      .filter(m => (!exclude || !exclude.has(m.id)) && (m.hostname.toLowerCase().includes(lq) || m.username.toLowerCase().includes(lq)))
      .slice(0, 8);
  }, [machines, q, exclude]);

  useEffect(() => {
    function close(e: MouseEvent) { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); }
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);

  return (
    <div ref={ref} style={{ position: "relative" }}>
      <div style={{ position: "relative" }}>
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 pointer-events-none" style={{ color: "var(--text-dim)" }} />
        <input value={q} onChange={e => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} placeholder={placeholder}
          style={{ width: "100%", paddingLeft: 32, paddingRight: 12, paddingTop: 8, paddingBottom: 8, borderRadius: 8, border: "1px solid var(--border)", background: "var(--bg-row)", color: "var(--text)", fontSize: 13, boxSizing: "border-box" }} />
      </div>
      {open && filtered.length > 0 && (
        <div style={{ position: "absolute", top: "calc(100% + 4px)", left: 0, right: 0, background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: 8, zIndex: 50, overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.3)" }}>
          {filtered.map(m => (
            <button key={m.id} onClick={() => { onSelect(m); setQ(""); setOpen(false); }}
              style={{ width: "100%", padding: "9px 14px", textAlign: "left", background: "transparent", border: "none", borderBottom: "1px solid var(--border)", cursor: "pointer", display: "flex", justifyContent: "space-between", alignItems: "center" }}
              onMouseEnter={e => (e.currentTarget.style.background = "var(--bg-row)")}
              onMouseLeave={e => (e.currentTarget.style.background = "transparent")}>
              <div>
                <span style={{ fontSize: 13, fontWeight: 600, color: "var(--text)" }}>{m.hostname}</span>
                <span style={{ fontSize: 11, color: "var(--text-3)", marginLeft: 8 }}>{m.username}</span>
              </div>
              <span style={{ fontSize: 11, color: "var(--text-dim)" }}>v{m.agent_version ?? "—"}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────


// ── Agent version channels ───────────────────────────────────────────────────
// Shows the configured channels AND what the fleet is actually running, because
// the two are routinely different: a machine only moves once it polls, updates
// and re-registers. "stable_channel = X" is what is being served, not what is
// installed — conflating them is how a rollout looks finished when it is not.
function VersionChannels() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["rollout"],
    queryFn: api.getRollout,
    refetchInterval: 60_000,
  });

  const Card = ({ label, version, count, total, tone }: {
    label: string; version: string; count?: number; total?: number; tone?: string;
  }) => (
    <div style={{ flex: 1, minWidth: 150, padding: "10px 14px" }}>
      <div className="font-mono" style={{ fontSize: 9.5, fontWeight: 700, letterSpacing: "0.1em", color: "var(--text-dim)" }}>
        {label}
      </div>
      <div className="font-mono" style={{ fontSize: 19, fontWeight: 700, letterSpacing: "-0.02em", color: tone ?? "var(--text)", marginTop: 3 }}>
        {version || "—"}
      </div>
      {count !== undefined && total !== undefined && (
        <div className="font-mono" style={{ fontSize: 10.5, color: "var(--text-3)", marginTop: 2, fontVariantNumeric: "tabular-nums" }}>
          {count} of {total} machine{total === 1 ? "" : "s"}
        </div>
      )}
    </div>
  );

  if (isLoading) {
    return (
      <div style={{ marginBottom: 20, padding: "14px", borderRadius: 8, background: "var(--bg-card)", border: "1px solid var(--border)" }}>
        <span className="font-mono" style={{ fontSize: 11, color: "var(--text-3)" }}>Loading version channels…</span>
      </div>
    );
  }
  if (isError || !data) {
    return (
      <div style={{ marginBottom: 20, padding: "14px", borderRadius: 8, background: "var(--red-bg)", border: "1px solid var(--red-bd)" }}>
        <span className="font-mono" style={{ fontSize: 11, color: "var(--red)" }}>Could not read the rollout configuration.</span>
      </div>
    );
  }

  const others = Object.entries(data.fleet.by_version)
    .filter(([v]) => v !== data.stable_channel && v !== data.beta_channel)
    .sort((a, b) => b[1] - a[1]);
  const laggards = others.reduce((n, [, c]) => n + c, 0);

  return (
    <div style={{ marginBottom: 20, borderRadius: 8, background: "var(--bg-card)", border: "1px solid var(--border)", overflow: "hidden" }}>
      <div style={{ display: "flex", flexWrap: "wrap" }}>
        <Card label="STABLE CHANNEL" version={data.stable_channel} count={data.fleet.on_stable} total={data.fleet.total} />
        <div style={{ borderLeft: "1px solid var(--border)" }} />
        <Card label="BETA CHANNEL" version={data.beta_channel} count={data.fleet.on_beta} total={data.beta_machine_count} tone="var(--amber)" />
        <div style={{ borderLeft: "1px solid var(--border)" }} />
        <div style={{ flex: 1, minWidth: 150, padding: "10px 14px" }}>
          <div className="font-mono" style={{ fontSize: 9.5, fontWeight: 700, letterSpacing: "0.1em", color: "var(--text-dim)" }}>
            ROLLOUT
          </div>
          <div className="font-mono" style={{ fontSize: 19, fontWeight: 700, letterSpacing: "-0.02em", color: "var(--text)", marginTop: 3, fontVariantNumeric: "tabular-nums" }}>
            {data.rollout_pct}%
          </div>
          <div className="font-mono" style={{ fontSize: 10.5, color: "var(--text-3)", marginTop: 2 }}>
            {data.rollout_pct === 0 ? "beta list only" : "of stable fleet on beta"}
          </div>
        </div>
      </div>

      {others.length > 0 && (
        <div style={{ borderTop: "1px solid var(--border)", background: "var(--bg)", padding: "8px 14px", display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span className="font-mono" style={{ fontSize: 9.5, fontWeight: 700, letterSpacing: "0.1em", color: "var(--text-dim)" }}>
            OTHER VERSIONS ({laggards})
          </span>
          {others.map(([v, c]) => (
            <span key={v} className="font-mono" style={{
              fontSize: 10, padding: "1px 6px", borderRadius: 3,
              background: "var(--bg-card)", border: "1px solid var(--border)", color: "var(--text-3)",
            }}>
              {v} <span style={{ color: "var(--text-dim)" }}>{c}</span>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function SettingsPage() {
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("Findings");
  const [searchParams, setSearchParams] = useSearchParams();
  const activityWindow = windowFromParam(searchParams.get("hours"));
  const setActivityWindow = (hours: number) => {
    const next = new URLSearchParams(searchParams);
    if (hours === DEFAULT_WINDOW) next.delete("hours");
    else next.set("hours", String(hours));
    setSearchParams(next, { replace: true });
  };
  const [results, setResults] = useState<Record<string, string>>({});
  const setResult = (key: string, msg: string) => setResults(r => ({ ...r, [key]: msg }));

  const { data: machines = [] } = useQuery({ queryKey: ["machines"], queryFn: api.getMachines });

  const clearAll = useMutation({ mutationFn: api.clearAllFindings, onSuccess: d => { setResult("clearAll", `Deleted ${d.deleted} findings.`); qc.invalidateQueries({ queryKey: ["findings"] }); qc.invalidateQueries({ queryKey: ["stats"] }); } });
  const removeNonActive = useMutation({ mutationFn: api.deleteNonActiveFindings, onSuccess: d => { setResult("nonActive", `Removed ${d.deleted} unconfirmed findings.`); qc.invalidateQueries({ queryKey: ["findings"] }); } });
  const cleanupBlanks = useMutation({ mutationFn: api.cleanupBlankMachines, onSuccess: d => { setResult("blanks", `Removed ${d.deleted.length} blank registration(s).`); qc.invalidateQueries({ queryKey: ["machines"] }); } });
  const deleteMachine = useMutation({ mutationFn: (id: string) => api.deleteMachine(id), onSuccess: (_, id) => { setResult("del_" + id, "Removed."); qc.invalidateQueries({ queryKey: ["machines"] }); } });

  // Beta machines and policy are READ-ONLY here. Both live in
  // terraform/policy/sandwalk-policies.json and change only through
  // `terraform apply` (1.4.48 trust hardening): agents run the
  // policy's osquery as root, so the dashboard must not be able to write it.
  const { data: policy, isLoading: policyLoading } = useQuery({ queryKey: ["policy"], queryFn: api.getPolicy });
  const currentBeta = useMemo(() => new Set<string>((policy?.beta_machines as string[]) ?? []), [policy]);
  const betaMachines = useMemo(() => machines.filter(m => currentBeta.has(m.id)), [machines, currentBeta]);
  const policyJson = useMemo(() => (policy ? JSON.stringify(policy, null, 2) : ""), [policy]);

  // Remove machine state
  const [selectedMachine, setSelectedMachine] = useState<Machine | null>(null);

  return (
    <div style={{ maxWidth: 780 }} className="space-y-3">
      {/* The one page where boxed, contained controls are the right answer:
          every action below is destructive and irreversible, so the visual
          containment is doing real work rather than decorating. */}
      <PageHead title="Settings"
        sub="Admin operations. Everything here is irreversible — read the description before confirming." />
      <div style={{ height: 28 }} />
      <AdminsPanel />

      <VersionChannels />

      {/* Tabs */}
      <div className="flex gap-5 mb-6 pb-2.5 rule">
        {TABS.map(t => (
          <Toggle key={t} on={tab === t} onClick={() => setTab(t)}>{t}</Toggle>
        ))}
      </div>

      {/* ── Scans tab ─────────────────────────────────────────────────────── */}
      {tab === "Scans" && <ScanQueuePanel hours={activityWindow} onHoursChange={setActivityWindow} />}

      {/* ── Findings tab ──────────────────────────────────────────────────── */}
      {tab === "Findings" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <DangerCard title="Clear all findings" description="Permanently deletes every finding across all machines. Run a full scan to repopulate." buttonLabel="Clear all" icon={Trash2} requirePhrase loading={clearAll.isPending} result={results["clearAll"] ?? null} onConfirm={() => clearAll.mutate()} />
          <DangerCard title="Remove unconfirmed findings" description="Deletes findings where verified_active ≠ 1, except the machine owner's own SSH keys." buttonLabel="Remove inactive" icon={ShieldOff} loading={removeNonActive.isPending} result={results["nonActive"] ?? null} onConfirm={() => removeNonActive.mutate()} />
        </div>
      )}

      {/* ── Machines tab ──────────────────────────────────────────────────── */}
      {tab === "Machines" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <DangerCard title="Cleanup blank registrations" description="Removes machine rows with no hostname or dummy names (test, guest, admin, etc.) along with orphan findings." buttonLabel="Cleanup" icon={Users} loading={cleanupBlanks.isPending} result={results["blanks"] ?? null} onConfirm={() => cleanupBlanks.mutate()} />

          <div className="tile" style={{ padding: "16px 18px" }}>
            <div className="flex items-start gap-3 mb-4">
              <div style={{ background: "var(--raise)", border: "1px solid var(--line)", borderRadius: 5, padding: 7 }}>
                <AlertTriangle className="w-3.5 h-3.5" style={{ color: "var(--crit)" }} />
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text)", marginBottom: 4 }}>Remove a machine</div>
                <div style={{ fontSize: 12, color: "var(--text-3)", lineHeight: 1.5 }}>Search for a machine and remove it along with all its findings permanently.</div>
              </div>
            </div>
            <MachineSearch machines={machines} placeholder="Search machine by hostname or username..." onSelect={setSelectedMachine} />
            {selectedMachine && (
              <div style={{ marginTop: 12, padding: "12px 14px", background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 8, display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <div>
                  <span style={{ fontSize: 13, fontWeight: 600, color: "var(--text)" }}>{selectedMachine.hostname}</span>
                  <span style={{ fontSize: 11, color: "var(--text-3)", marginLeft: 8 }}>{selectedMachine.username}</span>
                  <span style={{ fontSize: 11, color: "var(--text-dim)", marginLeft: 8 }}>{selectedMachine.total_open} open findings</span>
                  {results["del_" + selectedMachine.id] && <span style={{ fontSize: 11, color: "var(--green)", marginLeft: 8 }}>✓ Removed</span>}
                </div>
                <div className="flex gap-2">
                  <button onClick={() => setSelectedMachine(null)} style={{ fontSize: 12, padding: "5px 10px", borderRadius: 6, border: "1px solid var(--border)", background: "transparent", color: "var(--text-3)", cursor: "pointer" }}>
                    <X className="w-3 h-3" />
                  </button>
                  <button
                    onClick={() => { if (confirm(`Remove ${selectedMachine.hostname} and all its findings?`)) { deleteMachine.mutate(selectedMachine.id); setSelectedMachine(null); } }}
                    disabled={deleteMachine.isPending || !!results["del_" + selectedMachine.id]}
                    style={{ fontSize: 12, fontWeight: 600, padding: "5px 14px", borderRadius: 6, border: "none", background: "var(--red)", color: "#fff", cursor: "pointer" }}>
                    Remove
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ── Beta Channel tab ──────────────────────────────────────────────── */}
      {tab === "Beta Channel" && (
        <div>
          <div style={{ fontSize: 12, color: "var(--text-3)", marginBottom: 16, lineHeight: 1.6 }}>
            Beta machines receive the beta channel. The list is part of the policy file — edit{" "}
            <code style={{ fontSize: 11, background: "var(--bg-row)", padding: "1px 5px", borderRadius: 4 }}>terraform/policy/sandwalk-policies.json</code>{" "}
            and apply with Terraform to change it.
          </div>

          {/* Current beta machines */}
          <div style={{ marginBottom: 16, background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: 10, overflow: "hidden" }}>
            <div style={{ padding: "10px 16px", borderBottom: "1px solid var(--border)", background: "var(--bg)", fontSize: 11, fontWeight: 600, color: "var(--text-dim)", textTransform: "uppercase", letterSpacing: "0.08em" }}>
              Current Beta Machines ({betaMachines.length})
            </div>
            {policyLoading ? (
              <div style={{ padding: 16, fontSize: 12, color: "var(--text-dim)" }}>Loading...</div>
            ) : betaMachines.length === 0 ? (
              <div style={{ padding: 16, fontSize: 12, color: "var(--text-dim)" }}>No beta machines configured.</div>
            ) : betaMachines.map(m => (
              <div key={m.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 16px", borderBottom: "1px solid var(--border)" }}>
                <div>
                  <span style={{ fontSize: 13, fontWeight: 600, color: "var(--text)" }}>{m.hostname}</span>
                  <span style={{ fontSize: 11, color: "var(--text-3)", marginLeft: 8, fontFamily: "monospace" }}>{m.username}</span>
                  <span style={{ fontSize: 11, color: "var(--text-3)", marginLeft: 8 }}>v{m.agent_version ?? "—"}</span>
                </div>
              </div>
            ))}
          </div>

        </div>
      )}

      {/* ── Policy tab ────────────────────────────────────────────────────── */}
      {tab === "Policy" && (
        <div>
          <div style={{ fontSize: 12, color: "var(--text-3)", marginBottom: 16, lineHeight: 1.6 }}>
            Live policy served to all agents. Read-only: it changes only through{" "}
            <code style={{ fontSize: 11, background: "var(--bg-row)", padding: "1px 5px", borderRadius: 4 }}>terraform/policy/sandwalk-policies.json</code>{" "}
            and <code style={{ fontSize: 11, background: "var(--bg-row)", padding: "1px 5px", borderRadius: 4 }}>terraform apply</code>.
          </div>
          <pre style={{ margin: 0, maxHeight: 560, overflow: "auto", padding: 16, fontFamily: "monospace", fontSize: 12, lineHeight: 1.6, background: "var(--bg-card)", color: "var(--text)", border: "1px solid var(--border)", borderRadius: 10 }}>
            {policyLoading ? "Loading..." : policyJson}
          </pre>
        </div>
      )}
    </div>
  );
}
