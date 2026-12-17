import { useState, useRef, useEffect } from "react";
import { timeAgo, parseUTC } from "../utils/time";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, WifiOff, ChevronDown } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../App";

type ScanScope = "standard" | "full";

const SCOPE_LABELS: Record<ScanScope, { label: string; desc: string }> = {
  standard: { label: "Incremental",  desc: "Scan only changed files since last run" },
  full:     { label: "Full Scan",    desc: "Wipe manifest, scan all files + git history" },
};

// Dropdown position relative to viewport (fixed positioning escapes overflow-hidden)
type DropPos = { top?: number; bottom?: number; right: number };

// Queuing a rescan is an admin action on the server; a viewer would only meet a
// 403, so the control is not shown to them at all.
export function RescanButton(props: { machineId: string; size?: "sm"|"default" }) {
  const { role } = useAuth();
  return role === "admin" ? <RescanButtonInner {...props} /> : null;
}

function RescanButtonInner({ machineId, size = "default" }: { machineId: string; size?: "sm"|"default" }) {
  const qc = useQueryClient();
  const [scope, setScope] = useState<ScanScope>("standard");
  const [open, setOpen] = useState(false);
  const [dropPos, setDropPos] = useState<DropPos | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function handler(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  const { data: status } = useQuery({
    queryKey: ["rescan", machineId],
    queryFn: () => api.getRescanStatus(machineId),
    refetchInterval: 10_000,
  });

  const mut = useMutation({
    mutationFn: () => api.requestRescan(machineId, scope),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rescan", machineId] }),
  });

  const pending = status?.status === "pending";
  const sm = size === "sm";

  const stale = pending && status?.requested_at
    ? (Date.now() - parseUTC(status.requested_at!).getTime()) > 5 * 60 * 1000
    : false;

  const label = stale
    ? `Pending ${timeAgo(status!.requested_at!).replace(" ago", "")}`
    : pending ? "Scanning…"
    : SCOPE_LABELS[scope].label;

  // Text, not a filled split button. This control appears on every row of the
  // machines table, so a boxed pill twenty times over was the single heaviest
  // thing on that page. State is carried by colour: ember when a request has
  // gone stale, dim while one is in flight.
  const btnColor = stale ? "var(--ember)" : pending ? "var(--text-4)" : "var(--text-2)";

  function openDropdown(e: React.MouseEvent) {
    e.stopPropagation();
    if (pending) return;
    if (!open && ref.current) {
      const rect = ref.current.getBoundingClientRect();
      const dropHeight = 130; // ~2 items
      const rightFromViewport = window.innerWidth - rect.right;
      if (window.innerHeight - rect.bottom < dropHeight + 8) {
        // Not enough room below — anchor to bottom of button, open upward
        setDropPos({ bottom: window.innerHeight - rect.top + 4, right: rightFromViewport });
      } else {
        setDropPos({ top: rect.bottom + 4, right: rightFromViewport });
      }
    }
    setOpen(o => !o);
  }

  return (
    <div ref={ref} className="relative inline-flex" style={{ userSelect: "none" }}>
      {/* Main button */}
      <button
        onClick={e => { e.stopPropagation(); if (!pending) mut.mutate(); }}
        disabled={pending || mut.isPending}
        className="inline-flex items-center gap-1.5 font-mono transition-colors disabled:opacity-50"
        style={{
          padding: 0,
          fontSize: 11,
          letterSpacing: "0.06em",
          textTransform: "uppercase",
          background: "none", color: btnColor,
          border: "none",
          cursor: pending ? "default" : "pointer",
          whiteSpace: "nowrap",
        }}
        title={stale
          ? `Rescan requested ${timeAgo(status!.requested_at!)} — machine appears offline`
          : pending ? "Scan in progress…" : SCOPE_LABELS[scope].desc}
        onMouseEnter={e => !pending && (e.currentTarget.style.color = "var(--text)")}
        onMouseLeave={e => (e.currentTarget.style.color = btnColor)}>
        {stale
          ? <WifiOff className={sm ? "w-3 h-3" : "w-3.5 h-3.5"} />
          : <RefreshCw className={`${sm ? "w-3 h-3" : "w-3.5 h-3.5"} ${pending && !stale ? "animate-spin" : ""}`} />}
        {label}
      </button>

      {/* Dropdown arrow */}
      <button
        onClick={openDropdown}
        disabled={pending}
        className="inline-flex items-center justify-center transition-colors disabled:opacity-50"
        style={{
          padding: "0 0 0 4px",
          background: "none", color: btnColor,
          border: "none",
          cursor: pending ? "default" : "pointer",
        }}
        onMouseEnter={e => !pending && (e.currentTarget.style.color = "var(--text)")}
        onMouseLeave={e => (e.currentTarget.style.color = btnColor)}>
        <ChevronDown className="w-3 h-3" />
      </button>

      {/* Dropdown — fixed positioning escapes overflow-hidden on table containers */}
      {open && dropPos && (
        <div
          style={{
            position: "fixed",
            top: dropPos.top,
            bottom: dropPos.bottom,
            right: dropPos.right,
            zIndex: 9999,
            minWidth: 210,
            background: "var(--panel)",
            border: "1px solid var(--line-2)",
            boxShadow: "0 6px 22px rgba(0,0,0,0.35)",
          }}>
          {(Object.entries(SCOPE_LABELS) as [ScanScope, { label: string; desc: string }][]).map(([s, meta]) => (
            <button key={s} onClick={e => { e.stopPropagation(); setScope(s); setOpen(false); }}
              className="w-full text-left px-3 py-2.5 transition-colors"
              style={{
                display: "block",
                background: scope === s ? "var(--raise)" : "transparent",
                border: "none",
                borderLeft: `2px solid ${scope === s ? "var(--ember)" : "transparent"}`,
                cursor: "pointer",
              }}
              onMouseEnter={e => (e.currentTarget.style.background = "var(--row-hover)")}
              onMouseLeave={e => (e.currentTarget.style.background = scope === s ? "var(--raise)" : "transparent")}>
              <div style={{ fontSize: 12, fontWeight: 500, color: "var(--text)" }}>{meta.label}</div>
              <div style={{ fontSize: 11, color: "var(--text-3)", marginTop: 2 }}>{meta.desc}</div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
