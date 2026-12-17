import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck, X, Loader2, Scan } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../App";
import type { ValidateAllResult } from "../types";
import { timeAgo, parseUTC } from "../utils/time";

// Admin action on the server; hidden from viewers rather than shown and refused.
export function ValidateAllButton(props: { machineId: string }) {
  const { role } = useAuth();
  return role === "admin" ? <ValidateAllButtonInner {...props} /> : null;
}

function ValidateAllButtonInner({ machineId }: { machineId: string }) {
  const [result, setResult] = useState<ValidateAllResult | null>(null);
  const qc = useQueryClient();

  // Poll rescan status to detect when revalidation is running
  const { data: rescanStatus } = useQuery({
    queryKey: ["rescan", machineId],
    queryFn: () => api.getRescanStatus(machineId),
    refetchInterval: 5_000,
  });

  const isRunning = rescanStatus?.status === "pending" &&
    rescanStatus?.scope === "revalidate";

  const mut = useMutation({
    mutationFn: () => api.validateAll(machineId),
    onSuccess: r => {
      setResult(r);
      qc.invalidateQueries({ queryKey: ["rescan", machineId] });
      qc.invalidateQueries({ queryKey: ["machine", machineId] });
      qc.invalidateQueries({ queryKey: ["findings"] });
    },
  });

  return (
    <>
      <button
        onClick={() => mut.mutate()}
        disabled={mut.isPending || isRunning}
        className="inline-flex items-center gap-1.5 font-mono transition-colors disabled:opacity-40"
        style={{
          padding: 0,
          fontSize: 11,
          letterSpacing: "0.06em",
          textTransform: "uppercase",
          background: "none",
          // Ember only while it is actually running — an idle action is not a
          // signal, and this button sat permanently green before.
          color: isRunning ? "var(--ember)" : "var(--text-2)",
          border: "none",
          cursor: isRunning ? "default" : "pointer",
        }}
        title={isRunning
          ? `Scanning open secrets on device — started ${timeAgo(rescanStatus!.requested_at!)}`
          : "Validate all open secrets on this device"}>
        {mut.isPending
          ? <Loader2 className="w-3.5 h-3.5 animate-spin" />
          : isRunning
          ? <Scan className="w-3.5 h-3.5 animate-pulse" />
          : <ShieldCheck className="w-3.5 h-3.5" />}
        {mut.isPending ? "Dispatching…" : isRunning ? "Scanning secrets…" : "Re-validate"}
      </button>

      {/* Scanning overlay — shown while revalidation is active */}
      {isRunning && (
        // A tinted full-screen wash and two rings of radar animation to say
        // "a background job is running" was the loudest thing in the product
        // for one of the quietest facts. One line in the corner does it.
        <div className="fixed top-4 right-4 flex items-center gap-2.5 px-4 py-3"
          style={{
            background: "var(--panel)",
            border: "1px solid var(--line-2)",
            boxShadow: "0 6px 22px rgba(0,0,0,0.35)",
            zIndex: 9999,
          }}>
          <span className="ember-dot" />
          <div>
            <div className="font-mono" style={{ fontSize: 11, letterSpacing: "0.06em", textTransform: "uppercase", color: "var(--ember)" }}>
              Re-validating
            </div>
            <div style={{ fontSize: 11, color: "var(--text-3)", marginTop: 2 }}>
              Trying each secret on device — started {timeAgo(rescanStatus!.requested_at!)}
            </div>
          </div>
        </div>
      )}

      {/* Result modal */}
      {result && !isRunning && (
        <div className="fixed inset-0 flex items-center justify-center z-50"
          style={{ background: "rgba(0,0,0,0.7)" }}
          onClick={() => setResult(null)}>
          <div className="max-w-md w-full mx-4"
            style={{ background: "var(--panel)", border: "1px solid var(--line-2)" }}
            onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between px-5 py-4"
              style={{ borderBottom: "1px solid var(--line)" }}>
              <span className="font-mono" style={{ fontSize: 10, letterSpacing: "0.13em", textTransform: "uppercase", color: "var(--text-3)" }}>
                Re-validation dispatched
              </span>
              <button onClick={() => setResult(null)}
                style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-3)" }}>
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5">
              <p style={{ fontSize: 13, color: "var(--text-2)", lineHeight: 1.6 }}>{result.message}</p>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
