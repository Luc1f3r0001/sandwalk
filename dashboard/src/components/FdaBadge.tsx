import { ShieldCheck, ShieldAlert, ShieldQuestion } from "lucide-react";

/** Per-binary PPPC grants, e.g. {"sandwalk":true,"kingfisher":true,"osqueryi":false}. */
export type FdaDetail = Record<string, boolean> | null | undefined;

/** Binaries the Sandwalk PPPC profile grants, in the order we report them. */
const BINARIES = ["sandwalk", "kingfisher", "osqueryi"] as const;

/** What breaks when a given binary loses Full Disk Access. */
const CONSEQUENCE: Record<string, string> = {
  sandwalk: "daemon cannot read protected paths — secret scanning degraded",
  kingfisher: "scan worker cannot open files — findings will be missed",
  osqueryi: "no safari_ext, chrome_ext_*, firefox_addon or login_item inventory",
};

export function missingBinaries(detail: FdaDetail): string[] {
  if (!detail) return [];
  return BINARIES.filter((b) => b in detail && detail[b] === false);
}

/**
 * `granted` is the AND of every binary in `detail` (agents 1.4.38+). Older
 * agents send only `granted`, so `detail` is undefined and this renders exactly
 * as it always did.
 */
export function FdaBadge({
  granted,
  detail,
  compact,
  quiet,
}: {
  granted?: boolean | null;
  detail?: FdaDetail;
  compact?: boolean;
  /** List mode: render nothing when access is fine. A pill on every healthy row
   *  is noise, and a green pill on nearly every row actively competes with the
   *  one colour that is supposed to mean "act now". Only the gap is worth ink. */
  quiet?: boolean;
}) {
  const missing = missingBinaries(detail);
  const title = missing.length
    ? `No Full Disk Access: ${missing.join(", ")}`
    : undefined;

  if (quiet) {
    if (granted === true) return null;
    return (
      <span
        className="font-mono"
        style={{
          fontSize: 10,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: granted === false ? "var(--crit)" : "var(--text-4)",
        }}
        title={granted === false ? title ?? "No Full Disk Access" : "Full Disk Access not reported"}
      >
        {granted === false ? (missing.length ? `no ${missing[0]}` : "no access") : "unknown"}
      </span>
    );
  }

  if (granted === true)
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-medium"
        style={{ background: "var(--green-bg)", color: "var(--green)" }}
        title={detail ? `Granted: ${BINARIES.filter((b) => detail?.[b]).join(", ")}` : undefined}
      >
        <ShieldCheck className="w-3 h-3" />
        {compact ? "FDA" : "Granted"}
      </span>
    );

  if (granted === false)
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-medium"
        style={{ background: "var(--red-bg)", color: "var(--red)" }}
        title={title}
      >
        <ShieldAlert className="w-3 h-3" />
        {compact
          ? missing.length
            ? `No FDA: ${missing[0]}`
            : "No FDA"
          : missing.length
          ? `Denied — ${missing.join(", ")}`
          : "Denied"}
      </span>
    );

  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs"
      style={{ background: "var(--muted-bg)", color: "var(--text-3)" }}
    >
      <ShieldQuestion className="w-3 h-3" />
      {compact ? "—" : "Unknown"}
    </span>
  );
}

/**
 * Per-binary breakdown for the machine detail page. Renders nothing for agents
 * older than 1.4.38, which never send `fda_detail` — an empty panel would imply
 * "no grants" where the truth is "not reported".
 */
export function FdaDetailPanel({ detail }: { detail?: FdaDetail }) {
  if (!detail || Object.keys(detail).length === 0) return null;
  return (
    <div className="mt-3">
      <div className="text-xs font-medium mb-1.5" style={{ color: "var(--text-3)" }}>
        Full Disk Access by binary
      </div>
      <div className="flex flex-col gap-1">
        {BINARIES.filter((b) => b in detail).map((b) => {
          const ok = detail[b] === true;
          return (
            <div key={b} className="flex items-baseline gap-2 text-xs">
              <span
                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded font-mono"
                style={{
                  background: ok ? "var(--green-bg)" : "var(--red-bg)",
                  color: ok ? "var(--green)" : "var(--red)",
                  minWidth: "5.5rem",
                }}
              >
                {ok ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
                {b}
              </span>
              {!ok && (
                <span style={{ color: "var(--text-3)" }}>{CONSEQUENCE[b]}</span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
