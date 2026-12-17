/**
 * Shared console primitives.
 *
 * The vocabulary is taken from the tools security teams already use — Datadog
 * Cloud Security, Snyk, Orca, GitHub Advanced Security — because an operator
 * arriving here should not have to learn a new idiom for a job they already
 * know how to do.
 *
 * Three of those borrowed pieces do most of the work:
 *   Tile     a bordered box, small label over a large count. No chart.
 *   SevChips a one-line severity breakdown, replacing four stat cards.
 *   SevBar   a single stacked bar showing distribution — the one graphic in
 *            the product, and the only one that earns its space.
 */
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { ChevronLeft, ChevronRight, X } from "lucide-react";

export type Sev = "critical" | "high" | "medium" | "low";

const SEV_TOKEN: Record<Sev, { fg: string; bg: string; bd: string; bar: string }> = {
  critical: { fg: "var(--crit)", bg: "var(--crit-bg)", bd: "var(--crit-bd)", bar: "var(--crit-bar)" },
  high:     { fg: "var(--high)", bg: "var(--high-bg)", bd: "var(--high-bd)", bar: "var(--high-bar)" },
  medium:   { fg: "var(--med)",  bg: "var(--med-bg)",  bd: "var(--med-bd)",  bar: "var(--med-bar)" },
  low:      { fg: "var(--low)",  bg: "var(--low-bg)",  bd: "var(--low-bd)",  bar: "var(--low-bar)" },
};

/* ── Tile ───────────────────────────────────────────────────────────────── */

export function Tile({
  label, value, sub, to, tone, foot,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  to?: string;
  /** Only ever "live". Severity never colours a whole tile — it would put the
   *  ramp at page scale, which is exactly the bloat this design avoids. */
  tone?: "live";
  foot?: ReactNode;
}) {
  const inner = (
    <div className="tile px-4 py-3.5 h-full flex flex-col gap-1"
      style={{ transition: "border-color 120ms ease" }}>
      <div className="eyebrow">{label}</div>
      <div className="mono" style={{
        fontSize: 26, lineHeight: 1.1, fontWeight: 500,
        color: tone === "live" ? "var(--live)" : "var(--text)",
      }}>{value}</div>
      {sub && <div style={{ fontSize: 11.5, color: "var(--text-3)" }}>{sub}</div>}
      {foot && <div className="mt-1.5">{foot}</div>}
    </div>
  );
  if (!to) return inner;
  return (
    <Link to={to} className="block h-full"
      onMouseEnter={e => (e.currentTarget.firstElementChild as HTMLElement).style.borderColor = "var(--line-2)"}
      onMouseLeave={e => (e.currentTarget.firstElementChild as HTMLElement).style.borderColor = "var(--line)"}>
      {inner}
    </Link>
  );
}

export function TileRow({ children, cols = 4 }: { children: ReactNode; cols?: number }) {
  return (
    <div className="grid gap-2.5"
      style={{ gridTemplateColumns: `repeat(${cols}, minmax(0,1fr))` }}>
      {children}
    </div>
  );
}

/* ── Severity chips ─────────────────────────────────────────────────────── */

export function SevChip({
  sev, count, to, compact,
}: {
  sev: Sev;
  count: number;
  to?: string;
  compact?: boolean;
}) {
  const t = SEV_TOKEN[sev];
  const body = (
    <span className="mono inline-flex items-center gap-1.5"
      style={{
        fontSize: 10, letterSpacing: ".06em", textTransform: "uppercase",
        color: t.fg, background: t.bg, border: `1px solid ${t.bd}`,
        borderRadius: 3, padding: "2px 6px", whiteSpace: "nowrap",
      }}>
      <b style={{ fontWeight: 600 }}>{count.toLocaleString()}</b>
      {!compact && sev}
    </span>
  );
  return to ? <Link to={to}>{body}</Link> : body;
}

/** The one-line replacement for four severity stat cards. */
export function SevChips({
  counts, base, compact,
}: {
  counts: Partial<Record<Sev, number>>;
  /** Route prefix; each chip appends `severity=<sev>`. */
  base?: string;
  compact?: boolean;
}) {
  const order: Sev[] = ["critical", "high", "medium", "low"];
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {order.filter(s => (counts[s] ?? 0) > 0).map(s => (
        <SevChip key={s} sev={s} count={counts[s]!} compact={compact}
          to={base ? `${base}severity=${s}` : undefined} />
      ))}
    </div>
  );
}

/** Solid, and the only solid chip in the product. See index.css rule 3. */
export function LiveChip({ count, label = "live", to }: { count?: number; label?: string; to?: string }) {
  const body = (
    <span className="mono inline-flex items-center gap-1.5"
      style={{
        fontSize: 10, letterSpacing: ".07em", textTransform: "uppercase",
        color: "var(--live-ink)", background: "var(--live)",
        borderRadius: 3, padding: "2px 6px", fontWeight: 600, whiteSpace: "nowrap",
      }}>
      {count !== undefined && count.toLocaleString()} {label}
    </span>
  );
  return to ? <Link to={to}>{body}</Link> : body;
}

/* ── Severity bar ───────────────────────────────────────────────────────────
   One stacked bar, 6 px tall, no axis and no legend — the chip row above it is
   the legend. It answers "is this mostly high or mostly noise" at a glance,
   which four numbers alone genuinely do not.                                */

export function SevBar({ counts }: { counts: Partial<Record<Sev, number>> }) {
  const order: Sev[] = ["critical", "high", "medium", "low"];
  const total = order.reduce((n, s) => n + (counts[s] ?? 0), 0);
  if (total === 0) return null;
  return (
    <div className="flex w-full overflow-hidden" style={{ height: 6, borderRadius: 3, background: "var(--raise)" }}>
      {order.map(s => {
        const v = counts[s] ?? 0;
        if (v === 0) return null;
        return (
          <div key={s} title={`${v.toLocaleString()} ${s}`}
            style={{ width: `${(v / total) * 100}%`, background: SEV_TOKEN[s].bar, minWidth: 2 }} />
        );
      })}
    </div>
  );
}

/** Row-level severity marker for tables: a 2 px bar in the margin.
 *  display:block matters — a bare inline span ignores width/height, so this
 *  rendered as nothing in any table cell that was not itself a flex container. */
export function SevMark({ sev }: { sev: string }) {
  const t = SEV_TOKEN[(sev as Sev)] ?? SEV_TOKEN.low;
  return (
    <span aria-label={sev} title={sev}
      style={{ display: "block", width: 2, height: 15, background: t.bar, flex: "none", borderRadius: 1 }} />
  );
}

/** Severity as a bare word, coloured. For dense table cells. */
export function SevWord({ sev }: { sev: string }) {
  const t = SEV_TOKEN[(sev as Sev)] ?? SEV_TOKEN.low;
  return (
    <span className="mono" style={{ fontSize: 10, letterSpacing: ".06em", textTransform: "uppercase", color: t.fg }}>
      {sev}
    </span>
  );
}

/* ── Context tag ────────────────────────────────────────────────────────────
   The neutral outlined tag every one of these consoles uses for "in
   production" / "publicly accessible" — here: "git", "no access", "stale".  */

export function Tag({ children, tone = "plain" }: { children: ReactNode; tone?: "plain" | "warn" }) {
  return (
    <span className="mono inline-flex items-center"
      style={{
        fontSize: 9.5, letterSpacing: ".07em", textTransform: "uppercase",
        color: tone === "warn" ? "var(--high)" : "var(--text-3)",
        border: `1px solid ${tone === "warn" ? "var(--high-bd)" : "var(--line-2)"}`,
        borderRadius: 3, padding: "1px 5px", whiteSpace: "nowrap",
      }}>
      {children}
    </span>
  );
}

/* ── Panel ──────────────────────────────────────────────────────────────────
   A titled tile with an optional action in its header — the "MISCONFIGURATIONS
   … View All" block from Datadog's overview.                                */

export function Panel({
  title, action, actionTo, right, children, pad = true,
}: {
  title: string;
  action?: string;
  actionTo?: string;
  /** Controls in the header bar. `action`/`actionTo` render a link and win
   *  when both are supplied — a panel header holds one affordance, not two. */
  right?: ReactNode;
  children: ReactNode;
  pad?: boolean;
}) {
  return (
    <section className="tile flex flex-col">
      <div className="flex items-center justify-between px-4 py-2.5 rule">
        <span className="eyebrow">{title}</span>
        {action && actionTo ? (
          <Link to={actionTo} className="lnk mono" style={{ fontSize: 10.5 }}>
            {action} <span aria-hidden="true">→</span>
          </Link>
        ) : right}
      </div>
      <div className={pad ? "px-4 py-3.5 flex-1" : "flex-1"}>{children}</div>
    </section>
  );
}

/* ── Page head ──────────────────────────────────────────────────────────── */

export function PageHead({
  title, sub, actions,
}: {
  title: string;
  sub?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="flex items-start justify-between gap-6 flex-wrap">
      <div>
        <h1 style={{ fontSize: 19, fontWeight: 600, letterSpacing: "-0.01em" }}>{title}</h1>
        {sub && <p className="mt-1" style={{ fontSize: 12.5, color: "var(--text-3)" }}>{sub}</p>}
      </div>
      {actions && <div className="flex items-center gap-4 flex-shrink-0">{actions}</div>}
    </header>
  );
}

/* ── Controls ───────────────────────────────────────────────────────────── */

export function Toggle({
  on, onClick, children, count, tone = "plain", caps = true,
}: {
  on: boolean;
  onClick: () => void;
  children: ReactNode;
  count?: number;
  tone?: "plain" | "crit" | "ember";
  /** False for labels that carry their own casing — npm, Homebrew, pub.dev. */
  caps?: boolean;
}) {
  return (
    <button onClick={onClick} aria-pressed={on} className="mono"
      style={{
        fontSize: 11, letterSpacing: caps ? ".05em" : "0",
        textTransform: caps ? "uppercase" : "none",
        color: on ? "var(--text)" : "var(--text-3)",
        background: on ? "var(--raise)" : "transparent",
        border: `1px solid ${on ? "var(--line-2)" : "transparent"}`,
        borderRadius: 4, padding: "3px 8px", cursor: "pointer",
        transition: "color 120ms ease, background 120ms ease",
      }}
      onMouseEnter={e => !on && (e.currentTarget.style.color = "var(--text-2)")}
      onMouseLeave={e => !on && (e.currentTarget.style.color = "var(--text-3)")}>
      {children}{count !== undefined && count > 0 ? ` ${count}` : ""}
    </button>
  );
}

/**
 * Source-filter pill.
 *
 * Distinct from Toggle on purpose. A Toggle is a text switch among three or
 * four options; a Chip is one of ~25 ecosystem filters carrying its own count,
 * and at that quantity the eye needs a solid shape to land on. Selected state
 * is a full inversion — the strongest signal available without spending a hue,
 * which matters because a dozen of these can be on at once.
 *
 * `caps` is deliberately absent: these labels carry their own casing (npm,
 * Homebrew, pub.dev, CocoaPods) and uppercasing them throws that away.
 */
export function Chip({
  label, count, on, onClick, dashed,
}: {
  label: string;
  count?: number;
  on: boolean;
  onClick: () => void;
  /** For the "clear" affordance — present but plainly not a filter itself. */
  dashed?: boolean;
}) {
  return (
    <button onClick={onClick} aria-pressed={dashed ? undefined : on}
      className="inline-flex items-center gap-1.5 mono"
      style={{
        fontSize: 11,
        padding: "3px 10px",
        borderRadius: 999,
        cursor: "pointer",
        fontWeight: on ? 600 : 400,
        color: on ? "var(--bg)" : "var(--text-3)",
        background: on ? "var(--text)" : "transparent",
        border: `1px ${dashed ? "dashed" : "solid"} ${on ? "var(--text)" : "var(--line-2)"}`,
        transition: "background 110ms ease, color 110ms ease, border-color 110ms ease",
      }}
      onMouseEnter={e => { if (!on) { e.currentTarget.style.color = "var(--text)"; e.currentTarget.style.borderColor = "var(--text-4)"; } }}
      onMouseLeave={e => { if (!on) { e.currentTarget.style.color = "var(--text-3)"; e.currentTarget.style.borderColor = "var(--line-2)"; } }}>
      <span>{label}</span>
      {count !== undefined && <span style={{ opacity: 0.62 }}>{count.toLocaleString()}</span>}
    </button>
  );
}

export function Action({
  onClick, disabled, children, title,
}: {
  onClick: () => void;
  disabled?: boolean;
  children: ReactNode;
  /** Hover/AT hint. These labels are terse by design ("scan all",
   *  "refresh inventory") and the difference between them is not obvious
   *  from the words alone. */
  title?: string;
}) {
  return (
    <button onClick={onClick} disabled={disabled} title={title} className="mono"
      style={{
        fontSize: 11, letterSpacing: ".05em", textTransform: "uppercase",
        color: disabled ? "var(--text-4)" : "var(--text-2)",
        background: "transparent",
        border: `1px solid ${disabled ? "var(--line)" : "var(--line-2)"}`,
        borderRadius: 4, padding: "3px 9px",
        cursor: disabled ? "default" : "pointer",
        transition: "color 120ms ease, border-color 120ms ease",
      }}
      onMouseEnter={e => { if (!disabled) { e.currentTarget.style.color = "var(--text)"; e.currentTarget.style.borderColor = "var(--text-4)"; } }}
      onMouseLeave={e => { if (!disabled) { e.currentTarget.style.color = "var(--text-2)"; e.currentTarget.style.borderColor = "var(--line-2)"; } }}>
      {children}
    </button>
  );
}

export function SearchField({
  value, onChange, placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <input
      type="search" value={value} onChange={e => onChange(e.target.value)}
      placeholder={placeholder} className="w-full mono"
      style={{
        fontSize: 12, background: "var(--panel)", color: "var(--text)",
        border: "1px solid var(--line)", borderRadius: 5,
        padding: "6px 10px",
        // No `outline: none`. An inline outline beats the global
        // :focus-visible rule, and it left all three text inputs in the
        // product with no focus indicator whatsoever — a keyboard user
        // could not tell which field they were typing into. The border
        // shift below is a nicety on top of the ring, not a substitute.
      }}
      onFocus={e => (e.currentTarget.style.borderColor = "var(--line-2)")}
      onBlur={e => (e.currentTarget.style.borderColor = "var(--line)")}
    />
  );
}

/* ── Pagers ─────────────────────────────────────────────────────────────── */

const pagerBtn = (disabled: boolean) => ({
  color: disabled ? "var(--text-4)" : "var(--text-2)",
  cursor: disabled ? "default" : "pointer",
  background: "transparent", border: "none", padding: "2px 4px",
});

/** For endpoints that return a bare list with no total: fetch one row more
 *  than the page and let the data answer "is there a next page". It cannot say
 *  "of N" — and should not, because the endpoint does not know that. */
export function CursorPager({
  offset, pageSize, shown, hasMore, onChange, noun,
}: {
  offset: number; pageSize: number; shown: number;
  hasMore: boolean; onChange: (next: number) => void; noun: string;
}) {
  const atStart = offset <= 0;
  return (
    <div className="flex items-center justify-between px-4 py-2.5 rule" style={{ borderBottom: "none", borderTop: "1px solid var(--line)" }}>
      <span className="mono" style={{ fontSize: 10, color: "var(--text-4)" }}>
        {shown === 0 ? `no ${noun}` : `${offset + 1}–${offset + shown} ${noun}`}
      </span>
      <div className="flex items-center gap-3">
        <button aria-label="Previous page" disabled={atStart} style={pagerBtn(atStart)}
          onClick={() => onChange(Math.max(0, offset - pageSize))}>
          <ChevronLeft className="w-3.5 h-3.5" strokeWidth={1.7} />
        </button>
        <button aria-label="Next page" disabled={!hasMore} style={pagerBtn(!hasMore)}
          onClick={() => onChange(offset + pageSize)}>
          <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.7} />
        </button>
      </div>
    </div>
  );
}

/* ── Modal ──────────────────────────────────────────────────────────────── */

export function Modal({
  title, onClose, children, wide,
}: {
  title: string; onClose: () => void; children: ReactNode; wide?: boolean;
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-6"
      style={{ background: "rgba(0,0,0,0.62)" }} onClick={onClose}
      role="dialog" aria-modal="true" aria-label={title}>
      <div className="w-full max-h-[85vh] overflow-y-auto tile"
        style={{ maxWidth: wide ? 780 : 570 }}
        onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-3 rule">
          <span className="eyebrow">{title}</span>
          <button onClick={onClose} aria-label="Close"
            style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-3)", lineHeight: 1 }}
            onMouseEnter={e => (e.currentTarget.style.color = "var(--text)")}
            onMouseLeave={e => (e.currentTarget.style.color = "var(--text-3)")}>
            <X className="w-4 h-4" strokeWidth={1.7} />
          </button>
        </div>
        <div className="px-5 py-4">{children}</div>
      </div>
    </div>
  );
}

export function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-4 py-2.5" style={{ borderBottom: "1px solid var(--line)" }}>
      <span className="eyebrow flex-shrink-0 pt-0.5" style={{ width: 118, color: "var(--text-4)" }}>{label}</span>
      <div className="min-w-0" style={{ fontSize: 12.5, color: "var(--text-2)" }}>{children}</div>
    </div>
  );
}

/* ── Misc ───────────────────────────────────────────────────────────────── */

/** 123,000 renders as 123k — six digits wrap inside a tile and read as broken,
 *  and at that magnitude the last three digits carry no decision. */
export function fmt(n?: number | null): string {
  if (n === null || n === undefined) return "—";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1).replace(/\.0$/, "") + "M";
  if (n >= 10_000) return Math.round(n / 1000) + "k";
  return n.toLocaleString("en-US");
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="mono py-10 text-center" style={{ fontSize: 11.5, color: "var(--text-4)" }}>
      {children}
    </div>
  );
}
