import { ChevronLeft, ChevronRight } from "lucide-react";

interface Props {
  offset: number;
  pageSize: number;
  total: number;
  onChange: (nextOffset: number) => void;
  /** What is being counted, for the range label. */
  noun?: string;
}

/**
 * Shared prev/next pager.
 *
 * Extracted because the dashboard now has two of these and they were about to
 * drift: the range label is the part people actually read, and "1–10 of N"
 * meaning something different in two places is worse than no label at all.
 */
export function Pager({ offset, pageSize, total, onChange, noun }: Props) {
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + pageSize, total);
  const atStart = offset <= 0;
  const atEnd = offset + pageSize >= total;

  // Borderless: a pager is the least important control on any page it appears
  // on, and two outlined boxes at the foot of a table drew more attention than
  // the table. Colour alone carries the disabled state.
  const btn = (disabled: boolean) => ({
    color: disabled ? "var(--text-4)" : "var(--text-2)",
    cursor: disabled ? "default" : "pointer",
    background: "transparent",
    border: "none",
    padding: "2px 4px",
  });

  return (
    <div className="flex items-center justify-between">
      <span className="mono" style={{ fontSize: 10, letterSpacing: "0.06em", color: "var(--text-4)" }}>
        {from}–{to} of {total.toLocaleString()}{noun ? ` ${noun}` : ""}
      </span>
      <div className="flex items-center gap-2">
        <button aria-label="Previous page" disabled={atStart}
          onClick={() => onChange(Math.max(0, offset - pageSize))}
          style={btn(atStart)}
          onMouseEnter={e => !atStart && (e.currentTarget.style.color = "var(--text)")}
          onMouseLeave={e => !atStart && (e.currentTarget.style.color = "var(--text-2)")}>
          <ChevronLeft className="w-3.5 h-3.5" strokeWidth={1.6} />
        </button>
        <button aria-label="Next page" disabled={atEnd}
          onClick={() => onChange(offset + pageSize)}
          style={btn(atEnd)}
          onMouseEnter={e => !atEnd && (e.currentTarget.style.color = "var(--text)")}
          onMouseLeave={e => !atEnd && (e.currentTarget.style.color = "var(--text-2)")}>
          <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.6} />
        </button>
      </div>
    </div>
  );
}
