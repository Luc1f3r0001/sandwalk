// Server timestamps have no timezone marker — treat as UTC
export function parseUTC(ts: string): Date {
  if (!ts) return new Date();
  if (ts.includes("Z") || ts.includes("+")) return new Date(ts);
  return new Date(ts + "Z");
}

// Relative time in plain english: "2 minutes ago", "3 hours ago", etc.
export function timeAgo(ts: string): string {
  const diffMs = Date.now() - parseUTC(ts).getTime();
  const s = Math.floor(diffMs / 1000);
  if (s < 60)  return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60)  return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24)  return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30)  return `${d}d ago`;
  // Past a month, a full "17 Jul 2026, 08:07 pm" wrapped onto two lines in
  // every table column it appeared in, and the time of day carries no meaning
  // that far back. Short date, with the year only when it is not this one.
  const dt = parseUTC(ts);
  const sameYear = dt.getFullYear() === new Date().getFullYear();
  return dt.toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
    ...(sameYear ? {} : { year: "numeric" }),
  });
}

// Full local timestamp for tooltips / detail views
export function toLocalTime(ts: string): string {
  return parseUTC(ts).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  });
}
