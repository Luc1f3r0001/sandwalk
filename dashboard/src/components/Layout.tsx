/**
 * The console shell.
 *
 * Two changes from the old chrome. The topbar no longer carries a page title —
 * every page opens with its own heading, so the bar was repeating the first
 * thing below it — and the permanent green "Live" pill is gone: it claimed the
 * eye's attention forever while telling nobody anything, and liveness now means
 * one specific thing in this product (a credential answered), so spending the
 * word here devalued it.
 *
 * What is left is navigation and a breadcrumb back.
 */
import { Link, useLocation } from "react-router-dom";
import { Laptop, AlertTriangle, LogOut, Activity, Sun, Moon, Settings, Package, ShieldAlert } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { useTheme, useAuth } from "../App";

// adminOnly entries are filtered out for viewers. This is presentation only —
// every one of these routes is enforced server-side by require_settings_admin,
// so hiding the link is a courtesy, not the control.
const NAV = [
  { label: "Monitor", items: [
    { to: "/",         label: "Dashboard",    icon: Activity,      exact: true  },
    { to: "/findings", label: "All Secrets",  icon: AlertTriangle, exact: false },
  ]},
  { label: "Fleet", items: [
    { to: "/machines", label: "Machines",     icon: Laptop,        exact: false },
    { to: "/software", label: "Software",     icon: Package,       exact: false },
  ]},
  { label: "Respond", items: [
    { to: "/impact",   label: "Impact",       icon: ShieldAlert,   exact: true  },
  ]},
  { label: "Admin", adminOnly: true, items: [
    { to: "/settings", label: "Settings",     icon: Settings,      exact: true  },
  ]},
];

const CRUMB: Record<string, string> = {
  "/findings": "All Secrets",
  "/machines": "Machines",
  "/software": "Software",
  "/impact":   "Impact",
  "/settings": "Settings",
};

export function Layout({ children }: { children: React.ReactNode }) {
  const { pathname } = useLocation();
  const { role } = useAuth();
  const nav = NAV.filter(g => !(g as { adminOnly?: boolean }).adminOnly || role === "admin");
  const { theme, toggle } = useTheme();
  const { data: stats } = useQuery({ queryKey: ["stats"], queryFn: api.getStats, refetchInterval: 30_000 });

  const crumb = pathname.startsWith("/machines/") ? "Machine" : CRUMB[pathname];

  // Only the count that should make someone click. "2,000 open" on the nav is a
  // volume readout; the live count is a queue.
  const badge = (to: string) =>
    to === "/findings" ? stats?.live_findings ?? null : null;

  return (
    <div className="flex h-screen overflow-hidden" style={{ background: "var(--bg)" }}>

      <aside className="flex flex-col flex-shrink-0"
        style={{ width: 196, borderRight: "1px solid var(--line)" }}>

        <Link to="/" className="flex items-center gap-2.5 px-4 flex-shrink-0 select-none"
          style={{ height: 56 }}>
          <img src="/logo.png" alt="" className="w-6 h-6 rounded-full" style={{ objectFit: "cover" }} />
          <div style={{ fontSize: 13, fontWeight: 600, letterSpacing: "-0.01em" }}>Sandwalk</div>
        </Link>

        <nav className="flex-1 overflow-y-auto py-2 px-2.5" style={{ scrollbarWidth: "none" }}>
          {nav.map(group => (
            <div key={group.label} className="mb-5">
              <div className="eyebrow px-1.5 mb-1.5" style={{ color: "var(--text-4)" }}>
                {group.label}
              </div>
              {group.items.map(({ to, label, icon: Icon, exact }) => {
                const active = exact ? pathname === to : pathname.startsWith(to);
                const b = badge(to);
                return (
                  <Link key={to} to={to}
                    className="flex items-center gap-2.5 px-1.5 py-1.5 mb-px"
                    style={{
                      fontSize: 13,
                      color: active ? "var(--text)" : "var(--text-3)",
                      fontWeight: active ? 500 : 400,
                      // Active state is a hairline in the margin, not a filled
                      // pill — one less box on a page whose argument is that
                      // there are too many boxes.
                      boxShadow: active ? "inset 2px 0 0 var(--ember)" : "none",
                      transition: "color 120ms ease",
                    }}
                    onMouseEnter={e => !active && (e.currentTarget.style.color = "var(--text-2)")}
                    onMouseLeave={e => !active && (e.currentTarget.style.color = "var(--text-3)")}>
                    <Icon className="w-3.5 h-3.5 flex-shrink-0" strokeWidth={1.6} />
                    <span className="flex-1">{label}</span>
                    {b !== null && b > 0 && (
                      <span className="mono" style={{ fontSize: 11, color: "var(--ember)" }}>{b}</span>
                    )}
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="px-4 py-3 flex items-center gap-2 flex-shrink-0"
          style={{ borderTop: "1px solid var(--line)" }}>
          <button onClick={toggle} aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            className="flex items-center justify-center w-6 h-6"
            style={{ cursor: "pointer", color: "var(--text-2)", background: "none", border: "none" }}
            onMouseEnter={e => (e.currentTarget.style.color = "var(--text)")}
            onMouseLeave={e => (e.currentTarget.style.color = "var(--text-2)")}>
            {theme === "dark" ? <Sun className="w-3.5 h-3.5" strokeWidth={1.6} /> : <Moon className="w-3.5 h-3.5" strokeWidth={1.6} />}
          </button>
          {/* A local password session has no server-side cookie to drop, so
              /auth/logout would reload straight back into the app. Clear the
              stored credentials first; the branch is compiled out in prod. */}
          <a href="/auth/logout" aria-label="Sign out"
            onClick={() => { if (api.hasLocalSession()) { api.localSignOut(); } }}
            className="flex items-center justify-center w-6 h-6"
            style={{ color: "var(--text-2)" }}
            onMouseEnter={e => (e.currentTarget.style.color = "var(--crit)")}
            onMouseLeave={e => (e.currentTarget.style.color = "var(--text-2)")}>
            <LogOut className="w-3.5 h-3.5" strokeWidth={1.6} />
          </a>
        </div>
      </aside>

      <div className="flex flex-col flex-1 overflow-hidden min-w-0">
        {/* Present only where it does work: a way back. On the dashboard it
            would just restate the heading two lines below it. */}
        {crumb && (
          <header className="flex items-center px-8 flex-shrink-0 gap-2"
            style={{ height: 56, borderBottom: "1px solid var(--line)" }}>
            <Link to="/" className="lnk mono" style={{ fontSize: 11 }}>
              <span aria-hidden="true">←</span> Dashboard
            </Link>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-4)" }}>/</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{crumb}</span>
          </header>
        )}
        <main className="flex-1 overflow-y-auto px-8 py-7">{children}</main>
      </div>
    </div>
  );
}
