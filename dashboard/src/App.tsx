import { useState, useEffect, createContext, useContext } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { Layout } from "./components/Layout";
import { DashboardPage } from "./pages/DashboardPage";
import { MachinesPage } from "./pages/MachinesPage";
import { MachinePage } from "./pages/MachinePage";
import { FindingsPage } from "./pages/FindingsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SoftwarePage } from "./pages/SoftwarePage";
import { ImpactPage } from "./pages/ImpactPage";
import { LoginPage } from "./pages/LoginPage";
import { api } from "./api/client";

export type Theme = "dark" | "light";
export const ThemeContext = createContext<{ theme: Theme; toggle: () => void }>({ theme: "dark", toggle: () => {} });

/** Who is signed in and what they may do. Server-enforced; this is for UI only. */
export const AuthContext = createContext<{ role: "admin" | "viewer"; email: string }>(
  { role: "viewer", email: "" },
);
export const useAuth = () => useContext(AuthContext);
export const useTheme = () => useContext(ThemeContext);

export default function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [role, setRole] = useState<"admin" | "viewer">("viewer");
  const [email, setEmail] = useState<string>(""); // null = loading
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("sw-theme") as Theme) ?? "light");

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("sw-theme", theme);
  }, [theme]);

  // Check if the server-side session cookie is valid
  useEffect(() => {
    // Local preview only. `import.meta.env.DEV` is statically replaced with
    // `false` by `vite build`, so this branch is dead-code-eliminated from the
    // production bundle — it cannot bypass auth on the deployed dashboard.
    // Set VITE_SKIP_AUTH=1 when running `npm run dev` to view pages without a
    // backend (there is no /auth route on the dev server, only /api is proxied).
    if (import.meta.env.DEV && import.meta.env.VITE_SKIP_AUTH === "1") {
      // Renders the pages without a backend session. API calls still 401
      // unless the local server is running with SSO configured — this only
      // skips the /auth/me gate so the UI can be worked on offline.
      setAuthed(true);
      setRole("admin");
      return;
    }
    // Local password session. /auth/me is an SSO-cookie route and returns 401
    // for a Basic-authenticated caller, so asking it here would sign the
    // developer straight back out. Probe a real API route instead.
    if (api.hasLocalSession()) {
      api.getMachines()
        .then(() => { setAuthed(true); setRole("admin"); })
        .catch(() => { api.localSignOut(); setAuthed(false); });
      return;
    }
    fetch("/auth/me", { credentials: "include" })
      .then(async r => {
        setAuthed(r.ok);
        if (!r.ok) return;
        // /auth/me carries the role. Default to "viewer" if the field is absent
        // or the body will not parse: hiding Settings from an admin is a minor
        // annoyance, showing it to a viewer implies access they do not have.
        const me = await r.json().catch(() => null);
        setRole(me?.role === "admin" ? "admin" : "viewer");
        setEmail(me?.email ?? "");
      })
      .catch(() => setAuthed(false));
  }, []);

  const toggle = () => setTheme(t => t === "dark" ? "light" : "dark");

  if (authed === null) {
    // Loading — show nothing to avoid flash
    return <div style={{ background: "var(--bg)", minHeight: "100vh" }} />;
  }

  if (!authed) {
    return (
      <ThemeContext.Provider value={{ theme, toggle }}>
        <LoginPage onLocalSignIn={() => { setAuthed(true); setRole("admin"); }} />
      </ThemeContext.Provider>
    );
  }

  return (
    <ThemeContext.Provider value={{ theme, toggle }}>
      <AuthContext.Provider value={{ role, email }}>
      <Layout>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/machines" element={<MachinesPage />} />
          <Route path="/machines/:id" element={<MachinePage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/software" element={<SoftwarePage />} />
          <Route path="/impact" element={<ImpactPage />} />
          <Route path="/settings" element={
              role === "admin" ? <SettingsPage /> : (
                <div style={{ padding: "3rem", textAlign: "center", color: "var(--text-3)" }}>
                  <h2 style={{ color: "var(--text)", marginBottom: ".5rem" }}>Admin access required</h2>
                  <p>Settings changes reach every machine in the fleet, so they are limited to admins.</p>
                  <p style={{ marginTop: ".75rem", fontSize: ".9rem" }}>
                    Ask an existing admin to add <code>{email || "your account"}</code> in Settings &rarr; Admins.
                  </p>
                </div>
              )
            } />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
      </AuthContext.Provider>
    </ThemeContext.Provider>
  );
}
