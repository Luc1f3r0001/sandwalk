import { useState } from "react";
import { api } from "../api/client";

/** Build-time constant, read directly rather than through `api` so rollup can
 *  fold the branch below and tree-shake LocalSignInForm out of a prod bundle.
 *  Going through an object property defeats that — the property read is not
 *  statically foldable and the whole component survives. */
const LOCAL_AUTH = import.meta.env.VITE_LOCAL_AUTH === "1";

export function LoginPage({ onLocalSignIn }: { onLocalSignIn?: () => void } = {}) {
  return (
    <div style={{
      minHeight: "100vh",
      display: "flex",
      flexDirection: "column",
      alignItems: "center",
      justifyContent: "center",
      background: "var(--bg)",
    }}>
      {/* Fixed-width centred column — no width:100% which causes offset */}
      <div style={{ width: 360 }}>

        {/* Logo + branding */}
        <div style={{ display: "flex", flexDirection: "column", alignItems: "center", marginBottom: 32 }}>
          <img
            src="/logo.png"
            alt="Sandwalk"
            style={{
              width: 72,
              height: 72,
              borderRadius: 16,
              objectFit: "cover",
              marginBottom: 16,
              boxShadow: "0 4px 24px rgba(0,0,0,0.15)",
            }}
          />
          <div style={{
            fontFamily: "monospace",
            fontWeight: 700,
            fontSize: 15,
            letterSpacing: "0.22em",
            color: "var(--text)",
            marginBottom: 4,
          }}>SANDWALK</div>
          <div style={{
            fontFamily: "monospace",
            fontSize: 10,
            letterSpacing: "0.15em",
            color: "var(--text-3)",
          }}>ENDPOINT SECRETS SCANNER</div>
        </div>

        {/* Sign-in card */}
        <div style={{
          background: "var(--bg-card)",
          border: "1px solid var(--border)",
          borderRadius: 12,
          padding: "28px 24px",
        }}>
          <div style={{
            textAlign: "center",
            fontFamily: "monospace",
            fontSize: 10,
            letterSpacing: "0.12em",
            color: "var(--text-3)",
            marginBottom: 20,
          }}>SIGN IN TO CONTINUE</div>

          <a
            href="/auth/login"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: 10,
              width: "100%",
              padding: "11px 0",
              borderRadius: 8,
              fontFamily: "monospace",
              fontSize: 12,
              letterSpacing: "0.1em",
              fontWeight: 600,
              color: "var(--text-2)",
              background: "var(--bg)",
              border: "1px solid var(--border-hi)",
              textDecoration: "none",
              boxSizing: "border-box" as const,
              transition: "border-color 0.15s, box-shadow 0.15s",
            }}
            onMouseEnter={e => {
              (e.currentTarget as HTMLAnchorElement).style.borderColor = "var(--text-2)";
              (e.currentTarget as HTMLAnchorElement).style.boxShadow = "0 2px 8px rgba(0,0,0,0.08)";
            }}
            onMouseLeave={e => {
              (e.currentTarget as HTMLAnchorElement).style.borderColor = "var(--border-hi)";
              (e.currentTarget as HTMLAnchorElement).style.boxShadow = "none";
            }}
          >
            <svg width="18" height="18" viewBox="0 0 48 48" style={{ flexShrink: 0 }}>
              <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>
              <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/>
              <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/>
              <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/>
            </svg>
            Continue with Google
          </a>

          {/* Local development only — folded away entirely in a prod build. */}
          {LOCAL_AUTH && <LocalSignInForm onSuccess={onLocalSignIn} />}
        </div>

      </div>
    </div>
  );
}


/** Password sign-in for `./deploy.sh local`.
 *
 * Google OAuth cannot complete a redirect against a loopback host without a
 * per-developer client registration, so local runs need a way in that does not
 * depend on Google. The server half of this refuses to start unless
 * APP_ENV=local (see server/auth.py), and this component is compiled out of the
 * production bundle entirely. */
function LocalSignInForm({ onSuccess }: { onSuccess?: () => void }) {
  const [user, setUser] = useState("admin");
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    const ok = await api.localSignIn(user, pass).catch(() => false);
    setBusy(false);
    if (ok) onSuccess?.();
    else setErr("Wrong username or password.");
  }

  const field: React.CSSProperties = {
    width: "100%",
    padding: "9px 10px",
    marginBottom: 8,
    borderRadius: 6,
    border: "1px solid var(--border)",
    background: "var(--bg)",
    color: "var(--text)",
    fontFamily: "monospace",
    fontSize: 12,
    boxSizing: "border-box",
  };

  return (
    <form onSubmit={submit} style={{ marginTop: 20 }}>
      <div style={{
        textAlign: "center",
        fontFamily: "monospace",
        fontSize: 9,
        letterSpacing: "0.12em",
        color: "var(--text-3)",
        marginBottom: 14,
      }}>LOCAL DEVELOPMENT</div>

      <input style={field} value={user} onChange={e => setUser(e.target.value)}
        placeholder="username" autoComplete="username" aria-label="Local username" />
      <input style={field} value={pass} onChange={e => setPass(e.target.value)}
        placeholder="password" type="password" autoComplete="current-password"
        aria-label="Local password" />

      {err && (
        <div role="alert" style={{
          fontFamily: "monospace", fontSize: 11, color: "var(--crit, #d14)", marginBottom: 8,
        }}>{err}</div>
      )}

      <button type="submit" disabled={busy || !pass} style={{
        width: "100%",
        padding: "10px 0",
        borderRadius: 8,
        fontFamily: "monospace",
        fontSize: 12,
        letterSpacing: "0.1em",
        fontWeight: 600,
        color: "var(--text-2)",
        background: "var(--bg)",
        border: "1px solid var(--border-hi)",
        cursor: busy || !pass ? "default" : "pointer",
        opacity: busy || !pass ? 0.5 : 1,
        boxSizing: "border-box",
      }}>{busy ? "signing in…" : "Sign in locally"}</button>
    </form>
  );
}
