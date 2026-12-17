import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck, UserPlus, Trash2, AlertTriangle } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../App";

type Admin = { email: string; added_by: string | null; added_at: string };

/**
 * Admin membership.
 *
 * Everything here is enforced server-side — the API refuses to remove the last
 * admin or to remove yourself, and refuses addresses outside the SSO domain.
 * The UI mirrors those rules so the reason is visible before you click, rather
 * than arriving as an error afterwards.
 */
export function AdminsPanel() {
  const qc = useQueryClient();
  const { email: me } = useAuth();
  const [input, setInput] = useState("");
  const [err, setErr] = useState("");

  const { data: admins = [], isLoading } = useQuery<Admin[]>({
    queryKey: ["settings", "admins"],
    queryFn: () => api.listAdmins(),
  });

  const add = useMutation({
    mutationFn: (email: string) => api.addAdmin(email),
    onSuccess: () => { setInput(""); setErr(""); qc.invalidateQueries({ queryKey: ["settings", "admins"] }); },
    onError: (e: unknown) => setErr(e instanceof Error ? e.message : "Could not add admin"),
  });

  const remove = useMutation({
    mutationFn: (email: string) => api.removeAdmin(email),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["settings", "admins"] }); },
    onError: (e: unknown) => setErr(e instanceof Error ? e.message : "Could not remove admin"),
  });

  const isLast = admins.length <= 1;

  return (
    <div style={{ border: "1px solid var(--border)", borderRadius: 8, overflow: "hidden", marginBottom: 20 }}>
      <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)", background: "var(--bg)", display: "flex", alignItems: "center", gap: 8 }}>
        <ShieldCheck className="w-4 h-4" style={{ color: "var(--green)" }} />
        <span style={{ fontWeight: 600, color: "var(--text)" }}>Admins</span>
        <span style={{ fontSize: 12, color: "var(--text-3)" }}>
          {admins.length} {admins.length === 1 ? "person" : "people"} can change settings, export secrets and delete data
        </span>
      </div>

      <div style={{ padding: 16 }}>
        <div className="flex gap-2" style={{ marginBottom: 14 }}>
          <input
            value={input}
            onChange={e => { setInput(e.target.value); setErr(""); }}
            onKeyDown={e => { if (e.key === "Enter" && input.trim()) add.mutate(input.trim()); }}
            placeholder="name@example.com"
            style={{ flex: 1, padding: "7px 12px", borderRadius: 6, fontSize: 13, background: "var(--bg)", color: "var(--text)", border: "1px solid var(--border)" }}
          />
          <button
            onClick={() => input.trim() && add.mutate(input.trim())}
            disabled={!input.trim() || add.isPending}
            style={{ padding: "7px 14px", borderRadius: 6, fontSize: 13, fontWeight: 600, background: input.trim() ? "var(--green)" : "var(--bg-row)", color: input.trim() ? "#000" : "var(--text-dim)", border: "none", cursor: input.trim() ? "pointer" : "not-allowed", display: "flex", alignItems: "center", gap: 6 }}
          >
            <UserPlus className="w-3.5 h-3.5" />{add.isPending ? "Adding…" : "Add admin"}
          </button>
        </div>

        {err && (
          <div style={{ display: "flex", alignItems: "flex-start", gap: 8, padding: "8px 12px", borderRadius: 6, background: "var(--red-bg)", color: "var(--red)", fontSize: 12, marginBottom: 12 }}>
            <AlertTriangle className="w-3.5 h-3.5" style={{ flexShrink: 0, marginTop: 1 }} />{err}
          </div>
        )}

        {isLoading ? (
          <div style={{ fontSize: 13, color: "var(--text-3)" }}>Loading…</div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 1 }}>
            {admins.map(a => {
              const isMe = a.email.toLowerCase() === me.toLowerCase();
              const blocked = isMe || isLast;
              const why = isLast
                ? "Cannot remove the last admin — nobody could grant access again"
                : isMe ? "Ask another admin to remove your own access" : "Remove admin";
              return (
                <div key={a.email} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "9px 12px", background: "var(--bg-row)", borderRadius: 6 }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, color: "var(--text)", fontFamily: "monospace", overflow: "hidden", textOverflow: "ellipsis" }}>
                      {a.email}
                      {isMe && <span style={{ marginLeft: 8, fontSize: 11, color: "var(--green)" }}>you</span>}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--text-3)", marginTop: 2 }}>
                      {a.added_by === "bootstrap" ? "seeded at first deploy" : `added by ${a.added_by ?? "unknown"}`}
                      {a.added_at ? ` · ${String(a.added_at).slice(0, 10)}` : ""}
                    </div>
                  </div>
                  <button
                    onClick={() => !blocked && remove.mutate(a.email)}
                    disabled={blocked || remove.isPending}
                    title={why}
                    style={{ padding: "5px 8px", borderRadius: 6, background: "transparent", border: "1px solid var(--border)", color: blocked ? "var(--text-dim)" : "var(--red)", cursor: blocked ? "not-allowed" : "pointer", opacity: blocked ? 0.4 : 1, flexShrink: 0 }}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
