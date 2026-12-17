/**
 * One finding, in full, with the two actions worth taking on it.
 *
 * The old version opened with a red warning triangle, two coloured badges and
 * an amber-boxed "REDACTED HINT" panel, then closed with three differently
 * coloured buttons — so the dialog for a routine low-severity match looked
 * exactly as alarming as the one for a live AWS key. Severity is stated once,
 * in words, and ember appears only if the credential actually answered.
 */
import { toLocalTime } from "../utils/time";
import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useAuth } from "../App";
import type { Finding, FindingStatus } from "../types";
import { Modal, DetailRow, Action } from "./console";

export function FindingDetailModal({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const qc = useQueryClient();
  // Changing a finding and dispatching a re-validation are admin actions on the
  // server; viewers see the finding and its notes read-only.
  const isAdmin = useAuth().role === "admin";
  const [msg, setMsg] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [notes, setNotes] = useState(f.notes ?? "");

  const mutation = useMutation({
    mutationFn: ({ status, n }: { status: FindingStatus; n: string }) => api.updateFinding(f.id, status, n),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["findings"] }); onClose(); },
  });

  const handleReverify = async () => {
    setVerifying(true); setMsg(null);
    try {
      const r = await api.reverifyFinding(f.id);
      setMsg(r.message);
      qc.invalidateQueries({ queryKey: ["findings"] });
    } catch { setMsg("Dispatch failed"); }
    finally { setVerifying(false); }
  };

  const isSsh = f.pattern_id === "ssh_private_key";
  const live = f.verified_active === true;
  const unprotectedKey = isSsh && f.ssh_has_passphrase === false;
  const closed = f.status === "fixed" || f.status === "rotated";

  return (
    <Modal title="Finding" onClose={onClose} wide>
      {/* The lede: what this is and whether it works. Ember appears here only
          when the answer is yes. */}
      <div className="pb-4 rule">
        <div className="lede" style={{ fontSize: 19 }}>{f.pattern_name}</div>
        <div className="mono mt-1.5" style={{ fontSize: 12, color: "var(--text-3)" }}>
          {f.severity} · {f.source_type === "git" ? "git history" : "filesystem"} · {f.status.replace("_", " · ")}
        </div>
        {(live || unprotectedKey) && (
          <p className="mt-3" style={{ fontSize: 13, color: "var(--ember)", lineHeight: 1.5 }}>
            {live
              ? "This credential was sent to its provider and accepted. Deleting the file does not close it — rotate it."
              : "This key has no passphrase, so it is immediately usable by anyone who obtains the file."}
          </p>
        )}
      </div>

      <div className="py-4 rule">
        <div className="eyebrow mb-2">Redacted hint</div>
        <div className="mono" style={{ fontSize: 14, color: "var(--text)" }}>{f.value_preview}</div>
        <div className="mt-2" style={{ fontSize: 11, color: "var(--text-4)" }}>
          Plaintext is never stored centrally. Re-validate on device to re-check liveness.
        </div>
      </div>

      <div className="pt-2">
        <DetailRow label="Endpoint">
          {f.hostname} <span style={{ color: "var(--text-4)" }}>({f.username})</span>
        </DetailRow>
        <DetailRow label="File">
          <span className="mono break-all" style={{ fontSize: 11 }}>{f.file_path}</span>
          {f.line_number !== null && <span style={{ color: "var(--text-4)" }}> : {f.line_number}</span>}
        </DetailRow>

        {f.source_type === "git" && !f.file_path.includes("/.git/") && (f.commit_hash || f.commit_author || f.commit_date) && (
          <>
            <DetailRow label="Introduced by">{f.commit_author || "unknown"}</DetailRow>
            {f.commit_hash && (
              <DetailRow label="Commit"><span className="mono" style={{ fontSize: 11 }}>{f.commit_hash.slice(0, 12)}</span></DetailRow>
            )}
            {f.commit_date && <DetailRow label="Committed">{toLocalTime(f.commit_date)}</DetailRow>}
          </>
        )}

        <DetailRow label={isSsh ? "Passphrase" : "Liveness"}>
          {isSsh
            ? f.ssh_has_passphrase === false ? <span style={{ color: "var(--crit)" }}>Not set — usable as-is</span>
              : f.ssh_has_passphrase === true ? "Protected"
              : <span style={{ color: "var(--text-4)" }}>Unknown</span>
            : f.verified_active === true ? <span style={{ color: "var(--ember)" }}>Answered</span>
              : f.verified_active === false ? "Rejected"
              : <span style={{ color: "var(--text-4)" }}>Never tried</span>}
        </DetailRow>
        <DetailRow label="First seen">{toLocalTime(f.first_seen)}</DetailRow>
        <DetailRow label="Last seen">{toLocalTime(f.last_seen)}</DetailRow>
      </div>

      <div className="pt-5">
        <label className="eyebrow block mb-2" htmlFor="finding-notes">Notes</label>
        <textarea id="finding-notes" value={notes} onChange={e => setNotes(e.target.value)} rows={2}
          readOnly={!isAdmin}
          className="w-full mono resize-none"
          style={{
            background: "transparent", color: "var(--text)",
            border: "none", borderBottom: "1px solid var(--line)",
            fontSize: 12, padding: "6px 0",
          }}
          placeholder="investigation notes…"
          onFocus={e => (e.target.style.borderBottomColor = "var(--text-3)")}
          onBlur={e => (e.target.style.borderBottomColor = "var(--line)")} />
      </div>

      {msg && (
        <p className="mono mt-4" style={{ fontSize: 11, color: "var(--ember)" }}>{msg}</p>
      )}

      <div className="flex items-center gap-6 pt-6">
        {isAdmin && (
          <Action onClick={handleReverify} disabled={verifying}>
            {verifying ? "dispatching…" : "re-validate on device"}
          </Action>
        )}
        <div className="flex-1" />
        <Action onClick={onClose}>close</Action>
        {isAdmin && (
          <Action onClick={() => mutation.mutate({ status: closed ? "open" : "fixed", n: notes })}>
            {closed ? "reopen" : "mark fixed"}
          </Action>
        )}
      </div>
    </Modal>
  );
}
