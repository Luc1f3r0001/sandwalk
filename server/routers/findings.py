import re
from datetime import datetime, timezone
from fastapi import APIRouter, Query, Depends
from typing import Optional
from server.database import db
from server.models import FindingOut, FindingUpdate
from server.auth import require_human, require_settings_admin

# Reads need a signed-in person; every route that changes a finding or queues
# work on a device additionally needs an admin (require_settings_admin below).
router = APIRouter(prefix="/api/findings", tags=["findings"], dependencies=[Depends(require_human)])

# validate-or-remove policy: only confirmed-active secrets are flagged. SSH/TLS
# private keys have no network validator, so the machine owner's OWN ~/.ssh keys
# are the sole exception — kept without validation; private keys anywhere else
# are noise.
_SSH_OWN_RE = re.compile(r'(/Users/[^/]+|/home/[^/]+|/var/root|/root)/\.ssh/')


def _is_own_ssh_key(row) -> bool:
    try:
        return row["pattern_id"] == "ssh_private_key" and bool(_SSH_OWN_RE.search(row["file_path"] or ""))
    except (KeyError, IndexError, TypeError):
        return False


@router.get("", response_model=list[FindingOut])
def list_findings(
    machine_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    source_type: Optional[str] = Query(None),
    pattern_id: Optional[str] = Query(None),
    verified: Optional[str] = Query(None),  # 'true' | 'false' | 'null'
    limit: int = Query(200, le=1000),
    offset: int = Query(0),
):
    clauses = []
    params = []

    if machine_id:
        clauses.append("f.machine_id = ?")
        params.append(machine_id)
    if severity:
        clauses.append("f.severity = ?")
        params.append(severity)
    if status:
        clauses.append("f.status = ?")
        params.append(status)
    if category:
        clauses.append("f.category = ?")
        params.append(category)
    if source_type:
        clauses.append("f.source_type = ?")
        params.append(source_type)
    if pattern_id:
        clauses.append("f.pattern_id = ?")
        params.append(pattern_id)
    if verified == "true":
        clauses.append("f.verified_active = 1")
    elif verified == "false":
        clauses.append("f.verified_active = 0")
    elif verified == "null":
        clauses.append("f.verified_active IS NULL")

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.extend([limit, offset])

    with db() as conn:
        rows = conn.execute(
            f"""SELECT f.*, m.hostname, m.username
                FROM findings f
                LEFT JOIN machines m ON m.id = f.machine_id
                {where}
                ORDER BY
                    CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2
                                    WHEN 'medium' THEN 3 ELSE 4 END,
                    f.first_seen DESC
                LIMIT ? OFFSET ?""",
            params,
        ).fetchall()

    return [_row_to_finding(r) for r in rows]


# The statuses the dashboard offers (FindingStatus in dashboard/src/types).
# Free text used to be accepted, and any value outside the ones the consumer
# re-opens hid a live secret from every list for good.
_SETTABLE_STATUSES = {"open", "fixed", "rotated", "removed_active"}


@router.patch("/{finding_id}", dependencies=[Depends(require_settings_admin)])
def update_finding(finding_id: str, update: FindingUpdate):
    from fastapi import HTTPException
    if update.status not in _SETTABLE_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {sorted(_SETTABLE_STATUSES)}")
    now = datetime.now(timezone.utc).isoformat()
    remediated_at = now if update.status == "fixed" else None

    with db() as conn:
        if not conn.execute("SELECT 1 FROM findings WHERE id=?", (finding_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Finding not found")
        if update.notes is None:
            # Absent notes means "leave them" — the client used to send
            # undefined and every status change wiped the notes.
            conn.execute(
                "UPDATE findings SET status=?, remediated_at=? WHERE id=?",
                (update.status, remediated_at, finding_id),
            )
        else:
            conn.execute(
                "UPDATE findings SET status=?, notes=?, remediated_at=? WHERE id=?",
                (update.status, update.notes, remediated_at, finding_id),
            )
    return {"ok": True}


@router.post("/{finding_id}/verify", dependencies=[Depends(require_settings_admin)])
def reverify_finding(finding_id: str):
    """Re-check liveness ON THE DEVICE. The server no longer stores plaintext
    (redacted to a last-4 hint), so it cannot validate — it dispatches a rescan
    for this finding's machine and the agent re-validates locally, reporting the
    fresh verdict (active kept, rotated closed)."""
    import uuid
    from datetime import datetime, timezone
    from fastapi import HTTPException
    with db() as conn:
        row = conn.execute("SELECT machine_id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        mid = row["machine_id"]
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE rescan_requests SET status='cancelled' WHERE machine_id=? AND status='pending'",
            (mid,),
        )
        rid = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO rescan_requests (id, machine_id, requested_at, scope, status) VALUES (?,?,?,?,'pending')",
            (rid, mid, now, "revalidate"),
        )
    return {"dispatched": True, "message": "Re-validation scan dispatched to the device."}


@router.delete("/clear-all", dependencies=[Depends(require_settings_admin)])
def clear_all_findings():
    """Wipe ALL findings across every machine for a fresh start. Machines stay registered."""
    with db() as conn:
        r = conn.execute("DELETE FROM findings")
        try:
            conn.execute("UPDATE machines SET scan_count=0")
        except Exception:
            pass
    return {"ok": True, "deleted": r.rowcount}


@router.delete("/non-active", dependencies=[Depends(require_settings_admin)])
def delete_non_active():
    """validate-or-remove cleanup across ALL machines: delete every finding that
    is not confirmed active (verified_active != 1), EXCEPT the machine owner's
    own ~/.ssh private keys. Uses the verified_active recorded at scan time — no
    re-validation — so it is fast and idempotent."""
    from server.database import DB_ENGINE
    ssh_re = r'(/Users/[^/]+|/home/[^/]+|/var/root|/root)/\.ssh/'
    with db() as conn:
        before = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        if DB_ENGINE == "mysql":
            # Delete unconfirmed findings BUT preserve the machine owner's own SSH
            # keys (verified_active IS NULL because SSH has no network validator).
            conn.execute(
                "DELETE FROM findings "
                "WHERE (verified_active IS NULL OR verified_active <> 1) "
                "AND NOT (pattern_id='ssh_private_key' AND file_path REGEXP ?)",
                (ssh_re,),
            )
        else:  # sqlite dev — no REGEXP; filter in Python
            rx = re.compile(ssh_re)
            rows = conn.execute("SELECT id, pattern_id, file_path, verified_active FROM findings").fetchall()
            for row in rows:
                is_own_ssh = (
                    row["pattern_id"] == "ssh_private_key"
                    and bool(rx.search(row["file_path"] or ""))
                )
                keep = row["verified_active"] == 1 or is_own_ssh
                if not keep:
                    conn.execute("DELETE FROM findings WHERE id=?", (row["id"],))
        after = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    return {"deleted": before - after, "remaining": after}


@router.get("/stats")
def get_stats():
    with db() as conn:
        # Open = active live secrets in their file. removed_active = secret left
        # the file but credential may still be live — counted separately.
        sev_open = conn.execute(
            "SELECT severity, COUNT(*) as count FROM findings WHERE status='open' GROUP BY severity"
        ).fetchall()
        removed_active_count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE status='removed_active'"
        ).fetchone()[0]
        category_rows = conn.execute(
            "SELECT category, COUNT(*) as count FROM findings WHERE status='open' GROUP BY category ORDER BY count DESC"
        ).fetchall()
        # pattern_id comes back alongside the display name so the dashboard's
        # credential-type facet can actually filter. Grouping by both is safe:
        # the pair is 1:1 in practice, and MIN() would silently pick a wrong id
        # if it ever were not.
        type_rows = conn.execute(
            "SELECT pattern_id, pattern_name, COUNT(*) as count FROM findings "
            "WHERE status='open' GROUP BY pattern_id, pattern_name "
            "ORDER BY count DESC LIMIT 10"
        ).fetchall()
        source_rows = conn.execute(
            "SELECT source_type, COUNT(*) as count FROM findings WHERE status='open' GROUP BY source_type"
        ).fetchall()
        rotated_count = conn.execute("SELECT COUNT(*) FROM findings WHERE status='rotated'").fetchone()[0]
        # Verified-live: the credential was actually exercised against its
        # provider and answered. This is the number the dashboard leads with —
        # "N high" is a detection count, but "M keys that work right now"
        # is the only one that maps to an action. Wrapped because a failure here
        # must not take out the stats endpoint, which every page header polls.
        try:
            live_findings = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE status='open' AND verified_active=1"
            ).fetchone()[0]
            live_machines = conn.execute(
                "SELECT COUNT(DISTINCT machine_id) FROM findings "
                "WHERE status='open' AND verified_active=1"
            ).fetchone()[0]
        except Exception:
            live_findings = live_machines = None
        machine_count = conn.execute(
            "SELECT COUNT(*) FROM machines WHERE hostname IS NOT NULL AND hostname != ''"
        ).fetchone()[0]
        try:
            from server.database import DB_ENGINE
            if DB_ENGINE == "mysql":
                # UTC_TIMESTAMP() matches the UTC datetimes stored by the Lambda.
                # NOW() can return server local time on non-UTC RDS instances.
                date_expr = "DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)"
            else:
                date_expr = "datetime('now', '-7 days')"
            # Use machines.last_seen — updated on every agent upload.
            # The old scans table is an SQLite artifact; it exists in MySQL but
            # is never populated, causing this to always return 0.
            scanned_7d = conn.execute(
                f"SELECT COUNT(*) FROM machines WHERE last_seen > {date_expr}"
            ).fetchone()[0]
        except Exception:
            scanned_7d = machine_count  # fallback: all machines

    open_sev   = {r["severity"]: r["count"] for r in sev_open}
    source_map = {r["source_type"]: r["count"] for r in source_rows}

    return {
        "total_machines": machine_count,
        "scanned_last_7d": scanned_7d,
        # Open = active live secrets confirmed in their file
        "open_findings": sum(open_sev.values()),
        "critical_findings": open_sev.get("critical", 0),
        "high_findings": open_sev.get("high", 0),
        "medium_findings": open_sev.get("medium", 0),
        "low_findings": open_sev.get("low", 0),
        "machine_findings": source_map.get("machine", 0),
        "git_findings": source_map.get("git", 0),
        # Removed-active: secret left the file but credential may still be live
        "removed_active_count": removed_active_count,
        "rotated_count": rotated_count,
        # null (not 0) when the query failed — the UI must not render "0 live
        # credentials", which reads as "clean" rather than "unknown".
        "live_findings": live_findings,
        "live_machines": live_machines,
        "findings_by_category": {r["category"]: r["count"] for r in category_rows},
        "top_finding_types": [
            {"id": r["pattern_id"], "name": r["pattern_name"], "count": r["count"]}
            for r in type_rows
        ],
    }


def _parse_file_paths(raw) -> list | None:
    """Safely parse file_paths JSON — handles truncated/corrupted values."""
    if not raw:
        return None
    try:
        parsed = __import__("json").loads(raw)
        if isinstance(parsed, list):
            return list(dict.fromkeys(parsed)) or None
    except Exception:
        pass
    return None


def _row_to_finding(r) -> FindingOut:
    from server.patterns_meta import PATTERNS
    _pattern_map = {p.id: p for p in PATTERNS}
    pat = _pattern_map.get(r["pattern_id"])
    def _get(key, default=None):
        try:
            v = r[key]
            return v if v is not None else default
        except (KeyError, IndexError):
            return default

    return FindingOut(
        id=_get("id", ""),
        scan_id=_get("scan_id"),
        machine_id=_get("machine_id", ""),
        hostname=_get("hostname", ""),
        username=_get("username", ""),
        pattern_id=_get("pattern_id", ""),
        pattern_name=_get("pattern_name", ""),
        severity=_get("severity", "medium"),
        category=_get("category", "generic"),
        source_type=_get("source_type") or "machine",
        file_path=_get("file_path", ""),
        file_paths=_parse_file_paths(_get("file_paths")),
        line_number=_get("line_number"),
        value_hash=_get("value_hash", ""),
        value_preview=_get("value_preview", ""),
        context_line=_get("context_line"),
        verified_active=bool(_get("verified_active")) if _get("verified_active") is not None else None,
        ssh_has_passphrase=bool(_get("ssh_has_passphrase")) if _get("ssh_has_passphrase") is not None else None,
        first_seen=str(_get("first_seen", "")),
        last_seen=str(_get("last_seen", "")),
        status=_get("status", "open"),
        remediated_at=str(_get("remediated_at")) if _get("remediated_at") else None,
        notes=_get("notes"),
        commit_hash=_get("commit_hash"),
        commit_author=_get("commit_author"),
        commit_date=str(_get("commit_date")) if _get("commit_date") else None,
        blast_radius=pat.blast_radius if pat else None,
        remediation=pat.remediation if pat else None,
    )
