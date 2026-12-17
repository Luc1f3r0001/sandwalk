from fastapi import APIRouter, Depends
from server.database import db
from server.models import MachineOut
from server.auth import require_human, require_settings_admin

router = APIRouter(prefix="/api/machines", tags=["machines"], dependencies=[Depends(require_human)])


_MACHINES_QUERY = """
    SELECT
        m.*,
        {scan_count_expr} as scan_count,
        SUM(CASE WHEN f.severity='critical' AND f.status='open' THEN 1 ELSE 0 END) as open_critical,
        SUM(CASE WHEN f.severity='high'     AND f.status='open' THEN 1 ELSE 0 END) as open_high,
        SUM(CASE WHEN f.severity='medium'   AND f.status='open' THEN 1 ELSE 0 END) as open_medium,
        SUM(CASE WHEN f.severity='low'      AND f.status='open' THEN 1 ELSE 0 END) as open_low,
        SUM(CASE WHEN f.status='open' THEN 1 ELSE 0 END) as total_open
    FROM machines m
    LEFT JOIN findings f ON f.machine_id = m.id
    GROUP BY m.id
    ORDER BY m.last_seen DESC
"""


@router.get("", response_model=list[MachineOut])
def list_machines():
    with db() as conn:
        # Try to include a real scan count from the scans table. Fall back to 0
        # if the scans table doesn't exist yet in this MySQL instance — the table
        # is created by the server schema init but may be absent in older deployments.
        try:
            rows = conn.execute(
                _MACHINES_QUERY.format(scan_count_expr="(SELECT COUNT(*) FROM scans WHERE machine_id=m.id)")
            ).fetchall()
        except Exception:
            rows = conn.execute(
                _MACHINES_QUERY.format(scan_count_expr="0")
            ).fetchall()

    return [
        MachineOut(
            id=r["id"],
            hostname=r["hostname"],
            username=r["username"],
            os=r["os"] or "",
            first_seen=str(r["first_seen"]),
            last_seen=str(r["last_seen"]),
            scan_count=r["scan_count"] or 0,
            open_critical=r["open_critical"] or 0,
            open_high=r["open_high"] or 0,
            open_medium=r["open_medium"] or 0,
            open_low=r["open_low"] or 0,
            total_open=r["total_open"] or 0,
            agent_version=r["agent_version"] if "agent_version" in r.keys() else None,
            fda_granted=(bool(r["fda_granted"]) if r["fda_granted"] is not None else None),
        fda_detail=_fda_detail(r),
            agent_status=r["agent_status"] if "agent_status" in r.keys() else None,
        )
        for r in rows
        if r["hostname"]  # skip blank hostname entries
    ]


@router.get("/{machine_id}")
def get_machine(machine_id: str):
    with db() as conn:
        machine = conn.execute("SELECT * FROM machines WHERE id=?", (machine_id,)).fetchone()
        try:
            scans = conn.execute(
                "SELECT * FROM scans WHERE machine_id=? ORDER BY scanned_at DESC LIMIT 20",
                (machine_id,),
            ).fetchall()
        except Exception:
            scans = []

    if not machine:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Machine not found")

    with db() as conn:
        stats = conn.execute(
            """SELECT
                SUM(CASE WHEN status IN ('open','removed_active') THEN 1 ELSE 0 END) as open_findings,
                SUM(CASE WHEN verified_active=1 AND status IN ('open','removed_active') THEN 1 ELSE 0 END) as confirmed_active,
                SUM(CASE WHEN status='removed_active' THEN 1 ELSE 0 END) as removed_active,
                -- Severity breakdown was missing here, so the detail page had
                -- no honest way to show it: deriving it from the filtered
                -- findings list gives a different answer depending on which
                -- filter chips happen to be active.
                SUM(CASE WHEN status='open' AND severity='critical' THEN 1 ELSE 0 END) as open_critical,
                SUM(CASE WHEN status='open' AND severity='high' THEN 1 ELSE 0 END) as open_high
               FROM findings WHERE machine_id=?""",
            (machine_id,),
        ).fetchone()

    m = dict(machine)
    # Convert MySQL TINYINT to proper bool so JS strict equality (=== true/false)
    # works correctly in the dashboard. dict(pymysql.Row) returns raw integers.
    if m.get("fda_granted") is not None:
        m["fda_granted"] = bool(m["fda_granted"])
    # Stored as a compact JSON string; hand the dashboard a real object.
    m["fda_detail"] = _fda_detail(m)
    m["open_findings"] = (stats["open_findings"] or 0) if stats else 0
    m["confirmed_active"] = (stats["confirmed_active"] or 0) if stats else 0
    m["removed_active"] = (stats["removed_active"] or 0) if stats else 0
    m["open_critical"] = (stats["open_critical"] or 0) if stats else 0
    m["open_high"] = (stats["open_high"] or 0) if stats else 0

    return {
        "machine": m,
        "recent_scans": [dict(s) for s in scans],
    }



# Every table keyed on machine_id. Kept as one list so a new per-machine table
# cannot be added to one delete path and forgotten in the other — which is
# exactly how this broke: delete_machine cleared six tables but neither rollup,
# and cleanup/blank cleared only two of the eight.
#
# On 2026-09-01 that had left phantom machines in software_rollup_machine and
# tens of thousands of orphaned software rows, crediting phantom packages to machines that no
# longer existed — about 10% of every software metric on the dashboard.
_MACHINE_OWNED_TABLES = (
    "findings",
    "software",
    "software_rollup",          # consumer-maintained; nothing else prunes it
    "software_rollup_machine",  # ditto — this is what the dashboard counts
    "launchd_items",
    "rescan_requests",
    "scans",
)


def _purge_machine(conn, machine_id: str) -> None:
    """Remove every row owned by a machine, then the machine itself.

    Each DELETE is tolerated individually: `scans` does not exist on every
    deployment and a missing optional table must not abort the purge partway,
    leaving a half-deleted machine that is worse than either outcome.
    """
    for table in _MACHINE_OWNED_TABLES:
        try:
            conn.execute(f"DELETE FROM {table} WHERE machine_id=?", (machine_id,))
        except Exception:
            pass
    conn.execute("DELETE FROM machines WHERE id=?", (machine_id,))


@router.delete("/cleanup/blank", dependencies=[Depends(require_settings_admin)])
def cleanup_blank_machines():
    """Delete machines with blank/null hostname or dummy hostnames/usernames and their findings."""
    dummy_names = {"test", "guest", "admin", "user", "demo", "default", "localhost", "unknown"}
    with db() as conn:
        rows = conn.execute("SELECT id, hostname, username FROM machines").fetchall()
        ids = []
        for r in rows:
            hostname = (r["hostname"] or "").strip().lower()
            username = (r["username"] or "").strip().lower()
            if not hostname or hostname in dummy_names or username in dummy_names:
                ids.append(r["id"])
        for mid in ids:
            _purge_machine(conn, mid)
    return {"ok": True, "deleted": ids}


@router.delete("/{machine_id}", dependencies=[Depends(require_settings_admin)])
def delete_machine(machine_id: str):
    with db() as conn:
        _purge_machine(conn, machine_id)
    return {"ok": True}


@router.post("/{machine_id}/validate-all", dependencies=[Depends(require_settings_admin)])
def validate_all(machine_id: str):
    """Re-validate ON THE DEVICE. The DB no longer holds plaintext (redacted to a
    last-4 hint), so the server cannot validate — only the endpoint can, where the
    secret still lives in its file. This dispatches a full rescan; the agent
    re-scans and re-validates every secret and reports fresh verdicts (active kept,
    rotated closed). The dashboard's badge + last_seen reflect the result."""
    import uuid
    from datetime import datetime, timezone
    from fastapi import HTTPException

    with db() as conn:
        if not conn.execute("SELECT id FROM machines WHERE id=?", (machine_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Machine not found")
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE rescan_requests SET status='cancelled' WHERE machine_id=? AND status='pending'",
            (machine_id,),
        )
        rid = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO rescan_requests (id, machine_id, requested_at, scope, status) VALUES (?,?,?,?,'pending')",
            (rid, machine_id, now, "revalidate"),
        )
    return {
        "dispatched": True,
        "request_id": rid,
        "message": "Re-validation dispatched — the agent will check each open secret and update its status.",
    }

def _fda_detail(row) -> dict | None:
    """Per-binary PPPC grants, stored as a compact JSON string.

    Tolerant on purpose: the column is absent on databases that predate schema
    v4, and agents older than 1.4.37 never send it, so every read has to cope
    with missing/NULL/garbage rather than assuming the new shape.
    """
    import json
    try:
        raw = row["fda_detail"]
    except (KeyError, IndexError, TypeError):
        return None
    if not raw:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else None
    except (ValueError, TypeError):
        return None
