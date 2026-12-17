"""
Rescan request routes.

Admin flow:  POST /api/machines/{id}/rescan   → creates a pending request
Agent flow:  GET  /api/rescan/pending          → agent polls this; returns request if one exists
             POST /api/rescan/{id}/fulfill     → agent marks request done after uploading scan
"""
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from server.database import db
from server.auth import require_human, require_settings_admin
from pydantic import BaseModel

router = APIRouter(tags=["rescan"])


class RescanRequest(BaseModel):
    scope: str = "standard"


# ── Admin: request a rescan ───────────────────────────────────────────────────

@router.post("/api/machines/{machine_id}/rescan", dependencies=[Depends(require_settings_admin)])
def request_rescan(machine_id: str, body: RescanRequest = RescanRequest()):
    """Admin requests a rescan of a specific machine. Agent picks this up on next poll."""
    with db() as conn:
        machine = conn.execute("SELECT id FROM machines WHERE id=?", (machine_id,)).fetchone()
        if not machine:
            raise HTTPException(status_code=404, detail="Machine not found")

        # Cancel any existing pending request for this machine before creating a new one
        conn.execute(
            "UPDATE rescan_requests SET status='cancelled' WHERE machine_id=? AND status='pending'",
            (machine_id,),
        )

        request_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO rescan_requests (id, machine_id, requested_at, scope, status) VALUES (?,?,?,?,'pending')",
            (request_id, machine_id, now, body.scope),
        )

    return {"ok": True, "request_id": request_id}


@router.get("/api/machines/{machine_id}/rescan-status", dependencies=[Depends(require_human)])
def rescan_status(machine_id: str):
    """Returns the latest rescan request status for a machine."""
    with db() as conn:
        row = conn.execute(
            """SELECT * FROM rescan_requests WHERE machine_id=?
               ORDER BY requested_at DESC LIMIT 1""",
            (machine_id,),
        ).fetchone()
    if not row:
        return {"status": "none"}
    return dict(row)


# ── Admin: scan all active machines ─────────────────────────────────────────

@router.post("/api/machines/scan-all", dependencies=[Depends(require_settings_admin)])
def scan_all(body: RescanRequest = RescanRequest()):
    """Queue a rescan for every machine that hasn't been uninstalled.
    When scope='inventory', only queues for v1.4.x machines — earlier builds
    don't have the inventory module and would no-op the request anyway."""
    now = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        if body.scope == "inventory":
            # Only v1.4.x agents have the software inventory module.
            machines = conn.execute(
                "SELECT id FROM machines WHERE (agent_status != 'uninstalled' OR agent_status IS NULL)"
                " AND agent_version LIKE '1.4.%'"
            ).fetchall()
        else:
            machines = conn.execute(
                "SELECT id FROM machines WHERE agent_status != 'uninstalled' OR agent_status IS NULL"
            ).fetchall()
        machine_ids = [r["id"] for r in machines]
        for mid in machine_ids:
            conn.execute(
                "UPDATE rescan_requests SET status='cancelled' WHERE machine_id=? AND status='pending'",
                (mid,),
            )
            conn.execute(
                "INSERT INTO rescan_requests (id, machine_id, requested_at, scope, status) VALUES (?,?,?,?,'pending')",
                (str(uuid.uuid4()), mid, now, body.scope),
            )
    return {"ok": True, "queued": len(machine_ids)}


# ── Agent: poll for pending request ──────────────────────────────────────────

# /api/rescan/pending and /api/rescan/{id}/fulfill were removed
# (1.4.48 trust hardening). Agents poll and fulfil through API Gateway → the
# consumer Lambda; these were unused copies that trusted any machine id.


# ── Admin: fleet-wide queue state ────────────────────────────────────────────

PENDING_LIST_CAP = 60
RECENT_FULFILLED_CAP = 20


def _queue_entry(row) -> dict:
    """Shared shape for a pending/recently-fulfilled queue entry.

    Raw facts only — requested_at, last_seen, scope — no "is this stuck"
    judgment. That call belongs to the client (R2), in one place, so the rule
    can change without redeploying this endpoint too.
    """
    return {
        "machine_id": row["machine_id"],
        "hostname": row["hostname"],
        "scope": row["scope"],
        "requested_at": row["requested_at"],
        "last_seen": row["last_seen"],
        "agent_version": row["agent_version"],
    }


@router.get("/api/rescan/queue", dependencies=[Depends(require_human)])
def rescan_queue():
    """What the fleet has been asked to do, and has not done yet.

    There was no fleet-wide view of this at all — only
    /api/machines/{id}/rescan-status, one machine at a time. So answering "did
    the refresh I kicked off actually finish" meant polling every endpoint, and
    nothing surfaced a request that had been sitting unclaimed for a week.

    A request is claimed when the agent next polls, so `pending` is really a
    measure of which laptops are awake. That is why the response carries
    last_seen rather than just a count: a request pending for six hours
    against a machine last seen six hours ago is a closed laptop, not a
    broken agent, and the two need to look different. This endpoint does not
    make that call itself — see R2 / design #get-apirescanqueue.
    """
    with db() as conn:
        # GROUP BY here is a true aggregate over the whole table, independent
        # of the LIMIT below — R1.5 needs a real total, not len(pending list).
        by_scope_counts = conn.execute(
            """SELECT scope, status, COUNT(*) AS n
                 FROM rescan_requests
                WHERE status IN ('pending', 'fulfilled')
                GROUP BY scope, status"""
        ).fetchall()

        total_pending = conn.execute(
            "SELECT COUNT(*) AS n FROM rescan_requests WHERE status = 'pending'"
        ).fetchone()["n"]

        # Only the latest request per machine matters in practice — both
        # POST /api/machines/{id}/rescan and /api/machines/scan-all cancel any
        # existing pending row for a machine before inserting a new one, so at
        # most one pending row per machine exists at a time.
        pending_rows = conn.execute(
            """SELECT r.machine_id, r.scope, r.requested_at,
                      m.hostname, m.agent_version, m.last_seen
                 FROM rescan_requests r
                 LEFT JOIN machines m ON m.id = r.machine_id
                WHERE r.status = 'pending'
                ORDER BY r.requested_at ASC
                LIMIT ?""",
            (PENDING_LIST_CAP,),
        ).fetchall()

        recent_rows = conn.execute(
            """SELECT r.machine_id, r.scope, r.requested_at,
                      m.hostname, m.agent_version, m.last_seen
                 FROM rescan_requests r
                 LEFT JOIN machines m ON m.id = r.machine_id
                WHERE r.status = 'fulfilled' AND r.fulfilled_at IS NOT NULL
                ORDER BY r.fulfilled_at DESC
                LIMIT ?""",
            (RECENT_FULFILLED_CAP,),
        ).fetchall()

    # Scopes that have ever had a fulfilled request must still be listed with
    # pending: 0 (R1.3) — building from GROUP BY rows (not from pending_rows)
    # guarantees that even when nothing is currently pending for a scope.
    scopes: dict = {}
    for r in by_scope_counts:
        s = scopes.setdefault(r["scope"], {"scope": r["scope"], "pending": 0, "fulfilled": 0})
        s[r["status"]] = int(r["n"] or 0)

    return {
        "by_scope": sorted(scopes.values(), key=lambda x: -(x["pending"] + x["fulfilled"])),
        "pending": [_queue_entry(r) for r in pending_rows],
        "total_pending": int(total_pending or 0),
        "recent_fulfilled": [_queue_entry(r) for r in recent_rows],
    }
