"""
Admin settings routes — policy (read-only), rollout, admins.

The policy is READ here and never written. It changes only through
terraform/policy/sandwalk-policies.json and `terraform apply`; the ECS task
role has no s3:PutObject (1.4.48 trust hardening).
"""
import json
import os
import boto3
from fastapi import APIRouter, Depends, HTTPException
from server.auth import require_settings_admin, current_principal

# Every settings route is admin-only. Policy changes reach every agent and the
# admin list is itself managed here, so a viewer must not reach any of it.
router = APIRouter(prefix="/api/settings", tags=["settings"],
                   dependencies=[Depends(require_settings_admin)])

S3_BUCKET = os.getenv("S3_BUCKET", "example-sandwalk-binaries")
S3_REGION = os.getenv("S3_REGION", "us-east-1")

_s3 = None

def s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3", region_name=S3_REGION)
    return _s3


@router.get("/policy")
def get_policy():
    try:
        obj = s3().get_object(Bucket=S3_BUCKET, Key="sandwalk-policies.json")
        return json.loads(obj["Body"].read())
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Failed to read policy from S3: {e}")


@router.get("/rollout")
def get_rollout():
    """Which agent versions are being served, and what the fleet actually runs.

    Read-only. Reports both the configured channels from sandwalk-rollout.json
    and the observed version distribution from the machines table, because the
    two routinely disagree: a machine only moves once it polls, self-updates and
    re-registers, so "stable_channel = X" never means "the fleet is on X".
    """
    try:
        obj = s3().get_object(Bucket=S3_BUCKET, Key="sandwalk-rollout.json")
        rollout = json.loads(obj["Body"].read())
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Failed to read rollout config from S3: {e}")

    stable = rollout.get("stable_channel", "")
    beta = rollout.get("beta_channel", "")

    counts: dict = {}
    beta_machines: list = []
    try:
        from server.database import db
        with db() as conn:
            rows = conn.execute(
                "SELECT agent_version AS v, COUNT(*) AS n FROM machines "
                "WHERE agent_status <> 'uninstalled' GROUP BY agent_version"
            ).fetchall()
            counts = {(r["v"] or "unknown"): int(r["n"]) for r in rows}
    except Exception:
        # The version panel is informational; a DB hiccup must not 502 the
        # channel config, which is the part that comes from S3.
        counts = {}

    try:
        obj = s3().get_object(Bucket=S3_BUCKET, Key="sandwalk-policies.json")
        beta_machines = json.loads(obj["Body"].read()).get("beta_machines") or []
    except Exception:
        beta_machines = []

    total = sum(counts.values())
    return {
        "stable_channel": stable,
        "beta_channel": beta,
        "rollout_pct": int(rollout.get("rollout_pct", 0) or 0),
        "beta_machine_count": len(beta_machines),
        "fleet": {
            "total": total,
            "on_stable": counts.get(stable, 0),
            "on_beta": counts.get(beta, 0),
            "by_version": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        },
    }

# ─────────────────────────────────────────────────────────────────────────────
# Admin membership
# ─────────────────────────────────────────────────────────────────────────────
from pydantic import BaseModel
from server.database import db, _now_iso


class AdminIn(BaseModel):
    email: str


@router.get("/admins")
def list_admins():
    with db() as conn:
        rows = conn.execute(
            "SELECT email, added_by, added_at FROM admin_users ORDER BY added_at"
        ).fetchall()
    return [dict(r) for r in rows]


@router.post("/admins")
def add_admin(body: AdminIn, principal: dict = Depends(current_principal)):
    email = (body.email or "").strip().lower()
    if "@" not in email or len(email) > 255:
        raise HTTPException(status_code=400, detail="A valid email address is required")

    # Only grant to the domain that can actually sign in. Adding an address
    # outside it creates a row that looks like access but can never be used,
    # which reads as a misconfiguration later.
    domain = os.getenv("GOOGLE_ALLOWED_DOMAIN", "").strip().lower()
    if domain and not email.endswith("@" + domain):
        raise HTTPException(status_code=400,
                            detail=f"Only @{domain} addresses can sign in, so only they can be admins")

    with db() as conn:
        conn.execute(
            "INSERT INTO admin_users (email, added_by, added_at) VALUES (?,?,?)"
            if os.getenv("DB_ENGINE", "sqlite") != "mysql" else
            "INSERT INTO admin_users (email, added_by, added_at) VALUES (%s,%s,%s) "
            "ON DUPLICATE KEY UPDATE email=email",
            (email, principal.get("email") or principal.get("name") or "unknown", _now_iso()),
        )
    return {"ok": True, "email": email}


@router.delete("/admins/{email}")
def remove_admin(email: str, principal: dict = Depends(current_principal)):
    email = (email or "").strip().lower()

    # Refuse to remove the last admin. The admin UI is admin-gated, so an empty
    # table is unrecoverable without a redeploy — this is the lockout the
    # bootstrap seed exists to prevent, and removing it here would reintroduce it.
    with db() as conn:
        n = conn.execute("SELECT COUNT(*) AS c FROM admin_users").fetchone()["c"]
        if n <= 1:
            raise HTTPException(status_code=400,
                                detail="Cannot remove the last admin — nobody could grant access again")
        if email == (principal.get("email") or "").strip().lower():
            raise HTTPException(status_code=400,
                                detail="Cannot remove yourself. Ask another admin to do it.")
        cur = conn.execute("DELETE FROM admin_users WHERE email=?", (email,))
        removed = cur.rowcount
    if not removed:
        raise HTTPException(status_code=404, detail="Not an admin")
    return {"ok": True, "removed": email}

