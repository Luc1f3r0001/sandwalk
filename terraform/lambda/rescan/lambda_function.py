"""
Sandwalk rescan Lambda — handles agent rescan polling via API Gateway.

Routes (via API Gateway):
  GET  /sandwalk/rescan/pending          X-Machine-ID header → return pending request or null
  POST /sandwalk/rescan/{id}/fulfill     → mark request fulfilled

Auth: X-Agent-Key header (same key as consumer Lambda).
This runs outside the VPN so agents can poll/fulfill without being on the corporate network.
"""
import os
import json
import logging
import secrets
import boto3
import pymysql
from datetime import datetime, timezone
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

DB_HOST    = os.environ.get("DB_HOST",   "shared-db.abcdefghijkl.us-east-1.rds.amazonaws.com")
DB_PORT    = int(os.environ.get("DB_PORT", "3306"))
DB_NAME    = os.environ.get("DB_NAME",   "sandwalk")
SECRET_ARN = os.environ.get("DB_SECRET_ARN", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
AGENT_KEY  = os.environ.get("AGENT_KEY", "")

_db_conn = None

CORS = {
    "Access-Control-Allow-Origin":  "*",
    "Access-Control-Allow-Headers": "Authorization,Content-Type,X-Agent-Key,X-Machine-ID",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Content-Type": "application/json",
}


def _resp(code: int, body: dict) -> dict:
    return {"statusCode": code, "headers": CORS, "body": json.dumps(body)}


def _auth(event: dict) -> bool:
    """Validate X-Agent-Key header."""
    if not AGENT_KEY:
        return False
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    provided = headers.get("x-agent-key", "")
    return secrets.compare_digest(provided.encode(), AGENT_KEY.encode())


def _get_creds() -> tuple[str, str]:
    sm = boto3.client("secretsmanager", region_name=AWS_REGION)
    secret = json.loads(sm.get_secret_value(SecretId=SECRET_ARN)["SecretString"])
    return secret["username"], secret["password"]


def _get_conn():
    global _db_conn
    try:
        if _db_conn:
            _db_conn.ping(reconnect=True)
            return _db_conn
    except Exception:
        _db_conn = None
    user, password = _get_creds()
    _db_conn = pymysql.connect(
        host=DB_HOST, port=DB_PORT, user=user, password=password,
        database=DB_NAME, autocommit=True, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
    )
    return _db_conn


def lambda_handler(event, context):
    method = (event.get("requestContext") or {}).get("http", {}).get("method", "GET")
    path   = event.get("rawPath", "")

    if method == "OPTIONS":
        return {"statusCode": 200, "headers": CORS, "body": ""}

    if not _auth(event):
        return _resp(403, {"error": "Invalid agent key"})

    # GET /sandwalk/rescan/pending
    if method == "GET" and path.rstrip("/").endswith("/pending"):
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        machine_id = headers.get("x-machine-id", "").strip()
        if not machine_id:
            return _resp(400, {"error": "X-Machine-ID header required"})

        try:
            conn = _get_conn()
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, scope, requested_at FROM rescan_requests
                       WHERE machine_id=%s AND status='pending'
                       ORDER BY requested_at ASC LIMIT 1""",
                    (machine_id,)
                )
                row = cur.fetchone()
        except Exception as e:
            logger.error(f"DB error (pending): {e}")
            return _resp(503, {"error": "Database error"})

        if not row:
            return _resp(200, {"pending": False})

        resp = {
            "pending":      True,
            "request_id":   row["id"],
            "scope":        row["scope"],
            "requested_at": str(row["requested_at"]),
        }

        # For revalidate: return each open finding's path + hash so the agent
        # can re-scan or drop them. Without this the agent gets files=[] and
        # fulfills the rescan immediately without doing any work.
        if row["scope"] == "revalidate":
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT file_path, value_hash, source_type FROM findings
                           WHERE machine_id=%s AND status IN ('open','removed_active')
                           AND verified_active=1""",
                        (machine_id,)
                    )
                    resp["files"] = [
                        {"path": r["file_path"], "value_hash": r["value_hash"], "source_type": r["source_type"]}
                        for r in cur.fetchall() if r["file_path"]
                    ]
            except Exception as e:
                logger.error(f"DB error (revalidate files): {e}")
                resp["files"] = []

        return _resp(200, resp)

    # POST /sandwalk/rescan/{id}/fulfill
    if method == "POST" and "/fulfill" in path:
        # Extract request_id from path: /sandwalk/rescan/{id}/fulfill
        parts = path.rstrip("/").split("/")
        if len(parts) < 2:
            return _resp(400, {"error": "Missing request_id in path"})
        request_id = parts[-2]  # …/{id}/fulfill
        now = datetime.now(timezone.utc).isoformat()
        try:
            conn = _get_conn()
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE rescan_requests SET status='fulfilled', fulfilled_at=%s WHERE id=%s",
                    (now, request_id)
                )
        except Exception as e:
            logger.error(f"DB error (fulfill): {e}")
            return _resp(503, {"error": "Database error"})

        return _resp(200, {"ok": True})

    return _resp(404, {"error": "Not found"})
