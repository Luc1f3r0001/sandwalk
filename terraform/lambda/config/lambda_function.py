"""
Sandwalk config Lambda — serves policy + latest version to agents.
Agents poll this every 10s to check for upgrades and get policy updates.

Single source of truth: sandwalk-rollout.json in S3 controls ALL version routing.
No more STABLE_VERSION env var or sandwalk-latest.json — one file rules everything.

sandwalk-rollout.json schema:
  {
    "stable_channel": "1.3.69",   # version served to all stable machines
    "beta_channel":   "1.4.32",   # version served to beta machines
    "rollout_pct":    0            # 0-100: % of stable fleet to receive beta_channel
                                   # deterministic per machine_id (hash bucketing)
  }

Routing logic:
  1. beta_machines list (from sandwalk-policies.json) → always get beta_channel
  2. hash(machine_id) % 100 < rollout_pct → get beta_channel (gradual rollout)
  3. everyone else → stable_channel

To deploy a new version:
  aws s3 cp - s3://example-sandwalk-binaries/sandwalk-rollout.json \\
    --content-type application/json \\
    <<< '{"stable_channel":"1.3.X","beta_channel":"1.4.X","rollout_pct":0}'
"""
import base64
import hashlib
import json
import logging
import os
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

S3_BUCKET      = os.environ.get("S3_BUCKET", "example-sandwalk-binaries")
S3_REGION      = os.environ.get("S3_REGION", "us-east-1")
PRESIGN_EXPIRY = int(os.environ.get("PRESIGN_EXPIRY_SECONDS", "604800"))  # 7 days

s3 = boto3.client("s3", region_name=S3_REGION)

CORS = {
    "Access-Control-Allow-Origin":  "*",
    "Access-Control-Allow-Headers": "Authorization,Content-Type,X-Machine-ID",
    "Access-Control-Allow-Methods": "GET,OPTIONS",
    "Content-Type":                 "application/json",
    # private: the channel is chosen per machine (X-Machine-ID), so a shared
    # cache must not hand one machine's answer to another.
    "Cache-Control":                "private, max-age=60",
}


def _load_rollout() -> dict:
    obj = s3.get_object(Bucket=S3_BUCKET, Key="sandwalk-rollout.json")
    return json.loads(obj["Body"].read())


def _load_policies() -> dict:
    obj = s3.get_object(Bucket=S3_BUCKET, Key="sandwalk-policies.json")
    return json.loads(obj["Body"].read())


def _rollout_bucket(machine_id: str) -> int:
    """Deterministic 0-99 bucket for a machine — same machine always in same bucket."""
    return int(hashlib.md5(machine_id.encode()).hexdigest()[-4:], 16) % 100


def _presigned_url(version: str) -> str:
    try:
        return s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": S3_BUCKET, "Key": f"Sandwalk-{version}.pkg"},
            ExpiresIn=PRESIGN_EXPIRY,
        )
    except ClientError:
        return ""


def _signature(version: str):
    """Base64 release signature for the pkg, or None when there is none.

    Agents (>= 1.4.45) and the MDM install command verify the package
    against this with a public key they already hold, and refuse to install
    without it. None therefore means "no update", never "update unchecked".
    """
    try:
        obj = s3.get_object(Bucket=S3_BUCKET, Key=f"Sandwalk-{version}.pkg.sig")
        raw = obj["Body"].read()
    except ClientError:
        return None
    if not raw or len(raw) > 512:
        return None
    return base64.b64encode(raw).decode()


def lambda_handler(event, context):
    method = event.get("requestContext", {}).get("http", {}).get("method", "GET")

    if method == "OPTIONS":
        return {"statusCode": 200, "headers": CORS, "body": ""}

    params        = event.get("queryStringParameters") or {}
    headers       = event.get("headers") or {}
    agent_version = params.get("version", "")
    machine_id    = headers.get("x-machine-id", "").strip()

    try:
        rollout  = _load_rollout()
        policies = _load_policies()
    except Exception:
        # The exception text (bucket, key, AWS error) is logged, not returned.
        logger.exception("config: failed to load rollout/policies")
        return {"statusCode": 500, "headers": CORS,
                "body": json.dumps({"error": "config unavailable"})}

    stable_channel = rollout.get("stable_channel", "")
    beta_channel   = rollout.get("beta_channel", "")
    rollout_pct    = int(rollout.get("rollout_pct", 0))

    # Routing: beta list → beta channel; rollout bucket → beta channel; else stable
    beta_machines = set(policies.get("beta_machines") or [])
    if machine_id in beta_machines:
        target_version = beta_channel
    elif machine_id and _rollout_bucket(machine_id) < rollout_pct:
        target_version = beta_channel
    else:
        target_version = stable_channel

    needs_update = bool(agent_version) and bool(target_version) and agent_version != target_version

    logger.info(
        "config: machine=%s agent=%s channel=%s target=%s needs_update=%s",
        machine_id or "(none)",
        agent_version or "(none)",
        "beta" if machine_id in beta_machines else ("rollout" if machine_id and _rollout_bucket(machine_id) < rollout_pct else "stable"),
        target_version,
        needs_update,
    )

    return {
        "statusCode": 200,
        "headers": CORS,
        "body": json.dumps({
            "latest_version": target_version,
            "needs_update":   needs_update,
            "download_url":   _presigned_url(target_version) if needs_update else None,
            "signature":      _signature(target_version) if needs_update else None,
            "policies":       policies,
        }),
    }
