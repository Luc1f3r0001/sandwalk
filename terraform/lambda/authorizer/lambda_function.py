"""API Gateway request authorizer for the agent ingest API.

Accepts the current fleet key and, during a rotation, the previous one.

Rotation (see the 1.4.48 trust-hardening notes):
  1. Terraform: agent_key = NEW, agent_key_previous = OLD. Both accepted.
  2. Ship an agent release carrying NEW; update the MDM command.
  3. When the fleet has moved, agent_key_previous = "" -> OLD rejected.
"""
import os
import secrets

_KEYS = [k for k in (os.environ.get("SANDWALK_AUTH_TOKEN", ""),
                     os.environ.get("SANDWALK_AUTH_TOKEN_PREVIOUS", "")) if k]


def _token(headers: dict) -> str:
    h = {str(k).lower(): v for k, v in (headers or {}).items()}
    tok = h.get("x-agent-key", "")
    if not tok:
        auth = h.get("authorization", "")
        if auth.startswith("Bearer "):
            tok = auth.split(" ", 1)[1]
    return (tok or "").strip()


def _valid(token: str) -> bool:
    if not token:
        return False
    # Compare against every accepted key; no early exit, so timing does not
    # reveal which key (if any) partially matched.
    ok = False
    for k in _KEYS:
        ok |= secrets.compare_digest(token.encode(), k.encode())
    return ok


def lambda_handler(event, context):
    return {"isAuthorized": _valid(_token(event.get("headers") or {}))}
