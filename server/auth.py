"""
Auth for the Sandwalk server.

Principals in production:
  - Google SSO: session cookie set by /auth/callback (browser)
  - CLI token:  signed bearer minted by /auth/cli after the same SSO (terminal)

The fleet agent key is NOT a principal here, on any route. Agents talk only to
API Gateway (ingest, config, rescan); nothing on this server is for them. The
key sat world-readable on every laptop, and accepting it here let any user of
any fleet Mac read and rewrite every finding (1.4.48 trust hardening).

Production has deliberately no password. A single shared string that never
expires and identifies nobody is not a credential — it cannot be attributed in
the audit log, cannot be role-checked, and cannot be revoked for one person.
Out-of-band recovery, if SSO itself is broken, is the maintenance Lambda
(POLICY_ADMIN_KEY / /admin/maintenance), not a second way into this app.

APP_ENV=local adds HTTP Basic on top, and ONLY there. Local development cannot
complete a Google OAuth round trip against a loopback host without registering
a redirect URI per developer, so without this every local run needs either a
real SSO client or an auth bypass — and an auth bypass is the thing that
actually ends up deployed by accident.

The gate fails closed in BOTH directions, which is what makes it safe:

  - APP_ENV != local (the default) and ADMIN_PASSWORD is set  → refuse to boot.
    A password reaching production is a configuration error, not a fallback to
    tolerate. Crashing is louder than silently accepting the credential.
  - APP_ENV == local and ADMIN_PASSWORD is unset              → refuse to boot.
    Otherwise local mode looks configured but admits nobody.

The local password is not a second class of principal. It resolves to
LOCAL_ADMIN_EMAIL, which the local deploy seeds into admin_users, so the role
check below is the same single code path in both environments — there is no
"via == basic implies admin" shortcut any more.
"""
import os
import secrets
import sys
from fastapi import HTTPException, Depends, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials

APP_ENV           = os.getenv("APP_ENV", "prod").strip().lower()
LOCAL_AUTH        = APP_ENV == "local"
ADMIN_USER        = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD    = os.getenv("ADMIN_PASSWORD", "")
LOCAL_ADMIN_EMAIL = os.getenv("LOCAL_ADMIN_EMAIL", "local@sandwalk.test").strip().lower()

if not LOCAL_AUTH and ADMIN_PASSWORD:
    print(
        f"FATAL: ADMIN_PASSWORD is set but APP_ENV={APP_ENV!r}. Password login exists "
        "only for local development (APP_ENV=local). Refusing to start rather than "
        "accept a shared password in a deployed environment.",
        file=sys.stderr,
    )
    sys.exit(1)

if LOCAL_AUTH and not ADMIN_PASSWORD:
    print(
        "FATAL: APP_ENV=local requires ADMIN_PASSWORD. Local mode uses password "
        "login because Google SSO cannot complete against a loopback host.",
        file=sys.stderr,
    )
    sys.exit(1)

# auto_error=False so a missing/!malformed header falls through to the other
# principals instead of short-circuiting into a 401 here.
_basic = HTTPBasic(auto_error=False)


def _basic_ok(credentials: HTTPBasicCredentials | None) -> bool:
    """True only in local mode, for the configured user and password."""
    if not LOCAL_AUTH or credentials is None:
        return False
    return (
        secrets.compare_digest(credentials.username.encode(), ADMIN_USER.encode())
        and secrets.compare_digest(credentials.password.encode(), ADMIN_PASSWORD.encode())
    )


# ─────────────────────────────────────────────────────────────────────────────
# Principal resolution and roles
# ─────────────────────────────────────────────────────────────────────────────
#
# Ways to prove identity, all of which carry an email:
#
#   1. CLI bearer token  — the same signed payload as the browser session, minted
#                          by /auth/cli. Carries an email, so it can be
#                          role-checked and attributed to a person.
#   2. Session cookie    — a browser that completed Google SSO. Same payload.
#   3. Local password    — APP_ENV=local only; resolves to LOCAL_ADMIN_EMAIL.
#
# Every principal here is attributable and revocable, which is why the role
# lookup below needs no special case for any of them.
#
# The agent key is deliberately NOT here. It is deployed to every laptop and
# identifies no one, so it must never satisfy any check on this server.


def _principal(request: Request,
               credentials: HTTPBasicCredentials | None = None) -> dict | None:
    """Return {"email", "name", "via"} for the caller, or None."""
    from server.routers.auth_google import get_session, read_cli_token

    tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if tok:
        payload = read_cli_token(tok)
        if payload:
            return {"email": payload.get("email", ""), "name": payload.get("name", ""), "via": "cli"}

    sess = get_session(request)
    if sess:
        return {"email": sess.get("email", ""), "name": sess.get("name", ""), "via": "sso"}

    # Local password carries LOCAL_ADMIN_EMAIL, so it is role-checked by the same
    # admin_users lookup as everyone else rather than being assumed admin.
    if _basic_ok(credentials):
        return {"email": LOCAL_ADMIN_EMAIL, "name": ADMIN_USER, "via": "local"}

    return None


def is_admin_email(email: str) -> bool:
    """Look the email up in admin_users on EVERY check, deliberately.

    The role could be baked into the token at login, which would be one fewer
    query — but then revoking someone would not take effect until their token
    expired, up to a day later. admin_users is a handful of rows on a primary
    key, so the lookup is trivial and revocation is immediate.
    """
    if not email:
        return False
    from server.database import db
    try:
        with db() as conn:
            row = conn.execute(
                "SELECT 1 FROM admin_users WHERE email=?", (email.strip().lower(),)
            ).fetchone()
        return row is not None
    except Exception:
        # Table missing (pre-migration) — fail CLOSED. An admin route that
        # cannot verify admin status must refuse, not assume.
        return False


def current_principal(request: Request,
                      credentials: HTTPBasicCredentials = Depends(_basic)) -> dict:
    """FastAPI dependency — the authenticated caller, with role resolved."""
    p = _principal(request, credentials)
    if p is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    p["role"] = "admin" if is_admin_email(p["email"]) else "viewer"
    return p


def require_human(request: Request,
                  credentials: HTTPBasicCredentials = Depends(_basic)) -> dict:
    """Any signed-in person (SSO session, CLI token, local password). Reads only.

    Every read route uses this. Anything that changes data or queues work on a
    device uses require_settings_admin instead: a viewer is a reader.
    """
    return current_principal(request, credentials)


def require_settings_admin(request: Request,
                           credentials: HTTPBasicCredentials = Depends(_basic)) -> dict:
    """Admin-only. Guards settings, export, and every route that changes data
    or queues work on a device. A signed-in person who is not in admin_users is
    a viewer and gets 403 here.
    """
    p = current_principal(request, credentials)
    if p["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required. Ask an existing admin to add you in Settings.",
        )
    return p
