"""
Google OAuth2 SSO for the Sandwalk dashboard.

Flow:
  GET  /auth/login        → redirect to Google consent screen
  GET  /auth/callback     → exchange code for token, verify email domain, set session cookie
  GET  /auth/logout       → clear session cookie
  GET  /auth/me           → return current session user (for frontend polling)

Required env vars:
  GOOGLE_CLIENT_ID      — OAuth2 client ID from Google Cloud Console
  GOOGLE_CLIENT_SECRET  — OAuth2 client secret
  GOOGLE_ALLOWED_DOMAIN — restrict sign-in to this domain (e.g. "example.com"), empty = allow all
  SECRET_KEY            — random secret for signing session cookies (generate with: openssl rand -hex 32)
  BASE_URL              — public base URL of this server (e.g. https://dashboard.sandwalk.example.com)
"""
import os
import json
import time
import base64
import hashlib
import secrets as _secrets
import urllib.parse
from typing import Optional

import httpx
from fastapi import APIRouter, Request, Response, HTTPException
from fastapi.responses import RedirectResponse
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

router = APIRouter(prefix="/auth", tags=["auth"])

GOOGLE_CLIENT_ID      = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET  = os.getenv("GOOGLE_CLIENT_SECRET", "")
GOOGLE_ALLOWED_DOMAIN = os.getenv("GOOGLE_ALLOWED_DOMAIN", "")  # e.g. "example.com"
# Optional comma-separated list of specific emails allowed — e.g. "a@example.com,b@example.com"
# If empty, all accounts matching GOOGLE_ALLOWED_DOMAIN are allowed.
GOOGLE_ALLOWED_EMAILS = {
    e.strip().lower()
    for e in os.getenv("GOOGLE_ALLOWED_EMAILS", "").split(",")
    if e.strip()
}
SECRET_KEY            = os.getenv("SECRET_KEY", "")
if not SECRET_KEY:
    # Previously defaulted to "change-me-in-production". That string is in the
    # source, so anyone who knew it could mint a valid session — and now also a
    # valid CLI API token. SSO is the only way in, so this must fail closed.
    import sys as _sys
    print("FATAL: SECRET_KEY env var is not set. It signs session cookies and CLI "
          "API tokens; a default value would let anyone forge them.", file=_sys.stderr)
    _sys.exit(1)
BASE_URL              = os.getenv("BASE_URL", "").rstrip("/")

COOKIE_NAME    = "sw_session"
COOKIE_MAX_AGE = 60 * 60 * 12   # 12 hours
GOOGLE_AUTH    = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN   = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO= "https://www.googleapis.com/oauth2/v3/userinfo"

_signer = URLSafeTimedSerializer(SECRET_KEY, salt="sw-session")


def _redirect_uri() -> str:
    return f"{BASE_URL}/auth/callback"


def make_session_cookie(email: str, name: str) -> str:
    payload = {"email": email, "name": name, "iat": int(time.time())}
    return _signer.dumps(payload)


def read_session_cookie(token: str) -> Optional[dict]:
    try:
        return _signer.loads(token, max_age=COOKIE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None


def get_session(request: Request) -> Optional[dict]:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    return read_session_cookie(token)


def require_session(request: Request) -> dict:
    """FastAPI dependency — require a valid Google SSO session."""
    session = get_session(request)
    if not session:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return session


def _safe_next(n: str | None) -> str:
    """A same-origin path to land on after sign-in, or "/".

    Accepted: "/" alone, or "/" followed by a character that is not "/" or "\".
    Rejected: "//host" and "/\\host" (browsers normalise "\\" to "/", so
    "/\\evil.com" is "//evil.com" — that is the bypass the old startswith("//")
    check missed), anything with a scheme, and any control or whitespace
    character. This lands the user straight after minting a session, so an open
    redirect here hands them to an attacker at the most trusting moment.
    """
    if not n or not n.startswith("/"):
        return "/"
    if len(n) > 1 and n[1] in "/\\":
        return "/"
    if any(c in n for c in "\\") or any(ord(c) < 0x21 or ord(c) == 0x7F for c in n):
        return "/"
    return n


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/login")
def login(request: Request, next: str = ""):
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(status_code=503, detail="Google SSO not configured (missing GOOGLE_CLIENT_ID)")
    state = _secrets.token_urlsafe(16)
    # Store state in a short-lived cookie to prevent CSRF
    params = {
        "client_id":     GOOGLE_CLIENT_ID,
        "redirect_uri":  _redirect_uri(),
        "response_type": "code",
        "scope":         "openid email profile",
        "state":         state,
        "access_type":   "online",
        "prompt":        "select_account",
    }
    url = GOOGLE_AUTH + "?" + urllib.parse.urlencode(params)
    resp = RedirectResponse(url)
    resp.set_cookie("sw_oauth_state", state, max_age=300, httponly=True, samesite="lax",
                    secure=BASE_URL.startswith("https"))
    # Where to land after Google returns. Needed by `sandwalk login`, which
    # sends the user to /auth/cli and has to survive the SSO round trip.
    #
    # Only a same-site ABSOLUTE PATH is accepted. Anything with a scheme or host
    # is an open redirect, and this one would carry the user straight to a page
    # that mints an API token — so "//evil.com" and "https://evil.com" are both
    # rejected, not just the obvious form.
    if _safe_next(next) != "/":
        resp.set_cookie("sw_oauth_next", _safe_next(next), max_age=300, httponly=True, samesite="lax",
                        secure=BASE_URL.startswith("https"))
    return resp


@router.get("/callback")
async def callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        return RedirectResponse("/?error=" + urllib.parse.quote(error))

    # CSRF check
    expected_state = request.cookies.get("sw_oauth_state", "")
    if not state or state != expected_state:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    # Exchange code for tokens
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(GOOGLE_TOKEN, data={
            "code":          code,
            "client_id":     GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "redirect_uri":  _redirect_uri(),
            "grant_type":    "authorization_code",
        })
    if token_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Failed to exchange token with Google")
    tokens = token_resp.json()
    if not tokens.get("access_token"):
        raise HTTPException(status_code=502, detail="Google returned no access token")

    # Fetch user info
    async with httpx.AsyncClient() as client:
        user_resp = await client.get(
            GOOGLE_USERINFO,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
    if user_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Failed to fetch user info from Google")
    user = user_resp.json()
    email: str = (user.get("email") or "").strip().lower()
    name: str  = user.get("name", email)

    # A verified address only. Google sets email_verified for every Workspace
    # account; an unverified address proves nothing about who signed in.
    if user.get("email_verified") is not True:
        return RedirectResponse("/?error=unverified_email")

    # Domain restriction. The email suffix alone is not enough: require the
    # `hd` claim, which Google sets only for accounts managed by that Workspace
    # domain — a consumer account can never carry it (external review).
    if GOOGLE_ALLOWED_DOMAIN:
        allowed = GOOGLE_ALLOWED_DOMAIN.strip().lower()
        domain = email.split("@")[-1] if "@" in email else ""
        if domain != allowed or (user.get("hd") or "").lower() != allowed:
            return RedirectResponse("/?error=unauthorized_domain")

    # Specific email allowlist (optional — restricts within the domain)
    if GOOGLE_ALLOWED_EMAILS and email.lower() not in GOOGLE_ALLOWED_EMAILS:
        return RedirectResponse("/?error=unauthorized_email")

    # Set session cookie and redirect — to the CLI hand-off if one is pending,
    # otherwise the dashboard.
    cookie_val = make_session_cookie(email, name)
    dest = _safe_next(request.cookies.get("sw_oauth_next", ""))
    resp = RedirectResponse(dest)
    resp.delete_cookie("sw_oauth_next")
    resp.delete_cookie("sw_oauth_state")
    resp.set_cookie(
        COOKIE_NAME,
        cookie_val,
        max_age=COOKIE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=BASE_URL.startswith("https"),
    )
    return resp


@router.get("/logout")
def logout():
    resp = RedirectResponse("/")
    resp.delete_cookie(COOKIE_NAME, httponly=True, samesite="lax",
                       secure=BASE_URL.startswith("https"))
    return resp


@router.get("/me")
def me(request: Request):
    # Dev mode: if Google SSO is not configured, auto-authenticate.
    if not GOOGLE_CLIENT_ID:
        return {"email": "dev@local", "name": "Dev", "role": "admin"}
    session = get_session(request)
    if not session:
        raise HTTPException(status_code=401, detail="Not authenticated")
    from server.auth import is_admin_email
    return {
        "email": session["email"],
        "name": session["name"],
        # The dashboard hides Settings on this. It is a UI convenience only —
        # every admin route is enforced server-side by require_settings_admin,
        # so a crafted request from a viewer is still refused.
        "role": "admin" if is_admin_email(session["email"]) else "viewer",
    }

# ─────────────────────────────────────────────────────────────────────────────
# CLI authentication — the `aws sso login` shape
# ─────────────────────────────────────────────────────────────────────────────
#
# `sandwalk login` opens a throwaway listener on 127.0.0.1, sends the browser
# here, and gets back a SHORT-LIVED, SINGLE-PURPOSE CODE — never the API token.
# The CLI then exchanges that code for the token over POST.
#
# Two deliberate changes from the first implementation:
#
# 1. A DISTINCT SALT. The CLI token used the same signer and salt as the browser
#    session cookie, which made the two interchangeable: a session cookie was
#    accepted verbatim as `Authorization: Bearer`, and vice versa. It happened to
#    be harmless only because both max-ages were 12h — raising the env-tunable
#    CLI_TOKEN_MAX_AGE would silently have made EXPIRED session cookies valid API
#    credentials. Separate salts make the two cryptographically distinct, and
#    read_cli_token additionally requires typ=="cli".
#
# 2. THE TOKEN NEVER APPEARS IN A URL. Redirecting to
#    http://127.0.0.1:<port>/cb?token=<12h admin token> wrote a full-privilege
#    credential into browser history, where any extension or history reader could
#    lift it. The redirect now carries a 60-second code bound to a PKCE-style
#    challenge, and the token is returned in a POST response body.
#
# The code is bound to a challenge the CLI generates: the CLI keeps the verifier
# in memory and never transmits it until the exchange, so a code lifted from
# history or a local listener is useless on its own.
CLI_TOKEN_MAX_AGE = int(os.getenv("CLI_TOKEN_MAX_AGE", str(60 * 60 * 12)))  # 12h
CLI_CODE_MAX_AGE = 60  # seconds; the CLI exchanges immediately

# Distinct salts. Never reuse _signer here — that is the bug described above.
_cli_signer = URLSafeTimedSerializer(SECRET_KEY, salt="sw-cli-token")
_code_signer = URLSafeTimedSerializer(SECRET_KEY, salt="sw-cli-code")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _challenge_of(verifier: str) -> str:
    """S256, as in RFC 7636. The verifier never leaves the CLI until exchange."""
    return _b64u(hashlib.sha256(verifier.encode()).digest())


def make_cli_token(email: str, name: str) -> str:
    return _cli_signer.dumps({"email": email, "name": name, "iat": int(time.time()), "typ": "cli"})


def read_cli_token(token: str) -> Optional[dict]:
    """Verify a bearer token. Returns the payload, or None if forged/expired.

    max_age is checked by itsdangerous against the embedded timestamp, so an
    expired token fails signature verification rather than needing a lookup.
    """
    try:
        payload = _cli_signer.loads(token, max_age=CLI_TOKEN_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(payload, dict) or not payload.get("email"):
        return None
    # Belt and braces alongside the distinct salt: a payload minted for anything
    # other than the CLI is not a bearer token, whatever it verifies against.
    if payload.get("typ") != "cli":
        return None
    return payload


def _is_loopback(uri: str) -> bool:
    """Only ever redirect a token to the machine that asked for it.

    An open redirect here would hand a valid API token to any host an attacker
    named, so this is an allowlist of loopback literals, not a pattern match.
    """
    try:
        u = urllib.parse.urlparse(uri)
    except Exception:
        return False
    return (u.scheme == "http"
            and u.hostname in ("127.0.0.1", "localhost", "::1")
            and 1024 <= (u.port or 0) <= 65535)


@router.get("/cli")
def cli_login(request: Request, redirect_uri: str = "", code_challenge: str = ""):
    """Browser entry point for `sandwalk login`.

    Returns a 60-second CODE, not the API token. See the section header above.
    """
    if not _is_loopback(redirect_uri):
        raise HTTPException(status_code=400, detail="redirect_uri must be http://127.0.0.1:<port>/...")
    # Required, not optional. Accepting a challenge-less request would mean
    # falling back to putting a token in the URL, which is the bug being fixed.
    # Older CLIs get a clear instruction rather than a silent downgrade.
    if not code_challenge or len(code_challenge) < 32:
        raise HTTPException(
            status_code=400,
            detail="This dashboard requires the code-exchange login flow. "
                   "Update the agent (sandwalk update) and run 'sandwalk login' again.",
        )
    session = get_session(request)
    if not session:
        # Not signed in yet — do Google SSO first, come back here afterwards.
        nxt = urllib.parse.quote(
            f"/auth/cli?redirect_uri={urllib.parse.quote(redirect_uri, safe='')}"
            f"&code_challenge={urllib.parse.quote(code_challenge, safe='')}", safe="")
        return RedirectResponse(f"/auth/login?next={nxt}")
    # Admin-only. The CLI token is a full-privilege API credential, and the
    # only one a human can hold outside the browser. Handing one to a viewer
    # would create a long-lived credential on a laptop that grants strictly less
    # than the browser session that minted it, which is complexity without
    # benefit. Viewers use the dashboard.
    from server.auth import is_admin_email
    email = session["email"]
    if not is_admin_email(email):
        raise HTTPException(
            status_code=403,
            detail=(f"{email} is not an admin. CLI API access is limited to admins — "
                    "ask an existing admin to add you in Settings > Admins."),
        )
    code = _code_signer.dumps({
        "email": email,
        "name": session.get("name", ""),
        "cc": code_challenge,
    })
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}code={urllib.parse.quote(code)}")


@router.post("/cli/exchange")
async def cli_exchange(request: Request):
    """Exchange a login code plus its verifier for the API token.

    POST, so the token is returned in a response body rather than a URL — the
    browser never sees it and it cannot land in history. The verifier proves the
    caller is the process that began the login, so a code lifted from the
    redirect is not usable on its own.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    code = (body.get("code") or "").strip()
    verifier = (body.get("verifier") or "").strip()
    if not code or not verifier:
        raise HTTPException(status_code=400, detail="code and verifier are required")
    try:
        payload = _code_signer.loads(code, max_age=CLI_CODE_MAX_AGE)
    except SignatureExpired:
        raise HTTPException(status_code=400, detail="Login code expired — run 'sandwalk login' again.")
    except BadSignature:
        raise HTTPException(status_code=400, detail="Invalid login code")
    if not isinstance(payload, dict) or not payload.get("email"):
        raise HTTPException(status_code=400, detail="Invalid login code")
    # compare_digest: the challenge check is a secret comparison like any other.
    if not _secrets.compare_digest(_challenge_of(verifier), payload.get("cc", "")):
        raise HTTPException(status_code=400, detail="Verifier does not match the login code")
    # Re-check admin at EXCHANGE time, not just at redirect time. The two are
    # seconds apart, but role is authoritative at the moment a credential is
    # issued — the same reason is_admin_email is called per request elsewhere.
    from server.auth import is_admin_email
    email = payload["email"]
    if not is_admin_email(email):
        raise HTTPException(status_code=403, detail=f"{email} is not an admin.")
    return {
        "token": make_cli_token(email, payload.get("name", "")),
        "email": email,
        "expires_in": CLI_TOKEN_MAX_AGE,
    }


@router.get("/whoami")
def whoami(request: Request):
    """Who a bearer token belongs to, and whether it still works.

    Deliberately accepts ONLY the bearer token: it is what `sandwalk whoami`
    calls to tell the user whether their credentials are still live.
    """
    tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    payload = read_cli_token(tok) if tok else None
    if not payload:
        raise HTTPException(status_code=401, detail="No valid token — run: sandwalk login")
    from server.auth import is_admin_email
    email = payload["email"]
    return {
        "email": email,
        "name": payload.get("name", ""),
        "role": "admin" if is_admin_email(email) else "viewer",
        "issued_at": payload.get("iat"),
        "expires_in": max(0, CLI_TOKEN_MAX_AGE - (int(time.time()) - int(payload.get("iat", 0)))),
    }

