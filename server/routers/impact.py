"""
Impact Analysis — given a compromised package, resolve fleet exposure.

    GET /api/impact/lookup?name=&ecosystem=&version=

Answers two questions in one round trip:
  1. which machines carry this package, and
  2. which live credentials sit on those machines.

The security premise is machine-level, not package-level: if a machine ran a
compromised package, every credential on it must be treated as exfiltrated.
That is how credential-harvesting supply-chain worms operate, so the output is
a rotation worklist rather than a "this package touched this secret" claim,
which nothing in the collected data could support.
"""
import csv
import io
import logging
import os
import time
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from server.database import db
from server.auth import require_human

# A signed-in person only. This endpoint returns live credentials for the whole
# fleet in one response; the fleet agent key is accepted nowhere on this server.
# See server/auth.py.
router = APIRouter(prefix="/api/impact", tags=["impact"],
                   dependencies=[Depends(require_human)])

log = logging.getLogger("sandwalk.impact")


# ── Ecosystem → Sandwalk source mapping ──────────────────────────────────────
# purl types (and registry-URL ecosystems) on the left, the `software.source`
# values Sandwalk actually records on the right.
#
# An ecosystem NOT in this map must widen to "search every source", never
# narrow to nothing. A silent narrowing produces "not present in the fleet" for
# a package that is present — a false all-clear, which is the worst failure this
# endpoint can have. See _sources_for().
_ECOSYSTEM_SOURCES = {
    "npm":        ["npm_packages", "npm_lockfile"],
    "pypi":       ["python_packages", "pip", "python_uv", "python_brew_bundled",
                   "conda_package", "python_pyenv"],
    "gem":        ["ruby_gem"],
    "cargo":      ["cargo_crate"],
    "golang":     ["go_module"],
    "composer":   ["composer_pkg", "composer_installed"],
    "pub":        ["dart_pub"],
    "cocoapods":  ["cocoapods"],
    "docker":     ["docker_image"],
    "nix":        ["nix_flake"],
    "brew":       ["homebrew_formula", "homebrew_cask"],
    "homebrew":   ["homebrew_formula", "homebrew_cask"],
    "vscode":     ["vscode_ext_vscode", "vscode_ext_cursor", "cursor_ext"],
    "mcp":        ["mcp_server"],
    "swift":      ["swift_package"],
    "nuget":      ["nuget_package"],
    "hex":        ["hex_package"],
}

# Aliases seen in advisories / purl variants.
_ECOSYSTEM_ALIASES = {
    "python": "pypi", "pip": "pypi", "conda": "pypi",
    "rubygems": "gem", "ruby": "gem",
    "crates": "cargo", "rust": "cargo",
    "go": "golang",
    "packagist": "composer", "php": "composer",
    "dart": "pub", "flutter": "pub",
    "node": "npm", "nodejs": "npm",
}

# `name` goes into equality comparisons only (`s.name = ?`, `a.name = ?`), never
# a LIKE, so `%` and `_` are ordinary characters here and cannot widen the
# match or defeat the index. They used to be rejected, which made Impact return
# 400 for real packages such as `typing_extensions` — exactly the lookup an
# incident needs (external review). Only the length is bounded.

_MAX_NAME = 512          # matches software.name VARCHAR(512)
_STMT_TIMEOUT_MS = 10000


def _sources_for(ecosystem: str) -> List[str]:
    """Sources to filter on. Empty list means 'do not filter' — i.e. widen."""
    if not ecosystem:
        return []
    eco = ecosystem.strip().lower()
    eco = _ECOSYSTEM_ALIASES.get(eco, eco)
    # Unknown ecosystem → widen rather than return nothing.
    return _ECOSYSTEM_SOURCES.get(eco, [])


def _actor(request: Request) -> str:
    """Identify the caller for the audit log without logging any credential."""
    try:
        from server.routers.auth_google import GOOGLE_CLIENT_ID, get_session, read_cli_token

        # CLI bearer token first. It carries an email, so it is the most precise
        # identity available — and this endpoint aggregates live credentials
        # across the fleet, so "who ran this" needs to name a person. Checking
        # the session first would still work, but a CLI caller has no session and
        # would fall through to the anonymous "basic@<ip>" below.
        tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if tok:
            payload = read_cli_token(tok)
            if payload and payload.get("email"):
                return f"{payload['email']} (cli)"

        if GOOGLE_CLIENT_ID:
            sess = get_session(request)
            if sess:
                return str(sess.get("email") or sess.get("sub") or "sso")
    except Exception:
        pass
    # Unreachable for a legitimate caller: require_human admits only an
    # SSO session or a CLI token, and both are read above. Kept as a fail-safe
    # so an audit row is still written if that ever stops being true — with the
    # client IP, the only attribution left when no email is available.
    return f"unattributed@{request.client.host if request.client else 'unknown'}"


def _norm_version(v: str) -> str:
    return (v or "").strip().lstrip("v^~=").strip()


def _resolve(name: str, ecosystem: str, version: str, include_history: bool = False) -> dict:
    """Shared by /lookup and /export.csv so the CSV can never disagree with the
    screen. Validates input, runs both queries, returns the response payload."""
    name = (name or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if len(name) > _MAX_NAME:
        raise HTTPException(status_code=400, detail="name too long")

    sources = _sources_for(ecosystem)
    want_version = _norm_version(version)

    with db() as conn:
        # Bound the statement. Without this a bad plan keeps burning IOPS long
        # after the client has given up, which is exactly what happened with the
        # batch-summaries endpoint. MySQL-only syntax, so it is guarded — the
        # local dev path runs SQLite and would otherwise raise here.
        if os.getenv("DB_ENGINE", "sqlite") == "mysql":
            conn.execute(f"SET SESSION MAX_EXECUTION_TIME={_STMT_TIMEOUT_MS}")

        # Equality on (status, name) rides idx_sw_status_name_full as a seek,
        # and machine_id is IN that index, so it is covering. This is why the
        # endpoint is complete where /api/software/search is not: that one uses
        # LIKE '%q%', which cannot seek and therefore truncates alphabetically
        # at its scan cap.
        clauses = ["s.name = ?", "(s.status = 'installed' OR s.status IS NULL)"]
        params: list = [name]
        if sources:
            clauses.append("s.source IN (%s)" % ",".join(["?"] * len(sources)))
            params.extend(sources)

        rows = conn.execute(
            "SELECT s.machine_id, s.name, s.version, s.source, s.installed_path, "
            "       s.synced_at, 0 AS historical, "
            "       m.hostname, m.username, m.last_seen, m.fda_granted "
            "  FROM software s "
            "  JOIN machines m ON m.id = s.machine_id "
            f" WHERE {' AND '.join(clauses)}",
            params,
        ).fetchall()

        # Historical exposure, opt-in.
        #
        # The default answer to "who is affected" is who has the package NOW, so
        # this is off unless asked for — widening it silently would inflate every
        # result and blunt the signal. But "this laptop ran the compromised
        # version until last Tuesday" is a real finding: the window is when
        # exploitation could have happened, and the archive is the only place
        # that record survives. Rows are tagged historical=1 so the caller can
        # tell present exposure from past.
        if include_history:
            hclauses = ["a.name = ?"]
            hparams: list = [name]
            if sources:
                hclauses.append("a.source IN (%s)" % ",".join(["?"] * len(sources)))
                hparams.extend(sources)
            try:
                hrows = conn.execute(
                    "SELECT a.machine_id, a.name, a.version, a.source, a.installed_path, "
                    "       a.removed_at AS synced_at, 1 AS historical, "
                    "       m.hostname, m.username, m.last_seen, m.fda_granted "
                    "  FROM software_archive a "
                    "  JOIN machines m ON m.id = a.machine_id "
                    f" WHERE {' AND '.join(hclauses)}",
                    hparams,
                ).fetchall()
                rows = list(rows) + list(hrows)
            except Exception:
                # Archive absent (pre-phase-2 DB, or the SQLite dev path). A
                # missing history table must not fail the live lookup, which is
                # the security-critical half of this endpoint.
                pass

        # Version predicate in Python, not SQL. `version` is free-text
        # VARCHAR(255) holding whatever each ecosystem emits, so normalisation
        # (leading v/^/~) has to happen before comparison. The row set for one
        # package name is small enough that filtering here costs nothing.
        if want_version:
            rows = [r for r in rows if _norm_version(r["version"]) == want_version]

        # Collapse to one entry per machine. A machine can carry the same
        # package at several paths and from several sources.
        by_machine: dict = {}
        for r in rows:
            d = dict(r)
            mid = d["machine_id"]
            e = by_machine.get(mid)
            if e is None:
                by_machine[mid] = {
                    "machine_id": mid,
                    "hostname": d.get("hostname") or "",
                    "username": d.get("username") or "",
                    "versions": [d["version"]] if d.get("version") else [],
                    "sources": [d["source"]],
                    "installed_paths": [d["installed_path"]] if d.get("installed_path") else [],
                    "last_seen": d.get("last_seen"),
                    "fda_granted": bool(d.get("fda_granted")),
                    "secret_count": 0,
                    # True only when EVERY row for this machine came from the
                    # archive — i.e. the package is gone now. A machine that both
                    # has it and had it is present exposure, not historical, so
                    # the flag is ANDed as rows merge below.
                    "historical": bool(d.get("historical")),
                    "removed_at": d.get("synced_at") if d.get("historical") else None,
                }
                continue
            if not d.get("historical"):
                e["historical"] = False
                e["removed_at"] = None
            if d.get("version") and d["version"] not in e["versions"]:
                e["versions"].append(d["version"])
            if d["source"] not in e["sources"]:
                e["sources"].append(d["source"])
            if d.get("installed_path") and d["installed_path"] not in e["installed_paths"]:
                e["installed_paths"].append(d["installed_path"])

        machine_ids = list(by_machine.keys())

        secrets: list = []
        if machine_ids:
            # findings is small and idx_machine covers this, so it is
            # cheap even for a package present on the whole fleet.
            ph = ",".join(["?"] * len(machine_ids))
            frows = conn.execute(
                "SELECT f.id, f.machine_id, f.severity, f.category, f.pattern_name, "
                "       f.file_path, f.line_number, f.value_preview, f.source_type, "
                "       f.verified_active, f.first_seen, m.hostname "
                "  FROM findings f "
                "  JOIN machines m ON m.id = f.machine_id "
                # removed_active = the secret left its file but still validates: it
                # must be rotated too (external review).
                f" WHERE f.machine_id IN ({ph}) AND f.status IN ('open','removed_active') "
                # CASE, not MySQL's FIELD(), so the same query runs on the
                # SQLite dev path.
                " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                "               WHEN 'medium' THEN 2 ELSE 3 END, f.first_seen",
                machine_ids,
            ).fetchall()
            for r in frows:
                d = dict(r)
                secrets.append({
                    "finding_id": d["id"],
                    "machine_id": d["machine_id"],
                    "hostname": d.get("hostname") or "",
                    "severity": d["severity"],
                    "category": d.get("category") or "",
                    "pattern_name": d.get("pattern_name") or "",
                    "file_path": d.get("file_path") or "",
                    "line_number": d.get("line_number"),
                    "value_preview": d.get("value_preview") or "",
                    "source_type": d.get("source_type") or "machine",
                    "verified_active": bool(d.get("verified_active")),
                    "first_seen": d.get("first_seen"),
                })
                by_machine[d["machine_id"]]["secret_count"] += 1

        # Coverage. "Not found" is only meaningful next to how many machines
        # could have been searched at all — 1.3.x agents report no inventory.
        total_machines = conn.execute(
            "SELECT COUNT(*) AS n FROM machines WHERE agent_status <> 'uninstalled'"
        ).fetchone()["n"]
        with_inventory = conn.execute(
            "SELECT COUNT(*) AS n FROM ("
            "  SELECT machine_id FROM software"
            "   WHERE status = 'installed' GROUP BY machine_id"
            ") t"
        ).fetchone()["n"]

    matched = sorted({
        eco for eco, srcs in _ECOSYSTEM_SOURCES.items()
        for m in by_machine.values() if set(m["sources"]) & set(srcs)
    })

    payload = {
        "query": {"name": name, "ecosystem": ecosystem or "", "version": version or ""},
        "matched_ecosystems": matched,
        "coverage": {
            "machines_with_inventory": with_inventory,
            "machines_total": total_machines,
        },
        "machines": list(by_machine.values()),
        "secrets": secrets,
    }
    return _jsonable(payload)


def _audit(request: Request, action: str, payload: dict, t0: float, **extra):
    """Audit trail. These endpoints aggregate credential material across the
    fleet, so who looked up what has to be recoverable after the fact. Records
    the caller and the result size, never the credentials themselves."""
    q = payload["query"]
    log.warning(
        "%s actor=%s name=%r ecosystem=%r version=%r machines=%d secrets=%d "
        "elapsed_ms=%d%s",
        action, _actor(request), q["name"], q["ecosystem"] or "(any)",
        q["version"] or "(all)", len(payload["machines"]), len(payload["secrets"]),
        int((time.time() - t0) * 1000),
        "".join(f" {k}={v!r}" for k, v in extra.items()),
    )


@router.get("/lookup")
def impact_lookup(
    request: Request,
    name: str = Query(..., description="Exact package name"),
    ecosystem: str = Query("", description="purl type — blank widens across all"),
    version: str = Query("", description="Exact version — blank matches every version"),
    include_history: bool = Query(False, description="Also return machines that HAD this package (archived). Off by default so the headline answer stays present-tense exposure."),
):
    t0 = time.time()
    payload = _resolve(name, ecosystem, version, include_history)
    _audit(request, "impact_lookup", payload, t0)
    # no-store: this response carries value_preview, i.e. partial credential
    # material. It must not sit in a browser or proxy cache.
    return JSONResponse(content=payload, headers={"Cache-Control": "no-store"})


# ── CSV export ───────────────────────────────────────────────────────────────
# Generated server-side rather than in the browser, specifically so it can be
# audited. A client-side blob built from an already-fetched response never
# touches the server, leaving no record that a credential list was exported.

CSV_COLUMNS = [
    "query_package", "query_version", "query_ecosystem",
    "hostname", "username", "machine_last_seen", "fda_granted",
    "installed_version", "package_source", "installed_path",
    "severity", "category", "pattern_name", "secret_path", "secret_origin",
    "value_preview", "verified_active",
]


@router.get("/export.csv")
def impact_export_csv(
    request: Request,
    name: str = Query(...),
    ecosystem: str = Query(""),
    version: str = Query(""),
    include_previews: bool = Query(False, description="Include partial credential previews"),
    include_history: bool = Query(False, description="Also return machines that HAD this package (archived)"),
):
    t0 = time.time()
    payload = _resolve(name, ecosystem, version, include_history)
    q = payload["query"]

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    by_machine_secrets: dict = {}
    for sec in payload["secrets"]:
        by_machine_secrets.setdefault(sec["machine_id"], []).append(sec)

    for m in payload["machines"]:
        base = [
            q["name"], q["version"] or "(all)", q["ecosystem"] or "(any)",
            m["hostname"], m["username"], m["last_seen"],
            "yes" if m["fda_granted"] else "no",
            " | ".join(m["versions"]), " | ".join(m["sources"]),
            " | ".join(m["installed_paths"]),
        ]
        mine = by_machine_secrets.get(m["machine_id"], [])
        if not mine:
            # Emit the machine anyway. A machine with no findings still ran the
            # compromised code and must not vanish from the report.
            w.writerow(base + [""] * 7)
            continue
        for sec in mine:
            w.writerow(base + [
                sec["severity"], sec["category"], sec["pattern_name"],
                sec["file_path"], sec["source_type"],
                sec["value_preview"] if include_previews else "(withheld)",
                "yes" if sec["verified_active"] else "no",
            ])

    _audit(request, "impact_export_csv", payload, t0, previews=include_previews)

    safe = re.sub(r"[^\w.-]", "_", q["name"]) or "package"
    fname = f"impact_{safe}_{q['version'] or 'all'}.csv"
    # BOM so Excel reads UTF-8 rather than mangling non-ASCII paths.
    return Response(
        content="\ufeff" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "Cache-Control": "no-store",
        },
    )


def _jsonable(obj):
    """DATETIME columns come back as datetime objects, which json rejects."""
    import datetime as _dt
    from decimal import Decimal as _D
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (_dt.datetime, _dt.date)):
        return obj.isoformat()
    if isinstance(obj, _dt.timedelta):
        return obj.total_seconds()
    if isinstance(obj, _D):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    if isinstance(obj, (bytes, bytearray)):
        return obj.decode("utf-8", "replace")
    return obj
