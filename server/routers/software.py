"""
Software inventory routes.

Agent flow:  POST /api/inventory          → stores software + launchd items per machine
Admin flow:  GET  /api/software/search    → search by package name across all machines
             GET  /api/software/machines/{id} → all software on one machine
             GET  /api/software/sources   → list of distinct sources
"""
import hashlib
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import List
from fastapi import APIRouter, Depends, Query, Body, HTTPException
from fastapi.responses import JSONResponse
from server.database import db
from server.auth import require_human

logger = logging.getLogger(__name__)


def _is_mysql() -> bool:
    import os
    return os.getenv("DB_ENGINE", "sqlite") == "mysql"


def _force(index: str) -> str:
    """`FORCE INDEX (...)` on MySQL, empty string on SQLite.

    FORCE INDEX is MySQL-only syntax and SQLite raises a syntax error on it, so
    /api/software/search returned a 500 on the local dev path while working in
    production. The hint itself is load-bearing on MySQL — `status` is 99.9%
    'installed', so the optimiser sees no selectivity and never picks these
    indexes on its own, and the query goes from ~800ms to over 60s. SQLite has a
    different planner and a tiny dev dataset, so dropping the hint there costs
    nothing.
    """
    return f"FORCE INDEX ({index})" if _is_mysql() else ""


def _guard(conn, max_ms: int, lock_wait: int | None = None) -> None:
    """Apply MySQL query guards, and do nothing on SQLite.

    SET SESSION is MySQL-only syntax; SQLite raises on it. Every caller here sat
    inside a broad `except Exception`, so on the local dev path the statement
    threw, the handler swallowed it, and the endpoint returned an empty list —
    silently, with a 200. /api/software/sources returned [] locally for that
    reason alone, which makes the SQLite dev path unable to exercise the code it
    is supposed to be testing.
    """
    if not _is_mysql():
        return
    conn.execute(f"SET SESSION MAX_EXECUTION_TIME={int(max_ms)}")
    if lock_wait is not None:
        conn.execute(f"SET SESSION lock_wait_timeout={int(lock_wait)}")

# ── In-memory caches for expensive read-only aggregations ─────────────────────
# These endpoints are called on every Software page load. The underlying queries
# scan hundreds of thousands of rows; caching for 2 minutes cuts DB load by ~95% at negligible
# staleness cost (inventory changes at most a few times per minute).
_CACHE_TTL = 3600  # 1 hour — surge resilience; stats rarely change dramatically

_stats_cache: dict = {"ts": 0.0, "data": None}
_sources_cache: dict = {"ts": 0.0, "data": None}

router = APIRouter(tags=["software"])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sw_id(machine_id: str, name: str, version: str, source: str) -> str:
    return hashlib.md5(f"{machine_id}|{name}|{version}|{source}".encode()).hexdigest()


def _ld_id(machine_id: str, label: str) -> str:
    return hashlib.md5(f"{machine_id}|{label}".encode()).hexdigest()


# ── Agent: receive inventory upload ──────────────────────────────────────────

# POST /api/inventory was removed (1.4.48 trust hardening): agents upload
# inventory through API Gateway → SQS → the consumer Lambda. This copy was
# unused, SQLite-only (INSERT OR IGNORE) and could wipe any machine's software.


@router.get("/api/software/search", dependencies=[Depends(require_human)])
def search_software(
    q: str = Query("", description="Package/extension name (partial match)"),
    source: str = Query("", description="Filter by source type — single value or comma-separated list"),
    limit: int = Query(200, le=5000),
    offset: int = Query(0),
):
    with db() as conn:
        # Bound this query server-side. Without it a bad plan hangs until the
        # browser gives up, and the held connection counts against the pool.
        _guard(conn, 20000)
        sources = [s.strip() for s in source.split(",") if s.strip()] if source else []

        # Plain ordered scan with a hard SQL LIMIT, then dedupe in Python.
        #
        # An earlier version did the dedup in SQL with
        #   GROUP BY name, machine_id, version + GROUP_CONCAT(DISTINCT ...)
        # which looks cleaner but is pathological here: GROUP_CONCAT(DISTINCT)
        # forces MySQL to build a temporary table for the whole grouped result
        # (hundreds of thousands of groups over even more rows) before it can apply LIMIT, so it can
        # never stop early. On a 1 GiB instance that temp table spills to disk
        # and the query ran past 120s.
        #
        # This form instead seeks straight into idx_sw_status_search
        # (status, name, machine_id, version), walks it in exactly ORDER BY
        # order, and stops after `scan_rows`. Aggregation then happens over that
        # small window in Python, which is microseconds.
        #
        # scan_rows overshoots `limit` because one logical package can occupy
        # several rows — the same name+version found at multiple installed_paths
        # on one machine. 4x covers the observed duplication factor while
        # keeping the scan bounded.
        scan_rows = min((offset + limit) * 3, 4000)

        # Explicit index hint, deliberately.
        #
        # EXPLAIN showed the optimiser choosing idx_sw_status_machine and then
        # doing `using_filesort` over hundreds of thousands of rows to satisfy ORDER BY. It will not
        # pick idx_sw_status_search on its own because `status` is 99.9%
        # 'installed' (hundreds of thousands of rows vs a few hundred), so the leading column looks useless
        # to the cost model — which scores filtering selectivity and not the
        # ordering the index provides. ANALYZE TABLE does not change this.
        # With the hint the same query becomes a seek plus an ordered walk that
        # stops at LIMIT, and the filesort disappears.
        #
        # When a source filter is present, idx_sw_source_machine seeks straight to
        # that source instead, leaving a far smaller set to sort.
        # idx_sw_status_name_full is (status, name(512), machine_id) — name at FULL
        # length, which is the whole point. Indexes using name(191) are prefix
        # indexes, and InnoDB cannot satisfy ORDER BY from a prefix index because a
        # truncated key does not determine full-value order. Hinting any of those
        # still produced `using_filesort` over hundreds of thousands of rows. FORCE, not USE, because
        # USE is only advisory and the optimiser ignored it.
        # Both target indexes carry name at full length, so each gives a seek on
        # its leading column followed by an ordered walk that stops at LIMIT.
        # One query per source, never `source IN (a, b)`.
        #
        # An IN list on the index's leading column produces one range per value.
        # Each range is name-ordered internally, but their union is not, so MySQL
        # falls back to sorting the merged set — for the npm group that meant a
        # filesort over hundreds of thousands of rows and the request never returned. Issuing a
        # separate seek per source keeps every query on the fast path, and the
        # merge/ordering happens in Python over at most len(sources)*scan_rows.
        SELECT = (
            "SELECT s.name, s.version, s.source, s.extension_id, "
            "       s.bundle_identifier, s.installed_path, "
            "       s.machine_id, s.synced_at "
            "FROM software s {hint} WHERE {where} "
            "ORDER BY s.name, s.machine_id LIMIT {n}"
        )
        name_filter = "AND LOWER(s.name) LIKE LOWER(?)" if q else ""
        qparam = [f"%{q.lower()}%"] if q else []

        plans = []
        if sources:
            for src in sources:
                plans.append((
                    _force("idx_sw_source_name_full"),
                    f"s.source = ? {name_filter} AND s.status='installed'",
                    [src] + qparam,
                ))
        else:
            plans.append((
                _force("idx_sw_status_name_full"),
                f"s.status='installed' {name_filter}",
                qparam,
            ))

        rows = []
        for hint, where_sql, prm in plans:
            stmt = SELECT.format(hint=hint, where=where_sql, n=scan_rows)
            try:
                rows.extend(conn.execute(stmt, prm).fetchall())
            except Exception as e:
                # Fall back to the optimiser's own choice only when the hint
                # itself is the problem (index renamed or dropped). Retrying
                # after a statement timeout would just spend the budget twice.
                msg = str(e).lower()
                if "key" in msg and ("exist" in msg or "1176" in msg):
                    rows.extend(conn.execute(
                        SELECT.format(hint="", where=where_sql, n=scan_rows), prm
                    ).fetchall())
                else:
                    raise
        # Restore global ordering across the per-source result sets.
        if len(plans) > 1:
            rows.sort(key=lambda r: (r["name"], r["machine_id"]))

    # Collapse rows sharing (name, version, machine_id) into one entry, merging
    # the sources and install locations that differ between them.
    seen: dict = {}
    for row in rows:
        d = dict(row)
        key = (d["name"], d.get("version") or "", d["machine_id"])
        entry = seen.get(key)
        if entry is None:
            seen[key] = {
                **d,
                "hostname": d["machine_id"],   # resolved client-side from /api/machines
                "username": "",
                "sources": [d["source"]],
                "installed_paths": [d["installed_path"]] if d.get("installed_path") else [],
            }
            continue
        if d["source"] not in entry["sources"]:
            entry["sources"].append(d["source"])
        if d.get("installed_path") and d["installed_path"] not in entry["installed_paths"]:
            entry["installed_paths"].append(d["installed_path"])
        if (d.get("synced_at") or "") > (entry.get("synced_at") or ""):
            entry["synced_at"] = d["synced_at"]

    deduped = list(seen.values())
    return {
        # Count of what this scan window yielded, not a fleet-wide total. A true
        # total would need the full-table aggregate this endpoint deliberately avoids.
        "total": len(deduped),
        "results": deduped[offset: offset + limit],
    }


def _dedup_software(rows: list) -> list:
    """Deduplicate software rows by (name, version).
    Same package installed in multiple locations (e.g. npm node_modules) becomes one
    entry with merged sources list and installed_paths list."""
    grouped: dict = {}
    for row in rows:
        d = dict(row)
        key = (d["name"], d.get("version") or "")
        if key not in grouped:
            grouped[key] = {
                **d,
                "sources": [d["source"]],
                "installed_paths": [d["installed_path"]] if d.get("installed_path") else [],
            }
        else:
            e = grouped[key]
            if d["source"] not in e["sources"]:
                e["sources"].append(d["source"])
            if d.get("installed_path") and d["installed_path"] not in e["installed_paths"]:
                e["installed_paths"].append(d["installed_path"])
            if (d.get("synced_at") or "") > (e.get("synced_at") or ""):
                e["synced_at"] = d["synced_at"]
            if d.get("has_lifecycle_scripts"):
                e["has_lifecycle_scripts"] = True
    return list(grouped.values())


@router.get("/api/software/machines/{machine_id}/summary", dependencies=[Depends(require_human)])
def machine_software_summary(machine_id: str):
    """Per-machine source counts after dedup by (name, version)."""
    with db() as conn:
        rows = conn.execute(
            "SELECT name, version, source FROM software "
            "WHERE machine_id=? AND (status='installed' OR status IS NULL)",
            (machine_id,),
        ).fetchall()
    seen_per_source: dict = {}
    all_keys: set = set()
    for row in rows:
        key = (row["name"], row.get("version") or "")
        src = row["source"]
        seen_per_source.setdefault(src, set()).add(key)
        all_keys.add(key)
    by_source = dict(sorted(
        {src: len(keys) for src, keys in seen_per_source.items()}.items(),
        key=lambda x: -x[1],
    ))
    return {"by_source": by_source, "total": len(all_keys)}


_SUMMARY_BATCH_CAP = 25


@router.post("/api/software/summaries", dependencies=[Depends(require_human)])
def batch_machine_summaries(machine_ids: List[str] = Body(...)):
    """Return software source summaries for one page of machine cards.

    Replaces the N+1 pattern where the Machines view fired one request per card.
    Uses POST + body (not GET query params) so machine IDs stay out of access logs.

    Deliberately NOT `Body(..., max_length=N)`. Pydantic length validation runs
    *before* the handler, so an oversized list became a 422 and the caller got
    nothing at all — the Machines view rendered permanent skeleton placeholders
    for every card. Over-long input is truncated instead: a partial answer
    degrades gracefully where a 422 breaks the whole view.

    The cap matters for more than safety. `machine_id IN (...) GROUP BY` holds a
    cheap index range scan only while the optimizer's row estimate stays small;
    past roughly 30 IDs the cost model crosses over to a full scan of all hundreds of thousands of
    rows and the query goes from ~800ms to over 60s. FORCE INDEX below pins the
    plan, and the cap keeps the request inside the range that was measured.
    """
    # Validate IDs — only accept UUID-like strings, reject anything else
    import re
    _UUID_RE = re.compile(r'^[0-9a-f\-]{36}$')
    seen: set = set()
    safe_ids: list = []
    for mid in machine_ids:
        mid = mid.strip()
        if _UUID_RE.match(mid) and mid not in seen:
            seen.add(mid)
            safe_ids.append(mid)
        if len(safe_ids) >= _SUMMARY_BATCH_CAP:
            break
    if not safe_ids:
        return {}

    with db() as conn:
        # Bound the statement server-side. Without this a bad plan kept running
        # for 60s+ after the client had already given up at its 30s read
        # timeout, burning IOPS on a query whose result nobody would read.
        _guard(conn, 8000)
        placeholders = ",".join(["?"] * len(safe_ids))
        # FORCE INDEX, not USE INDEX — the latter is advisory and gets ignored.
        # idx_sw_machine_status_source covers (machine_id, status, source), which
        # is every column this query touches, so it resolves index-only.
        rows = conn.execute(
            f"SELECT machine_id, source, COUNT(*) AS cnt "
            f"FROM software {_force('idx_sw_machine_status_source')} "
            f"WHERE machine_id IN ({placeholders}) "
            f"AND status='installed' GROUP BY machine_id, source",
            safe_ids,
        ).fetchall()

    result: dict = {}
    for row in rows:
        r = dict(row)
        mid = r["machine_id"]
        if mid not in result:
            result[mid] = {"by_source": {}, "total": 0}
        result[mid]["by_source"][r["source"]] = r["cnt"]
        result[mid]["total"] += r["cnt"]
    return result


@router.get("/api/software/machines/{machine_id}", dependencies=[Depends(require_human)])
def machine_software(
    machine_id: str,
    source: str = Query("", description="Filter by source type"),
    status: str = Query("installed", description="installed or removed"),
):
    with db() as conn:
        clauses = ["machine_id=?"]
        params: list = [machine_id]
        if source:
            clauses.append("source=?")
            params.append(source)
        pkg_status = status if status in ("installed", "removed") else "installed"
        if pkg_status == "installed":
            clauses.append("(status='installed' OR status IS NULL)")
        else:
            clauses.append("status=?")
            params.append(pkg_status)
        where = "WHERE " + " AND ".join(clauses)

        # Select only fields the UI needs — drops id, scan_id, machine_id,
        # removed_at, has_lifecycle_scripts, bundle_identifier (unused in UI).
        # Reduces per-row payload from ~485B to ~140B → 6MB → ~1.3MB response.
        if pkg_status == "removed":
            # Removed packages live in TWO places once archiving is on: recently
            # reaped rows are still in `software` at status='removed', and older
            # ones have been moved to `software_archive` to get them out of the
            # buffer pool. Reading only `software` would make this tab go quietly
            # empty as rows age out — the feature would look broken rather than
            # error, which is worse.
            #
            # UNION ALL, not UNION: the archive move deletes from `software`, so
            # an id cannot be in both, and ALL avoids a needless dedup sort.
            arch_clauses = ["machine_id=?"]
            arch_params: list = [machine_id]
            if source:
                arch_clauses.append("source=?")
                arch_params.append(source)
            arch_where = "WHERE " + " AND ".join(arch_clauses)
            try:
                software = conn.execute(
                    f"SELECT name, version, source, extension_id, installed_path, synced_at "
                    f"  FROM software s {where} "
                    f"UNION ALL "
                    f"SELECT name, version, source, extension_id, installed_path, "
                    f"       removed_at AS synced_at "
                    f"  FROM software_archive a {arch_where} "
                    f"ORDER BY name, version",
                    params + arch_params,
                ).fetchall()
            except Exception:
                # Archive table not present yet (pre-phase-2 databases, and the
                # SQLite dev path). Fall back rather than 500 the page.
                software = conn.execute(
                    f"SELECT name, version, source, extension_id, installed_path, synced_at "
                    f"FROM software s {where} ORDER BY s.name, s.version",
                    params,
                ).fetchall()
        else:
            software = conn.execute(
                f"SELECT name, version, source, extension_id, installed_path, synced_at "
                f"FROM software s {where} ORDER BY s.name, s.version",
                params,
            ).fetchall()

        launchd = conn.execute(
            "SELECT * FROM launchd_items WHERE machine_id=? ORDER BY label",
            (machine_id,),
        ).fetchall()

    deduped = _dedup_software(software)

    by_source: dict = {}
    for item in deduped:
        for src in item["sources"]:
            by_source.setdefault(src, []).append(item)

    return {
        "software": deduped,
        "by_source": by_source,
        "launchd": [dict(r) for r in launchd],
        "total": len(deduped),
    }


@router.get("/api/software/sources", dependencies=[Depends(require_human)])
def list_sources():
    if time.time() - _sources_cache["ts"] < _CACHE_TTL and _sources_cache["data"] is not None:
        return JSONResponse(content=_sources_cache["data"], headers={"Cache-Control": "private, max-age=3600"})
    try:
        with db() as conn:
            _guard(conn, 15000, lock_wait=5)
            # idx_sw_status_source (status, source) covers this fully: the filter
            # and the grouping key are the two index columns, so it never touches
            # row data. Runs at most once an hour behind _sources_cache.
            # Rollup again — and `machines` stops being a hardcoded 0, because
            # COUNT(DISTINCT machine_id) is cheap over ~5k rollup rows where it
            # was not over hundreds of thousands of software rows.
            rows = conn.execute(
                "SELECT source, SUM(cnt) AS total, COUNT(DISTINCT machine_id) AS machines "
                "FROM software_rollup GROUP BY source ORDER BY total DESC"
            ).fetchall()
        result = [{"source": r["source"], "total": int(r["total"] or 0),
                    "machines": int(r["machines"] or 0)} for r in rows]
        _sources_cache["ts"] = time.time()
        _sources_cache["data"] = result
    except Exception:
        if _sources_cache["data"] is not None:
            return JSONResponse(content=_sources_cache["data"], headers={"Cache-Control": "private, max-age=60"})
        result = []
    return JSONResponse(content=result, headers={"Cache-Control": "private, max-age=3600"})



@router.get("/api/software/totals", dependencies=[Depends(require_human)])
def software_totals():
    """Package total and distinct-source count per machine, for the whole fleet.

    The dashboard ranks endpoints by package count, which means sorting all 283
    before slicing to a page — the existing batch endpoint caps at 25 ids and is
    page-scoped, so it cannot answer this without being wrong at the edges.

    Cheap because it reads the rollups, never `software`: one row per machine
    (~255) and one row per machine-source pair (~5k), against hundreds of thousands of source rows.
    """
    try:
        with db() as conn:
            _guard(conn, 10000, lock_wait=5)
            totals = conn.execute(
                "SELECT machine_id, total FROM software_rollup_machine"
            ).fetchall()
            sources = conn.execute(
                "SELECT machine_id, COUNT(*) AS n FROM software_rollup GROUP BY machine_id"
            ).fetchall()
        src_map = {r["machine_id"]: int(r["n"] or 0) for r in sources}
        data = [
            {
                "machine_id": r["machine_id"],
                "total": int(r["total"] or 0),
                "sources": src_map.get(r["machine_id"], 0),
            }
            for r in totals
        ]
        return JSONResponse(content=data, headers={"Cache-Control": "private, max-age=300"})
    except Exception as e:
        logger.warning("software_totals failed: %s", str(e)[:200])
        # Signalling failure rather than serving [] — an empty list would make
        # every endpoint look like it reports no software at all.
        raise HTTPException(status_code=503, detail="Software totals temporarily unavailable")


@router.get("/api/software/top", dependencies=[Depends(require_human)])
def top_software(
    source: str = Query("", description="Source type — single value or comma-separated list"),
    limit: int = Query(25, le=200),
):
    """What the org actually runs, ranked by how many endpoints carry it.

    Every other software endpoint groups by MACHINE or by SOURCE, so the fleet
    could be asked "what is on this laptop" but never "what is everyone
    running". A package on 150 machines and a package on one look identical in
    a flat install list — they are 150 rows and 1 row scattered across the same
    pagination — which is why nothing surfaced to act on.

    Cheap despite the table size, because idx_sw_source_name_full is
    (source, name(512), machine_id): the filter, the grouping key and the
    counted column, in that order. MySQL seeks to the source and walks the
    index in name order, so the GROUP BY streams without a temp table and never
    touches row data. The ORDER BY count sorts the grouped result — hundreds of
    rows, not hundreds of thousands.

    One query per source, never `source IN (a, b)`. An IN list produces one
    range per value; each is name-ordered internally but their union is not, so
    MySQL falls back to sorting the merged set. That is the same trap
    documented at length in search_software above.
    """
    with db() as conn:
        _guard(conn, 20000, lock_wait=5)
        sources = [x.strip() for x in source.split(",") if x.strip()] if source else []

        SELECT = (
            "SELECT s.name AS name, s.source AS source, "
            "       COUNT(DISTINCT s.machine_id) AS machines, "
            "       COUNT(*) AS installs "
            "FROM software s {hint} WHERE {where} "
            "GROUP BY s.name, s.source "
            "ORDER BY machines DESC LIMIT {n}"
        )
        # Overshoot per source so the merged top-N is correct: a package ranked
        # 30th within its own source can still land in the combined top 25.
        per_source = min(max(limit * 4, 100), 400)

        plans = []
        if sources:
            for src in sources:
                plans.append((_force("idx_sw_source_name_full"),
                              "s.source = ? AND s.status='installed'", [src]))
        else:
            plans.append((_force("idx_sw_status_name_full"),
                          "s.status='installed'", []))

        rows = []
        for hint, where_sql, prm in plans:
            stmt = SELECT.format(hint=hint, where=where_sql, n=per_source)
            try:
                rows.extend(conn.execute(stmt, prm).fetchall())
            except Exception as e:
                # Fall back to the optimiser only when the hint itself is the
                # problem. Retrying after a statement timeout spends the budget
                # twice for the same answer.
                msg = str(e).lower()
                if "key" in msg and ("exist" in msg or "1176" in msg):
                    rows.extend(conn.execute(
                        SELECT.format(hint="", where=where_sql, n=per_source), prm).fetchall())
                elif "3024" in msg or "maximum statement execution time" in msg:
                    # Live ranking is a GROUP BY over the source's rows; npm
                    # (hundreds of thousands), apps and the unfiltered table exceed the 20 s
                    # budget (measured 2026-11-30). Say so instead of a bare
                    # 500 — "unknown", never a misleading partial ranking. The
                    # fix is a package-level rollup maintained by the consumer.
                    raise HTTPException(
                        status_code=503,
                        detail="Ranking is not available for this source yet: too many installs to rank live.",
                    )
                else:
                    raise

    # One package can legitimately appear under several sources — a VS Code
    # extension present in both the stable and Insiders profile, say. Merge on
    # name so the ranking counts endpoints, not (name, source) pairs.
    merged: dict = {}
    for r in rows:
        d = dict(r)
        e = merged.get(d["name"])
        if e is None:
            merged[d["name"]] = {
                "name": d["name"],
                "sources": [d["source"]],
                "machines": int(d["machines"] or 0),
                "installs": int(d["installs"] or 0),
            }
        else:
            # machines is a per-source DISTINCT count, so summing overstates
            # when one endpoint carries the package under two sources. Taking
            # the max understates instead. Overstating a spread figure is the
            # worse error here, so it takes the larger single-source count.
            e["machines"] = max(e["machines"], int(d["machines"] or 0))
            e["installs"] += int(d["installs"] or 0)
            if d["source"] not in e["sources"]:
                e["sources"].append(d["source"])

    out = sorted(merged.values(), key=lambda x: (-x["machines"], -x["installs"], x["name"]))
    return JSONResponse(content=out[:limit],
                        headers={"Cache-Control": "private, max-age=300"})


@router.get("/api/software/stats", dependencies=[Depends(require_human)])
def software_stats():
    if time.time() - _stats_cache["ts"] < _CACHE_TTL and _stats_cache["data"] is not None:
        return JSONResponse(content=_stats_cache["data"], headers={"Cache-Control": "private, max-age=3600"})
    try:
        with db() as conn:
            # lock_wait_timeout: fail fast rather than block behind a metadata lock.
            # MAX_EXECUTION_TIME: 15s ceiling. Generous because this runs at most
            # once an hour (see _CACHE_TTL) and populating the cache slowly beats
            # falling through to the zeroed fallback the dashboard would render.
            _guard(conn, 15000, lock_wait=5)
            # information_schema: instant approximate row count from InnoDB stats.
            # Read the pre-aggregated rollup, not the source table.
            #
            # This used to GROUP BY over all hundreds of thousands of software rows with no LIMIT,
            # which only survived behind a 1-hour cache. When the DB crashed on
            # 2026-08-24 the buffer pool was cold, the scan blew through
            # MAX_EXECUTION_TIME, and the except-branch below served zeros — the
            # dashboard reported "0 packages" instead of an error. The rollup is
            # ~5k rows and stays resident, so a cold start no longer breaks it.
            #
            # total_packages was also only an ESTIMATE before: information_schema
            # .TABLE_ROWS is InnoDB's sampled guess, and it was observed
            # reporting two very different counts for the same table within a day.
            # SUM over the rollup is exact.
            # int(), not the raw value: MySQL SUM() returns Decimal, which
            # json cannot serialise. SQLite returns a plain int, so the local
            # dev path cannot surface this — it only fails against MySQL.
            total_packages = int(conn.execute(
                "SELECT COALESCE(SUM(total),0) AS n FROM software_rollup_machine"
            ).fetchone()["n"] or 0)
            # COUNT(*) over a grouped subquery, not COUNT(DISTINCT machine_id).
            # COUNT(DISTINCT) reads every one of the hundreds of thousands of index entries; the
            # GROUP BY form lets InnoDB loose-index-scan idx_sw_status_machine,
            # seeking between the distinct machine_id values instead.
            total_machines = int(conn.execute(
                "SELECT COUNT(*) AS n FROM software_rollup_machine"
            ).fetchone()["n"] or 0)
            by_source = conn.execute(
                "SELECT source, SUM(cnt) AS count FROM software_rollup "
                "GROUP BY source ORDER BY count DESC"
            ).fetchall()
            suspicious_launchd = conn.execute(
                "SELECT COUNT(*) FROM launchd_items WHERE run_at_load=1"
            ).fetchone()[0]
        result = {
            "total_packages": total_packages,
            "machines_with_inventory": total_machines,
            # SUM(cnt) is Decimal — coerce before it reaches the JSON encoder.
            "by_source": [{"source": r["source"], "count": int(r["count"] or 0)}
                          for r in by_source],
            "suspicious_launchd": suspicious_launchd,
        }
        _stats_cache["ts"] = time.time()
        _stats_cache["data"] = result
    except Exception:
        # Queries timed out or DB under load — serve stale cache if available.
        if _stats_cache["data"] is not None:
            return JSONResponse(content=_stats_cache["data"], headers={"Cache-Control": "private, max-age=60"})
        result = {"total_packages": 0, "machines_with_inventory": 0, "by_source": [], "suspicious_launchd": 0}
    return JSONResponse(content=result, headers={"Cache-Control": "private, max-age=3600"})


# ── Home-page software metrics ───────────────────────────────────────────────
#
# Source names are grouped rather than listed individually because the set grows
# with every new editor fork and agent runtime — the inventory deliberately keeps
# catch-all queries alongside declared ones so an unknown tool is recorded rather
# than dropped, and these prefixes have to tolerate that same open-endedness.
_AI_SOURCES = ("mcp_server", "agent_skill")
_AI_EDITOR_PREFIXES = ("cursor_ext", "windsurf_ext", "vscode_ext_cursor", "vscode_ext_windsurf")
_EDITOR_PREFIXES = ("vscode_ext_", "jetbrains_", "cursor_ext", "windsurf_ext")
_BROWSER_PREFIXES = ("chrome_ext_", "firefox_addon", "safari_ext")

_overview_cache: dict = {"ts": 0.0, "data": None}


def _bucket_sql_terms(bucket: str):
    """SQL terms for a bucket: (exact source names, LIKE prefixes, excluded exacts).

    Precedence must mirror _bucket_of exactly. The AI-editor sources
    (cursor_ext, vscode_ext_cursor, ...) match the editor prefixes too, so
    without the exclusion they are counted in BOTH buckets and the four totals
    over-count the fleet — which is how a "partition" quietly stops partitioning.
    """
    if bucket == "ai":
        return list(_AI_SOURCES) + list(_AI_EDITOR_PREFIXES), [], []
    if bucket == "editor":
        # editor minus anything the ai bucket already claimed
        return [], list(_EDITOR_PREFIXES), list(_AI_EDITOR_PREFIXES)
    if bucket == "browser":
        return [], list(_BROWSER_PREFIXES), []
    # everything the special buckets claim, for the "package" complement
    return list(_AI_SOURCES) + list(_AI_EDITOR_PREFIXES), list(_EDITOR_PREFIXES) + list(_BROWSER_PREFIXES), []


def _bucket_of(source: str) -> str:
    if source in _AI_SOURCES or source in _AI_EDITOR_PREFIXES:
        return "ai"
    if source.startswith(_EDITOR_PREFIXES):
        return "editor"
    if source.startswith(_BROWSER_PREFIXES):
        return "browser"
    return "package"


@router.get("/api/software/overview", dependencies=[Depends(require_human)])
def software_overview():
    """Aggregate counts for the dashboard home page.

    Reads the pre-aggregated rollup, never the large software table. The
    rollup is ~5k rows and stays resident; a GROUP BY over the source table
    blew through MAX_EXECUTION_TIME on a cold buffer pool during the 2026-08-24
    incident and the except-branch served zeros, so the dashboard cheerfully
    reported "0 packages" instead of an error.
    """
    if time.time() - _overview_cache["ts"] < _CACHE_TTL and _overview_cache["data"] is not None:
        return JSONResponse(content=_overview_cache["data"], headers={"Cache-Control": "private, max-age=3600"})
    try:
        with db() as conn:
            _guard(conn, 15000, lock_wait=5)
            rows = conn.execute(
                "SELECT source, SUM(cnt) AS count FROM software_rollup GROUP BY source"
            ).fetchall()
            machines = int(conn.execute(
                "SELECT COUNT(*) AS n FROM software_rollup_machine"
            ).fetchone()["n"] or 0)
            total = int(conn.execute(
                "SELECT COALESCE(SUM(total),0) AS n FROM software_rollup_machine"
            ).fetchone()["n"] or 0)

        buckets = {"ai": 0, "editor": 0, "browser": 0, "package": 0}
        for r in rows:
            buckets[_bucket_of(r["source"])] += int(r["count"] or 0)

        data = {
            "total_packages": total,
            "machines_with_inventory": machines,
            "distinct_sources": len(rows),
            "ai_surface": buckets["ai"],
            "editor_extensions": buckets["editor"],
            "browser_extensions": buckets["browser"],
            "by_bucket": buckets,
        }
        _overview_cache.update(ts=time.time(), data=data)
        return JSONResponse(content=data, headers={"Cache-Control": "private, max-age=3600"})
    except Exception as e:
        logger.warning("software_overview failed: %s", str(e)[:200])
        # Signal failure rather than serving zeros. A dashboard showing 0 for a
        # security metric is worse than one showing an error: it reads as "clean".
        raise HTTPException(status_code=503, detail="Software metrics temporarily unavailable")


# ── HELD BACK: /api/software/recent ──────────────────────────────────────────
#
# Removed before the 2026-09-01 deploy. The endpoint orders by
# `software.first_seen`, and that column DOES NOT EXIST in production MySQL: the
# CREATE TABLE has 14 columns without it and no ALTER migration adds one. Every
# call would have failed with error 1054.
#
# It passed locally only because first_seen had been added to the SQLite schema
# to fix a dev/prod divergence — fixed in the direction that made this code look
# correct, rather than checking which side was right.
#
# _ARCHIVE_COLS in the consumer lists first_seen too, so `archive_run` would fail
# the same way today. That is latent only because ARCHIVE_ENABLED=0, and Phase 5
# is due imminently.
#
# Restore this endpoint (see git history)
# once `first_seen` is added deliberately — a migration on a large table,
# run through the guarded _SCHEMA_VERSION path and triggered from the maintenance
# endpoint, never from a Lambda cold start.


@router.get("/api/software/activity", dependencies=[Depends(require_human)])
def software_activity(hours: int = Query(24, ge=1, le=720), limit: int = Query(60, le=300)):
    """What the last inventory scans actually changed, per endpoint.

    Three figures, three different sources — see design-lld.md
    #get-apisoftwareactivity (D-3, D-4) for why:

      touched  sources that re-confirmed their package list inside the
               window, read from software_rollup (keyed machine_id+source,
               ~5k rows). NOT the per-machine rollup table (D-4): the agent
               sends one message per source and that table recomputes
               COUNT(*) across ALL sources on every message, so a single
               source reporting would stamp a fresh updated_at on a total
               spanning 37 sources and report a partial refresh as the
               whole inventory.
      new      rows seen for the FIRST time, from software.first_seen. A
               production database that has not run the v6 migration yet
               lacks the column entirely — probed narrowly below, and this
               figure is null (never 0, never a mix of the two) while it's
               unavailable, per R4.1-R4.3.
      removed  reaped or aged out: status flips to 'removed' and removed_at
               is stamped, so this is unambiguous.

    `new` and `removed` read `software` (hundreds of thousands of rows), never on a synced_at
    range — every agent re-uploads its whole inventory daily and the upsert
    bumps synced_at on insert AND update, so that range matches ~100% of the
    table and a GROUP BY over it is the query that already exceeded
    MAX_EXECUTION_TIME. first_seen/removed_at are the opposite shape: rare,
    write-once-ish events, so idx_sw_first_seen / idx_sw_removed_at are
    genuinely selective.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    with db() as conn:
        _guard(conn, 15000, lock_wait=5)

        touched = conn.execute(
            """SELECT machine_id, SUM(cnt) AS n, MAX(updated_at) AS last_write
                 FROM software_rollup
                WHERE updated_at >= ?
                GROUP BY machine_id""",
            (cutoff,),
        ).fetchall()

        # No FORCE INDEX here, deliberately. The usual reason hints are
        # load-bearing on this table is that status is 99.9% 'installed', so
        # the optimiser sees no selectivity — but this query seeks the RARE
        # value. idx_sw_status_machine (status, machine_id) seeks status
        # ='removed' and then walks machine_id in index order, so the GROUP BY
        # needs no filesort and the hint adds nothing. Forcing
        # idx_sw_removed_at instead would make this query hard-fail with "Key
        # doesn't exist" on any database that has not run the maintenance
        # index step — taking the whole panel down with it, including the two
        # figures that do not need that index (R4.4).
        removed = conn.execute(
            """SELECT machine_id, COUNT(*) AS n
                 FROM software
                WHERE removed_at >= ? AND status = 'removed'
                GROUP BY machine_id""",
            (cutoff,),
        ).fetchall()

        # first_seen may not exist on this database yet (see docstring).
        # Narrow except around this ONE query, never the whole handler, so a
        # missing column degrades `new` to null instead of 500ing the panel.
        new_rows = []
        first_seen_available = True
        try:
            new_rows = conn.execute(
                f"""SELECT machine_id, COUNT(*) AS n
                      FROM software {_force('idx_sw_first_seen')}
                     WHERE first_seen >= ? AND status = 'installed'
                     GROUP BY machine_id""",
                (cutoff,),
            ).fetchall()
        except Exception:
            first_seen_available = False

        machines = {m["id"]: m for m in conn.execute(
            "SELECT id, hostname, agent_version FROM machines"
        ).fetchall()}

    # touched/removed are always exact counts (R4.4); only `new` can be
    # unavailable, and only as a whole-column null (R4.1-R4.3).
    touched_map = {r["machine_id"]: (int(r["n"] or 0), r["last_write"]) for r in touched}
    removed_map = {r["machine_id"]: int(r["n"] or 0) for r in removed}
    new_map = {r["machine_id"]: int(r["n"] or 0) for r in new_rows}

    # Union of every source: a machine that only removed rows (no rollup row
    # in range) still wrote inventory and must still appear (R3.1).
    mids = set(touched_map) | set(removed_map) | set(new_map)

    out = []
    for mid in mids:
        m = machines.get(mid)
        touched_n, last_write = touched_map.get(mid, (0, None))
        out.append({
            "machine_id": mid,
            "hostname": (m["hostname"] if m else None) or mid[:8],
            "agent_version": m["agent_version"] if m else None,
            "touched": touched_n,
            "new": new_map.get(mid, 0) if first_seen_available else None,
            "removed": removed_map.get(mid, 0),
            "last_write": last_write,
        })

    out.sort(key=lambda x: -(x["touched"] + x["removed"]))
    return {
        "window_hours": hours,
        "first_seen_available": first_seen_available,
        "totals": {
            "machines": len(mids),
            "touched": sum(v[0] for v in touched_map.values()),
            "new": sum(new_map.values()) if first_seen_available else None,
            "removed": sum(removed_map.values()),
        },
        "machines": out[:limit],
    }
