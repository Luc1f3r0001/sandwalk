"""
Sandwalk findings consumer Lambda.
Triggered by SQS (batch 10). Writes findings to sandwalk-db MySQL.
Credentials from AWS Secrets Manager (auto-rotated RDS secret).
"""
import json
import time
import os
import re
import uuid
import secrets
import hashlib
import unicodedata
import logging
import datetime as _dt
from decimal import Decimal as _Decimal
import boto3
import pymysql
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# validate-or-remove policy: only confirmed-active secrets are stored. SSH/TLS
# private keys have no network validator, so the owner's own ~/.ssh keys are the
# sole exception (kept; everything else outside ~/.ssh is noise).
_SSH_OWN_RE = re.compile(r'(/Users/[^/]+|/home/[^/]+|/var/root|/root)/\.ssh/')


def _mask(v):
    """Redact a secret to a prefix + last-4 hint so the DB never stores plaintext
    while the provider stays recognizable: 'sk-ant-api03-...ABCD' -> 'sk-ant-…ABCD'.
    Idempotent-safe. Must match the agent's maskValue() and scans.py _mask()."""
    if not v:
        return v
    v = str(v)
    if "…" in v:            # already a masked hint (from a redacting agent) → keep as-is
        return v
    if len(v) <= 4:
        return "…"
    if len(v) < 14:
        return "…" + v[-4:]
    return v[:7] + "…" + v[-4:]


def _policy_keep(f: dict) -> bool:
    if f.get("verified_active") not in (1, True):
        return False
    if f.get("pattern_id") == "ssh_private_key":
        return bool(_SSH_OWN_RE.search(f.get("file_path", "")))
    return True

DB_HOST   = os.environ.get("DB_HOST", "shared-db.abcdefghijkl.us-east-1.rds.amazonaws.com")
DB_PORT   = int(os.environ.get("DB_PORT", "3306"))
DB_NAME   = os.environ.get("DB_NAME", "sandwalk")
SECRET_ARN = os.environ.get("DB_SECRET_ARN", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

_db_conn = None

# Cold-start guard for schema migrations. _ensure_tables() acquires DDL metadata
# locks on every table — running it on every SQS batch (the old behaviour) with
# 20 concurrent Lambdas serializes all DML writes. Run once per container instead.
_tables_verified = False

def _connect():
    """Open a connection, reading credentials live.

    There is deliberately no credential cache. There used to be one, and
    CloudTrail showed it caching nothing: lambda_handler cleared it at the end of
    every SQS invocation, so Secrets Manager was already being called ~1,280
    times an hour against ~877 invocations. The global therefore held a stale
    value in exactly one circumstance — when an exception skipped that
    clearing — which is how a routine rotation on 2026-08-31 poisoned warm
    containers for 62 minutes and put 147 messages in the DLQ.

    Removing it changes no cost (the calls were already being made) and deletes
    the only state that could go stale.
    """
    sm = boto3.client("secretsmanager", region_name=AWS_REGION)
    secret = json.loads(sm.get_secret_value(SecretId=SECRET_ARN)["SecretString"])
    user, password = secret["username"], secret["password"]
    # Try to create the DB if it doesn't exist (non-fatal — user may lack CREATE privilege)
    try:
        tmp = pymysql.connect(host=DB_HOST, port=DB_PORT, user=user,
                              password=password, autocommit=True, charset="utf8mb4")
        with tmp.cursor() as cur:
            cur.execute("CREATE DATABASE IF NOT EXISTS `sandwalk` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
        tmp.close()
    except Exception:
        pass  # DB already exists or user lacks CREATE privilege — connect directly
    return pymysql.connect(
        host=DB_HOST, port=DB_PORT, user=user,
        password=password, database=DB_NAME,
        autocommit=True, charset="utf8mb4",
        # Explicit collation matching MySQL 8.0 default. Without this, pymysql
        # sends string literals as utf8mb4_0900_ai_ci while tables created with
        # COLLATE=utf8mb4_unicode_ci cause error 1267 on any parameterized WHERE.
        init_command="SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci",
        cursorclass=pymysql.cursors.DictCursor,
    )


def _get_conn():
    global _db_conn
    try:
        if _db_conn:
            _db_conn.ping(reconnect=True)
            return _db_conn
    except Exception:
        _db_conn = None

    try:
        _db_conn = _connect()
    except pymysql.err.OperationalError as e:
        # 1045 = access denied. Credentials were read moments ago, so this means
        # a rotation landed between that read and this connect. One retry picks
        # up the new password. Anything else is a real failure and must not be
        # disguised as a credential problem.
        if not (e.args and e.args[0] == 1045):
            raise
        logger.warning("DB access denied — retrying once after probable rotation")
        _db_conn = _connect()
    return _db_conn


# Bump when a new migration is added to _ensure_tables(). A cold start whose
# recorded version already matches skips the entire migration block.
#
# This gate is not an optimisation, it is a correctness fix. Statements like
#   ALTER TABLE software CONVERT TO CHARACTER SET utf8mb4 ...
#   ALTER TABLE findings MODIFY COLUMN file_paths MEDIUMTEXT
# are NOT no-ops when the schema already matches — MySQL rebuilds the whole
# table regardless. _ensure_tables() runs on every cold start, so on 2026-08-20
# each new container kicked off a full rebuild of a large table. Under load
# that produced 15+ concurrent ALTERs all queued on 'Waiting for table metadata
# lock', which blocked every read and write on the database. Flushing Lambda
# containers to recover made it worse, because each flush caused more cold
# starts. Never let unguarded table-rebuilding DDL run on a hot path.
_SCHEMA_VERSION = 6


def _schema_is_current(cur) -> bool:
    """True when recorded schema version matches, so migrations can be skipped."""
    try:
        cur.execute(
            "CREATE TABLE IF NOT EXISTS settings ("
            "  key_name VARCHAR(255) PRIMARY KEY,"
            "  value TEXT NOT NULL,"
            "  updated_at DATETIME NOT NULL"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci"
        )
        cur.execute("SELECT value FROM settings WHERE key_name='schema_version'")
        row = cur.fetchone()
        if not row:
            return False
        val = row["value"] if isinstance(row, dict) else row[0]
        return int(str(val).strip()) >= _SCHEMA_VERSION
    except Exception:
        return False


def _mark_schema_current(cur) -> None:
    try:
        cur.execute(
            "INSERT INTO settings (key_name, value, updated_at) "
            "VALUES ('schema_version', %s, UTC_TIMESTAMP()) "
            "ON DUPLICATE KEY UPDATE value=VALUES(value), updated_at=VALUES(updated_at)",
            (str(_SCHEMA_VERSION),),
        )
    except Exception:
        pass


_TARGET_COLLATION = "utf8mb4_0900_ai_ci"


def _convert_collations_if_needed(cur) -> None:
    """Convert only the tables whose collation actually differs from target.

    CONVERT TO CHARACTER SET rebuilds a table even when the charset already
    matches, so it must be guarded by an information_schema check rather than
    fired blindly.
    """
    try:
        cur.execute(
            "SELECT TABLE_NAME, TABLE_COLLATION FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_COLLATION IS NOT NULL "
            "AND TABLE_COLLATION <> %s",
            (_TARGET_COLLATION,),
        )
        stale = [
            (r["TABLE_NAME"] if isinstance(r, dict) else r[0])
            for r in cur.fetchall()
        ]
    except Exception:
        return
    for tbl in stale:
        if not re.fullmatch(r"[A-Za-z0-9_]+", tbl or ""):
            continue
        try:
            cur.execute(
                f"ALTER TABLE `{tbl}` CONVERT TO CHARACTER SET utf8mb4 "
                f"COLLATE {_TARGET_COLLATION}"
            )
            logger.info("collation converted: %s", tbl)
        except Exception as e:
            logger.warning("collation convert failed for %s: %s", tbl, str(e)[:120])


def _ensure_tables(conn):
    with conn.cursor() as cur:
        if _schema_is_current(cur):
            return
        cur.execute("""
            CREATE TABLE IF NOT EXISTS machines (
                id           VARCHAR(36) PRIMARY KEY,
                hostname     VARCHAR(255) NOT NULL,
                username     VARCHAR(255) NOT NULL,
                os           VARCHAR(100),
                os_version   VARCHAR(100),
                agent_version VARCHAR(20),
                fda_granted  TINYINT(1),
                fda_detail   VARCHAR(255),
                first_seen   DATETIME NOT NULL,
                last_seen    DATETIME NOT NULL
            )
        """)
        # Migrations for existing DBs (CREATE IF NOT EXISTS won't add columns).
        for ddl in (
            "ALTER TABLE machines ADD COLUMN fda_granted TINYINT(1)",
            # Per-binary PPPC grants, e.g. {"sandwalk":true,"kingfisher":true,"osqueryi":false}.
            # fda_granted is the AND of these; this says WHICH one is missing, so
            # a false is actionable instead of just alarming.
            "ALTER TABLE machines ADD COLUMN fda_detail VARCHAR(255)",
            "ALTER TABLE machines ADD COLUMN agent_status VARCHAR(20) NOT NULL DEFAULT 'active'",
            # value_hash was VARCHAR(64) but sha256:<64-hex>=71 chars — MySQL silently
            # truncated it, making DROP_HASH UPDATEs match 0 rows every time.
            # Agent now omits the 'sha256:' prefix (pure 64-hex). Expand the column
            # and purge the old truncated 64-char rows (sha256: prefix + 57 hex chars).
            "ALTER TABLE findings MODIFY COLUMN value_hash VARCHAR(128) NOT NULL",
            # file_paths TEXT (64KB) truncates silently on machines with many git commits,
            # making JSON_MERGE_PRESERVE throw error 3141 and silently drop the finding.
            "ALTER TABLE findings MODIFY COLUMN file_paths MEDIUMTEXT",
            # Repair rows where file_paths was truncated at the old TEXT 64KB limit.
            # Truncated JSON is invalid and causes json_merge_preserve to throw error 3141,
            # silently dropping the finding on every subsequent upsert. Setting to NULL
            # causes COALESCE(file_paths,'[]') to start fresh with a clean empty array.
            "UPDATE findings SET file_paths = NULL WHERE file_paths IS NOT NULL AND LENGTH(file_paths) >= 65535",
            "DELETE FROM findings WHERE value_hash LIKE 'sha256:%' AND LENGTH(value_hash) = 64",
            # Also widen the UNIQUE KEY index (needs to be recreated after column change).
            # MySQL auto-handles this; no explicit step needed.
            # Fix zero/corrupt commit_date rows from old agent versions.
            "UPDATE findings SET commit_date=NULL WHERE YEAR(commit_date)=0",
        ):
            try:
                cur.execute(ddl)
            except Exception:
                pass  # already done or no rows to fix
        # ── software_archive ────────────────────────────────────────────────
        #
        # Cold storage for rows the reap marked removed. Reaping itself only flips
        # a status column: the row and all of software's secondary indexes stay
        # resident, so it frees NO memory. Moving rows here is what actually
        # shrinks the working set — and unlike a hard DELETE it keeps the history,
        # which a security tool needs ("this machine had the compromised package
        # until last Tuesday" is a real answer to a real question).
        #
        # Deliberately TWO indexes, not the seven on `software`. This table is
        # meant to stay cold and out of the buffer pool; every index added here
        # gives back part of what the move recovered.
        #   idx_arch_name    -> Impact Analysis lookups by package name
        #   idx_arch_machine -> the per-machine Installed/Removed toggle
        cur.execute("""
            CREATE TABLE IF NOT EXISTS software_archive (
                id                VARCHAR(32) PRIMARY KEY,
                machine_id        VARCHAR(36)  NOT NULL,
                name              VARCHAR(512) NOT NULL,
                version           VARCHAR(128),
                source            VARCHAR(64)  NOT NULL,
                bundle_identifier VARCHAR(255),
                extension_id      VARCHAR(255),
                installed_path    TEXT,
                first_seen        DATETIME,
                last_seen         DATETIME,
                removed_at        DATETIME     NOT NULL,
                archived_at       DATETIME     NOT NULL,
                INDEX idx_arch_name    (name(191)),
                INDEX idx_arch_machine (machine_id, source)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id               VARCHAR(36) PRIMARY KEY,
                machine_id       VARCHAR(36) NOT NULL,
                pattern_id       VARCHAR(100) NOT NULL,
                pattern_name     VARCHAR(200) NOT NULL,
                severity         VARCHAR(20) NOT NULL,
                category         VARCHAR(50) NOT NULL,
                source_type      VARCHAR(20) NOT NULL DEFAULT 'machine',
                file_path        TEXT NOT NULL,
                file_paths       JSON,
                line_number      INT,
                value_hash       VARCHAR(64) NOT NULL,
                value_preview    TEXT NOT NULL,
                context_line     TEXT,
                verified_active  TINYINT(1),
                ssh_has_passphrase TINYINT(1),
                commit_hash      VARCHAR(64),
                commit_author    VARCHAR(255),
                commit_date      DATETIME,
                first_seen       DATETIME NOT NULL,
                last_seen        DATETIME NOT NULL,
                status           VARCHAR(30) NOT NULL DEFAULT 'open',
                remediated_at    DATETIME,
                notes            TEXT,
                INDEX idx_machine (machine_id),
                INDEX idx_status (status),
                INDEX idx_severity (severity),
                INDEX idx_value_hash (value_hash),
                UNIQUE KEY uq_finding (machine_id, value_hash, pattern_id, source_type)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS rescan_requests (
                id           VARCHAR(36) PRIMARY KEY,
                machine_id   VARCHAR(36) NOT NULL,
                requested_at DATETIME NOT NULL,
                scope        VARCHAR(50) NOT NULL DEFAULT 'standard',
                status       VARCHAR(30) NOT NULL DEFAULT 'pending',
                fulfilled_at DATETIME
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS software (
                id                VARCHAR(32) PRIMARY KEY,
                machine_id        VARCHAR(36) NOT NULL,
                name              VARCHAR(512) NOT NULL,
                version           VARCHAR(255) NOT NULL DEFAULT '',
                source            VARCHAR(64) NOT NULL,
                bundle_identifier VARCHAR(255),
                extension_id      VARCHAR(255),
                installed_path    TEXT,
                has_lifecycle_scripts TINYINT(1) NOT NULL DEFAULT 0,
                status            VARCHAR(20) NOT NULL DEFAULT 'installed',
                scan_id           VARCHAR(36),
                last_seen         DATETIME NOT NULL,
                removed_at        DATETIME,
                synced_at         DATETIME NOT NULL,
                -- first_seen is written once, on INSERT, and NEVER updated
                -- (see the upsert below — it is deliberately absent from the
                -- ON DUPLICATE KEY UPDATE clause). NULL means "row predates
                -- this column" and must never be counted as newly seen (R5.3).
                first_seen        DATETIME NULL,
                -- Index set is deliberately minimal. Each additional index is
                -- written on EVERY upsert, and inventory upserts hundreds of
                -- thousands of rows per fleet scan. Single-column indexes on
                -- machine_id / name / source / status are omitted because each
                -- is a leftmost prefix of one of the composites below and adds
                -- write amplification for zero read benefit.
                INDEX idx_sw_name_ver       (machine_id, name(191), version(64)),
                INDEX idx_sw_source_machine (source, machine_id),
                INDEX idx_sw_status_machine (status, machine_id),
                INDEX idx_sw_status_source  (status, source),
                -- Serves /api/software/search. server/routers/software.py pins
                -- this by name in a USE INDEX hint, so renaming or removing it
                -- degrades that endpoint to a large filesort.
                INDEX idx_sw_status_name_full  (status, name(512), machine_id),
                INDEX idx_sw_source_name_full  (source, name(512), machine_id),
                INDEX idx_sw_machine_status_source (machine_id, status, source)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
        """)
        # Migrations for existing software table
        for ddl in (
            # Collation normalisation to utf8mb4_0900_ai_ci lives in
            # _convert_collations_if_needed(), which checks information_schema
            # first. CONVERT TO CHARACTER SET rebuilds the table unconditionally,
            # so it must never sit in this unguarded list.
            "ALTER TABLE software ADD COLUMN has_lifecycle_scripts TINYINT(1) NOT NULL DEFAULT 0",
            "ALTER TABLE software ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'installed'",
            "ALTER TABLE software ADD COLUMN scan_id VARCHAR(36)",
            "ALTER TABLE software ADD COLUMN last_seen DATETIME NOT NULL DEFAULT NOW()",
            "ALTER TABLE software ADD COLUMN removed_at DATETIME",
            # ALGORITHM=INSTANT stated explicitly rather than left to MySQL's
            # default choice: ADD COLUMN ... NULL at the end of the table
            # qualifies for INSTANT (metadata-only, no rebuild of hundreds of thousands of rows),
            # but if some future table state makes INSTANT impossible this
            # must fail loudly, not silently fall back to a rebuilding
            # algorithm under live traffic.
            "ALTER TABLE software ADD COLUMN first_seen DATETIME NULL, ALGORITHM=INSTANT",
            # idx_sw_status (status) is NOT recreated here — it is a leftmost
            # prefix of idx_sw_status_machine and idx_sw_status_source, so it is
            # pure write overhead. Re-adding it would also undo the index cleanup
            # performed via the maintenance endpoint on every cold start.
            # idx_sw_scan is deliberately NOT (re)created. scan_id changes on
            # EVERY write, so holding it in a secondary index turns each row upsert
            # into an index-entry delete plus an insert — pure write amplification
            # against the same EBS throughput budget that was exhausted during the
            # 2026-08-24 incident. It is also obsolete: the key-list protocol
            # reconciles by set difference and never reads scan_id.
            #
            # It previously existed BOTH here and inline in CREATE TABLE, so bumping
            # _SCHEMA_VERSION re-ran this block and silently undid the drop — which
            # is exactly what happened on 2026-08-25 when the version went 3 -> 4 to
            # add fda_detail. Removed from both so a future bump cannot resurrect it.
            # NOTE: composite indexes (idx_sw_search, idx_sw_status_machine,
            # idx_sw_status_source) are intentionally NOT added here via Lambda.
            # ALTER TABLE on a hundreds of thousands of row table from Lambda causes "Too many connections"
            # (error 1040) during inventory surges because each cold start retries the
            # DDL, holding a DB connection for minutes, pushing past max_connections=60.
            # These indexes must be added manually during off-hours via direct DB access
            # or via an RDS snapshot restore + parameter change. See CHANGELOG for details.
            # rescan_requests: without this index every agent poll (every 5 min) is a
            # full table scan. The table also grows forever — prune old closed rows.
            "ALTER TABLE rescan_requests ADD INDEX idx_rr_machine_status (machine_id, status)",
            # idx_rr_machine_status is (machine_id, status) and cannot serve a
            # fleet-wide query that names no machine (e.g. "pending rescans in
            # the last N days"). This table is small and pruned every 30 days
            # (see below), unlike `software`, so — matching the precedent right
            # above — its index is added inline here rather than via the
            # maintenance endpoint.
            "ALTER TABLE rescan_requests ADD INDEX idx_rr_status_requested (status, requested_at)",
        ):
            try:
                cur.execute(ddl)
            except Exception:
                pass
        # Prune fulfilled/cancelled rescan requests older than 30 days.
        # The table is never cleaned up otherwise — full scans get slower over time.
        try:
            cur.execute(
                "DELETE FROM rescan_requests "
                "WHERE status IN ('fulfilled','cancelled') "
                "AND fulfilled_at IS NOT NULL "
                "AND fulfilled_at < NOW() - INTERVAL 30 DAY"
            )
        except Exception:
            pass
        # One-time dedup cleanup: remove machine findings that have a git counterpart.
        # Git findings supersede machine findings for the same credential — the git
        # finding can't be falsely closed by a file deletion, so it's the correct
        # surviving signal. This runs on cold start; the idempotent DELETE is cheap
        # once duplicates are gone (zero rows matched).
        try:
            cur.execute("""
                DELETE f_machine FROM findings f_machine
                INNER JOIN findings f_git
                    ON  f_git.machine_id  = f_machine.machine_id
                    AND f_git.value_hash  = f_machine.value_hash
                    AND f_git.pattern_id  = f_machine.pattern_id
                    AND f_git.source_type = 'git'
                    AND f_git.status IN ('open','removed_active')
                WHERE f_machine.source_type = 'machine'
            """)
        except Exception:
            pass
        cur.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key_name   VARCHAR(255) PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at DATETIME NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS launchd_items (
                id          VARCHAR(32) PRIMARY KEY,
                machine_id  VARCHAR(36) NOT NULL,
                label       VARCHAR(512) NOT NULL,
                program     TEXT,
                run_at_load TINYINT(1) NOT NULL DEFAULT 0,
                keep_alive  TINYINT(1) NOT NULL DEFAULT 0,
                username    VARCHAR(255),
                path        TEXT,
                synced_at   DATETIME NOT NULL,
                INDEX idx_launchd_machine (machine_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """)

        # Guarded collation normalisation — only touches tables that differ.
        _convert_collations_if_needed(cur)

        # Record completion so subsequent cold starts skip this entire block.
        _mark_schema_current(cur)
        logger.info("schema migrations applied, version=%s", _SCHEMA_VERSION)


# ── Key-list reap gating ─────────────────────────────────────────────────────
#
# Reaping is enabled ONLY for agents at or above REAP_MIN_AGENT_VERSION. Every
# older agent keeps today's behaviour exactly: its key list is still used to
# insert and resurrect, but nothing is ever marked removed.
#
# This bounds the blast radius to the machines running the new build. It is
# strictly better than a global dry-run flag: the beta cohort does REAL reaping
# (so the results are real), while the other hundreds of machines cannot be affected
# by a bug in the new grouping logic no matter what they send.
REAP_MIN_AGENT_VERSION = os.environ.get("REAP_MIN_AGENT_VERSION", "1.4.37")
REAP_MAX_FRACTION      = float(os.environ.get("REAP_MAX_FRACTION", "0.30"))
REAP_MIN_ABSOLUTE      = int(os.environ.get("REAP_MIN_ABSOLUTE", "50"))


def _vtuple(v: str):
    """('1.4.37' -> (1,4,37)). Unparseable -> (0,0,0) so it never gates on."""
    parts = []
    for p in (v or "").strip().split(".")[:4]:
        num = ""
        for ch in p:
            if ch.isdigit():
                num += ch
            else:
                break
        parts.append(int(num) if num else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _reap_allowed(agent_version: str) -> bool:
    if not REAP_MIN_AGENT_VERSION:
        return True
    return _vtuple(agent_version) >= _vtuple(REAP_MIN_AGENT_VERSION)


def _display_name(raw, bundle_identifier, installed_path):
    """The name to STORE for a software row — never the one to hash.

    Some bundles name themselves with invisible characters only: Apple's
    MediaRemoteUI.app and MediaRemoteUIService.app report CFBundleDisplayName as a
    single U+200E (left-to-right mark) on every Mac. str.strip() keeps it — it
    is a format character, not whitespace — so it was stored and rendered as a
    blank cell that sorts above every real package.

    sw_id must still be built from the RAW name: the agent computes the same
    hash for its key list, and a server-side rename would make every such row
    look absent from that list (keylist DIVERGENCE refuses the reap; a later
    run would reap the row). Only the stored, displayed column changes.
    """
    visible = "".join(c for c in raw if unicodedata.category(c) not in ("Cf", "Cc")).strip()
    if visible:
        return raw
    bid = (bundle_identifier or "").strip()
    if bid:
        return bid
    path = (installed_path or "").strip().rstrip("/")
    if path:
        return path.rsplit("/", 1)[-1]
    return "(unnamed)"


def _handle_inventory(body: dict, conn, now: str) -> dict:
    machine = body.get("machine") or {}
    machine_id = machine.get("machine_id", "")
    if not machine_id:
        return _http_resp(400, {"error": "machine_id required"})

    software = body.get("software") or []
    launchd  = body.get("launchd") or []

    flush = body.get("flush", False)
    scan_id = body.get("scan_id")  # present on full/baseline scans for reconciliation

    # ── Protocol v2: key-list reconcile (1.4.35+) ────────────────────────────
    #
    # Deliberately additive. Agents on 1.4.32/1.4.34 send the whole inventory
    # and rely on the scan_id sweep to reap what is missing; that path is
    # untouched below. A 1.4.35 agent instead sends:
    #
    #   keys          — every sw_id it currently sees for ONE source
    #   software      — full rows ONLY for what is new or changed
    #   key_source    — which source the key list covers
    #
    # The server then reaps by set difference instead of by scan_id, so an
    # unchanged package produces no write at all — no row rewrite, no index
    # entry churn. Both protocols can run against the same fleet at the same
    # time, which is what makes a beta rollout possible.
    keys = body.get("keys")
    key_source = (body.get("key_source") or "").strip()
    use_keylist = keys is not None and bool(key_source)

    with conn.cursor() as cur:
        if flush and not scan_id:
            # Legacy flush (no scan_id) — old behaviour, full delete then insert.
            cur.execute("DELETE FROM software WHERE machine_id=%s", (machine_id,))
        for item in software:
            name    = (item.get("name") or "").strip()
            version = (item.get("version") or "").strip()
            source  = (item.get("source") or "").strip()
            if not name or not source:
                continue
            # Include installed_path in the dedup key so the same package installed
            # in different locations (e.g. typescript in 3 project node_modules dirs)
            # gets a separate row per location instead of being collapsed to one.
            installed_path_key = (item.get("installed_path") or "").strip()
            sw_id = hashlib.md5(f"{machine_id}|{name}|{version}|{source}|{installed_path_key}".encode()).hexdigest()
            has_lifecycle = 1 if item.get("has_lifecycle_scripts") else 0
            try:
                cur.execute("""
                    INSERT INTO software
                    (id, machine_id, name, version, source, bundle_identifier,
                     extension_id, installed_path, has_lifecycle_scripts,
                     status, scan_id, last_seen, synced_at, first_seen)
                    -- first_seen is set ONLY here, in the
                    -- INSERT list. It is intentionally left out of every UPDATE
                    -- branch below (a re-confirm of an existing row) so it stays
                    -- write-once by construction (R5.2), not by a guard someone
                    -- could later delete. Do not add an assignment for it below.
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'installed',%s,%s,%s,%s)
                    ON DUPLICATE KEY UPDATE
                        version=VALUES(version),
                        extension_id=VALUES(extension_id),
                        has_lifecycle_scripts=VALUES(has_lifecycle_scripts),
                        status='installed',
                        removed_at=NULL,
                        scan_id=VALUES(scan_id),
                        last_seen=VALUES(last_seen),
                        synced_at=VALUES(synced_at)
                """, (sw_id, machine_id,
                      _display_name(name, item.get("bundle_identifier"), item.get("installed_path")),
                      version, source,
                      item.get("bundle_identifier") or None,
                      item.get("extension_id") or None,
                      item.get("installed_path") or None,
                      has_lifecycle,
                      scan_id or None,
                      now, now, now))
            except Exception:
                pass

        for item in launchd:
            label = (item.get("label") or "").strip()
            if not label:
                continue
            ld_id = hashlib.md5(f"{machine_id}|{label}".encode()).hexdigest()
            try:
                cur.execute("""
                    INSERT IGNORE INTO launchd_items
                    (id, machine_id, label, program, run_at_load, keep_alive,
                     username, path, synced_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """, (ld_id, machine_id, label,
                      item.get("program") or None,
                      1 if item.get("run_at_load") else 0,
                      1 if item.get("keep_alive") else 0,
                      item.get("username") or None,
                      item.get("path") or None,
                      now))
            except Exception:
                pass

        if use_keylist:
            agent_version = (machine.get("agent_version") or "").strip()
            reaped = _keylist_reconcile(cur, machine_id, key_source, keys, now,
                                        software=software, agent_version=agent_version)
            logger.info(
                "keylist reconcile: machine=%s source=%s agent=%s keys=%d changed=%d reaped=%d gated=%s",
                machine_id, key_source, agent_version or "?", len(keys), len(software),
                reaped, "no" if _reap_allowed(agent_version) else "yes",
            )
            # Scoped: this message only ever changed rows for `key_source`, so
            # rebuilding all 37 of the machine's sources was redundant work that
            # also put every concurrent source-message in contention.
            _refresh_rollup(cur, machine_id, key_source)
            return _http_resp(200, {"ok": True, "protocol": "keylist",
                                    "software": len(software), "keys": len(keys),
                                    "reaped": reaped,
                                    "reap_enabled": _reap_allowed(agent_version)})

    return _http_resp(200, {"ok": True, "software": len(software), "launchd": len(launchd)})


# Rows must sit in `software` at status='removed' for this long before they are
# eligible to move to the archive. Resurrection is common in the first day or two
# after a transient collector failure, and an in-table UPDATE is far cheaper than
# a cross-table move you would immediately undo. Settle first, then archive.
ARCHIVE_AFTER_DAYS = int(os.environ.get("ARCHIVE_AFTER_DAYS", "7"))
ARCHIVE_ENABLED    = os.environ.get("ARCHIVE_ENABLED", "0") == "1"

_ARCHIVE_COLS = ("id, machine_id, name, version, source, bundle_identifier, "
                 "extension_id, installed_path, first_seen, last_seen, removed_at")


def _archive_batch(conn, limit: int = 2000) -> dict:
    """Move one batch of long-removed rows from `software` to `software_archive`.

    INSERT ... SELECT then DELETE, in ONE transaction. Both statements are keyed
    on the same explicit id list rather than re-evaluating the age predicate, so
    the DELETE cannot remove a row the INSERT did not copy — the failure mode that
    would silently destroy data. ON DUPLICATE KEY UPDATE makes a retry idempotent
    after a partial commit.
    """
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM software "
            " WHERE status='removed' AND removed_at IS NOT NULL "
            "   AND removed_at < (UTC_TIMESTAMP() - INTERVAL %s DAY) "
            " LIMIT %s",
            (ARCHIVE_AFTER_DAYS, limit),
        )
        ids = [r["id"] for r in cur.fetchall()]
    if not ids:
        return {"scanned": 0, "archived": 0, "deleted": 0}

    ph = ",".join(["%s"] * len(ids))
    try:
        conn.begin()
        with conn.cursor() as cur:
            cur.execute(
                f"INSERT INTO software_archive "
                f"  ({_ARCHIVE_COLS}, archived_at) "
                f"SELECT {_ARCHIVE_COLS}, UTC_TIMESTAMP() FROM software "
                f" WHERE id IN ({ph}) "
                f"ON DUPLICATE KEY UPDATE "
                f"  removed_at=VALUES(removed_at), last_seen=VALUES(last_seen)",
                ids,
            )
            inserted = cur.rowcount or 0
            cur.execute(f"DELETE FROM software WHERE id IN ({ph})", ids)
            deleted = cur.rowcount or 0
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    logger.info("archive: scanned=%d archived=%d deleted=%d (older than %dd)",
                len(ids), inserted, deleted, ARCHIVE_AFTER_DAYS)
    return {"scanned": len(ids), "archived": inserted, "deleted": deleted}


def _restore_from_archive(cur, machine_id: str, source: str, ids: list, now: str) -> int:
    """Move rows the agent still reports back out of the archive.

    Counterpart to the in-table resurrect. Without it, archiving turns a wrongly
    reaped row into permanent loss: the agent's on-disk id cache stops it ever
    resending the row, so nothing would put it back.
    """
    if not ids:
        return 0
    restored = 0
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        ph = ",".join(["%s"] * len(chunk))
        cur.execute(
            f"INSERT INTO software "
            f"  (id, machine_id, name, version, source, bundle_identifier, "
            f"   extension_id, installed_path, status, last_seen, synced_at) "
            f"SELECT id, machine_id, name, version, source, bundle_identifier, "
            f"       extension_id, installed_path, 'installed', %s, %s "
            f"  FROM software_archive "
            f" WHERE machine_id=%s AND source=%s AND id IN ({ph}) "
            f"ON DUPLICATE KEY UPDATE status='installed', removed_at=NULL, "
            f"                        last_seen=VALUES(last_seen)",
            [now, now, machine_id, source] + chunk,
        )
        moved = cur.rowcount or 0
        if moved:
            cur.execute(
                f"DELETE FROM software_archive "
                f" WHERE machine_id=%s AND source=%s AND id IN ({ph})",
                [machine_id, source] + chunk,
            )
        restored += moved
    if restored:
        logger.info("archive restore: machine=%s source=%s restored=%d",
                    machine_id, source, restored)
    return restored


def _keylist_reconcile(cur, machine_id: str, source: str, keys: list, now: str,
                       software: list = None, agent_version: str = "") -> int:
    """Reconcile ONE source against the agent's key list.

    The agent sends what it HAS; the server works out what is gone. The server
    stays authoritative — a v2 agent never has to be trusted to remember what
    it uploaded, so a silently failed write self-corrects on the next run.

    Four guards, in order of how badly their absence would hurt:

      RESURRECT   A row the agent still reports but we previously marked
                  removed is put back. Without this a single bad reap is
                  PERMANENT: the agent's on-disk id cache stops it ever
                  resending the row, so nothing would ever set status back.
                  This is also what makes two concurrent reconciles for the
                  same (machine, source) safe — whichever loses the race is
                  corrected by the next run rather than needing row locks.

      DIVERGENCE  keylistPayload guarantees every changed item's swID appears
                  in keys. If the server recomputes one and it is missing, the
                  two md5 inputs have drifted and `gone` is garbage, not a
                  removal list. Refuse the whole source.

      GATE        Reap only for agents >= REAP_MIN_AGENT_VERSION. Older agents
                  still insert and resurrect; they simply never delete.

      BREAKER     A correct run reaps a handful. Reaping most of a source means
                  the agent's view was truncated, not that the software
                  vanished. Refuse and log loudly.
    """
    have = {str(k) for k in keys if k}
    if not have and software:
        # An empty key list alongside rows is incoherent; treat as no view.
        logger.warning("keylist: empty keys with %d rows machine=%s source=%s — no reconcile",
                       len(software), machine_id, source)
        return 0

    # ── DIVERGENCE ──────────────────────────────────────────────────────────
    for it in (software or []):
        name = (it.get("name") or "").strip()
        src  = (it.get("source") or "").strip()
        if not name or not src or src != source:
            continue
        sid = hashlib.md5(
            f"{machine_id}|{name}|{(it.get('version') or '').strip()}|{src}|"
            f"{(it.get('installed_path') or '').strip()}".encode()
        ).hexdigest()
        if sid not in have:
            logger.error(
                "keylist DIVERGENCE machine=%s source=%s: changed row %r not in its own "
                "key list — agent/server swID inputs differ, reap refused",
                machine_id, source, name)
            return 0

    # ── RESURRECT ───────────────────────────────────────────────────────────
    # Runs for EVERY agent version, gated or not. It only ever un-deletes, so
    # it is safe everywhere and it is how wrongly-reaped rows come back.
    revived = 0
    hv = list(have)
    for i in range(0, len(hv), 500):
        chunk = hv[i:i + 500]
        ph = ",".join(["%s"] * len(chunk))
        cur.execute(
            f"""UPDATE software SET status='installed', removed_at=NULL, last_seen=%s
                 WHERE machine_id=%s AND source=%s AND status='removed'
                   AND id IN ({ph})""",
            [now, machine_id, source] + chunk,
        )
        revived += cur.rowcount or 0
    if revived:
        logger.info("keylist resurrect: machine=%s source=%s revived=%d",
                    machine_id, source, revived)

    # Every id this machine has for this source, at ANY status. Needed twice:
    # `existing` (installed only) drives the reap, and the full set identifies
    # ids the agent reports that are not in `software` at all — the archive
    # restore candidates.
    cur.execute(
        "SELECT id, status FROM software WHERE machine_id=%s AND source=%s",
        (machine_id, source),
    )
    rows = cur.fetchall()
    all_ids  = {r["id"] for r in rows}
    existing = {r["id"] for r in rows if r["status"] == "installed"}

    # ── ARCHIVE RESTORE ─────────────────────────────────────────────────────
    # An id the agent still reports, absent from `software` entirely, and NOT in
    # the rows it just sent is one we archived while the package was in fact
    # still installed. The agent will never resend it — its on-disk id cache says
    # the server already has it — so the server has to pull it back itself.
    #
    # Restricting to (have - all_ids - changed_ids) keeps this to the handful of
    # genuinely-unaccounted ids instead of probing the archive for every key.
    if ARCHIVE_ENABLED:
        changed_ids = set()
        for it in (software or []):
            nm = (it.get("name") or "").strip()
            sc = (it.get("source") or "").strip()
            if nm and sc == source:
                changed_ids.add(hashlib.md5(
                    f"{machine_id}|{nm}|{(it.get('version') or '').strip()}|{sc}|"
                    f"{(it.get('installed_path') or '').strip()}".encode()).hexdigest())
        candidates = list(have - all_ids - changed_ids)
        if candidates:
            back = _restore_from_archive(cur, machine_id, source, candidates, now)
            existing |= {c for c in candidates} if back else set()

    gone = list(existing - have)
    if not gone:
        return 0

    # ── GATE ────────────────────────────────────────────────────────────────
    if not _reap_allowed(agent_version):
        logger.info("keylist reap SKIPPED (agent %s < %s): machine=%s source=%s would_reap=%d of %d",
                    agent_version or "?", REAP_MIN_AGENT_VERSION, machine_id, source,
                    len(gone), len(existing))
        return 0

    # ── BREAKER ─────────────────────────────────────────────────────────────
    if existing and len(gone) > REAP_MIN_ABSOLUTE and \
       (len(gone) / len(existing)) > REAP_MAX_FRACTION:
        logger.error("keylist reap REFUSED machine=%s source=%s agent=%s: %d of %d (%.0f%%) exceeds %.0f%%",
                     machine_id, source, agent_version, len(gone), len(existing),
                     100 * len(gone) / len(existing), 100 * REAP_MAX_FRACTION)
        return 0

    # Batched: a single IN() with thousands of ids builds a huge parse tree and
    # can blow past max_allowed_packet.
    reaped = 0
    for i in range(0, len(gone), 500):
        chunk = gone[i:i + 500]
        ph = ",".join(["%s"] * len(chunk))
        cur.execute(
            f"""UPDATE software SET status='removed', removed_at=%s
                 WHERE machine_id=%s AND source=%s AND status='installed'
                   AND id IN ({ph})""",
            [now, machine_id, source] + chunk,
        )
        reaped += cur.rowcount or 0
    return reaped



def _refresh_rollup(cur, machine_id: str, source: str = None) -> None:
    """Recompute rollup rows for one machine — optionally just one of its sources.

    Recompute, never incremental +1/-1. Every write rebuilds the affected rows
    from `software`, so the rollup is self-healing: drift cannot survive past a
    single scan cycle. A delta-based counter would corrupt permanently on one
    missed decrement (an installed -> removed transition, say) with nothing to
    correct it.

    Scoped to one machine because a fleet-wide GROUP BY over hundreds of thousands of rows
    materialises a temp table that spills to disk on a 1 GiB instance. One
    machine is a bounded indexed range scan.

    UPSERT, NOT DELETE-THEN-INSERT, and scoped to `source` where the caller
    knows it. The keylist path calls this once per source, and the agent sends
    each source as its own message — so a machine with 37 sources ran 37 full
    DELETE+INSERT rebuilds of the SAME rows, concurrently, across up to 45
    Lambdas. Two invocations would interleave (A deletes, B inserts, A inserts)
    and one lost its INSERT to a duplicate-key error on the (machine_id, source)
    primary key. 152 of those in a single fleet-wide refresh.

    The data was never wrong — the PK is what rejected the loser, and the winner
    had already written a complete recomputation. The cost was 36x redundant
    work per machine and 152 WARNING lines that made a REAL rollup failure
    impossible to spot. Upserting is idempotent, so concurrent writers converge
    instead of colliding, and per-source scoping means two different sources no
    longer contend for the same row at all.

    `software_rollup_machine.total` is still counted from `software` rather than
    SUM()ed over `software_rollup`. Summing the rollup looks tidier but is
    wrong under concurrency: two invocations under REPEATABLE READ would each
    miss the other's uncommitted source row and both write a total short by one
    source. Counting the source table gives every writer a complete answer.

    Failures are swallowed deliberately: the rollup is a read-side accelerator,
    and a problem refreshing it must never fail the inventory ingest that
    carries the actual data.
    """
    try:
        if source is not None:
            # One source. COUNT(*) with no GROUP BY always yields a row, so a
            # source that has gone to zero lands as cnt=0 and is swept below
            # rather than keeping a stale count.
            cur.execute(
                """INSERT INTO software_rollup (machine_id, source, cnt, updated_at)
                   SELECT %s, %s, COUNT(*), UTC_TIMESTAMP()
                     FROM software
                    WHERE machine_id=%s AND source=%s AND status='installed'
                   ON DUPLICATE KEY UPDATE cnt=VALUES(cnt), updated_at=VALUES(updated_at)""",
                (machine_id, source, machine_id, source),
            )
            cur.execute(
                "DELETE FROM software_rollup WHERE machine_id=%s AND source=%s AND cnt=0",
                (machine_id, source),
            )
        else:
            cur.execute(
                """INSERT INTO software_rollup (machine_id, source, cnt, updated_at)
                   SELECT machine_id, source, COUNT(*), UTC_TIMESTAMP()
                     FROM software
                    WHERE machine_id=%s AND status='installed'
                    GROUP BY machine_id, source
                   ON DUPLICATE KEY UPDATE cnt=VALUES(cnt), updated_at=VALUES(updated_at)""",
                (machine_id,),
            )
            # Upserting cannot remove a source that has disappeared entirely,
            # which the DELETE-first version got for free. Sweep those here.
            cur.execute(
                """DELETE FROM software_rollup
                    WHERE machine_id=%s
                      AND source NOT IN (SELECT source FROM software
                                          WHERE machine_id=%s AND status='installed'
                                          GROUP BY source)""",
                (machine_id, machine_id),
            )
        cur.execute(
            """INSERT INTO software_rollup_machine (machine_id, total, updated_at)
               SELECT %s, COUNT(*), UTC_TIMESTAMP()
                 FROM software
                WHERE machine_id=%s AND status='installed'
               ON DUPLICATE KEY UPDATE total=VALUES(total), updated_at=VALUES(updated_at)""",
            (machine_id, machine_id),
        )
    except Exception as e:
        logger.warning(f"rollup refresh failed for {machine_id}: {str(e)[:200]}")


def _upsert_machine(cur, machine: dict, now: str):
    # Guard: reject blank/invalid identity fields. These come from agents that
    # register before the OS has resolved hostname (network race at boot) or
    # before the console user has logged in. Letting them through creates
    # phantom records that accumulate in the dashboard.
    hostname = (machine.get("hostname") or "").strip()
    username = (machine.get("username") or "").strip()
    _dummy = {"", "unknown", "unknown-host", "localhost", "test", "admin", "guest"}
    if not hostname or hostname in _dummy or not username or username in _dummy:
        logger.warning(f"Skipping _upsert_machine: blank/invalid hostname={hostname!r} username={username!r}")
        return

    cur.execute("""
        INSERT INTO machines (id, hostname, username, os, os_version, agent_version, fda_granted, fda_detail, first_seen, last_seen, agent_status)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'active')
        ON DUPLICATE KEY UPDATE
            hostname=VALUES(hostname), username=VALUES(username),
            os=VALUES(os), os_version=VALUES(os_version),
            agent_version=VALUES(agent_version), fda_granted=VALUES(fda_granted),
            fda_detail=COALESCE(VALUES(fda_detail), fda_detail),
            last_seen=VALUES(last_seen), agent_status='active'
    """, (
        machine.get("machine_id") or str(uuid.uuid5(
            uuid.NAMESPACE_DNS,
            f"{machine.get('hostname','')}:{machine.get('username','')}"
        )),
        machine.get("hostname", ""),
        machine.get("username", ""),
        machine.get("os", ""),
        machine.get("os_version", ""),
        machine.get("agent_version", ""),
        machine.get("fda_granted"),
        # json, not _json: `_json` is a LOCAL alias imported inside
        # _upsert_finding, so referencing it here raised NameError. It only
        # fired for agents that actually send fda_detail (1.4.38+) — for older
        # agents the isinstance() check short-circuits before the dumps() call,
        # which is why this passed every test and every pre-1.4.38 upload.
        (json.dumps(machine["fda_detail"], separators=(",", ":"))[:255]
         if isinstance(machine.get("fda_detail"), dict) and machine["fda_detail"] else None),
        now, now,
    ))


def _upsert_finding(cur, machine_id: str, f: dict, now: str):
    import json as _json

    source_type = f.get("source_type", "machine")
    value_hash  = f.get("value_hash", "")
    pattern_id  = f.get("pattern_id", "")

    if source_type == "git":
        # Git finding supersedes any existing machine finding for the same credential.
        # A secret in a git-tracked file must be resolved by rotating the credential
        # AND scrubbing history — deleting the file alone (which would resolve the
        # machine finding) is insufficient. Keeping only the git finding prevents
        # false closure when the file is deleted but history is not yet scrubbed.
        cur.execute("""
            DELETE FROM findings
            WHERE machine_id=%s AND value_hash=%s AND pattern_id=%s
              AND source_type='machine'
        """, (machine_id, value_hash, pattern_id))

    elif source_type == "machine":
        # Skip machine finding if a git finding already covers this credential.
        # The git finding is the higher-severity signal and will stay open until
        # git history is actually scrubbed, not just until the file is deleted.
        cur.execute("""
            SELECT 1 FROM findings
            WHERE machine_id=%s AND value_hash=%s AND pattern_id=%s
              AND source_type='git'
              AND status IN ('open','removed_active')
            LIMIT 1
        """, (machine_id, value_hash, pattern_id))
        if cur.fetchone():
            return  # git finding already covers this — skip machine duplicate

    # Merge file_paths: accumulate all locations where this secret appears
    incoming_paths = f.get("file_paths") or [f.get("file_path", "")]
    incoming_paths_json = _json.dumps(list(dict.fromkeys(incoming_paths)))  # dedupe, preserve order

    cur.execute("""
        INSERT INTO findings (
            id, machine_id, pattern_id, pattern_name, severity, category,
            source_type, file_path, file_paths, line_number, value_hash, value_preview,
            context_line, verified_active, ssh_has_passphrase,
            commit_hash, commit_author, commit_date,
            first_seen, last_seen, status
        ) VALUES (
            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, 'open'
        )
        ON DUPLICATE KEY UPDATE
            last_seen=VALUES(last_seen),
            verified_active=VALUES(verified_active),
            -- A secret reported live again is open again, whatever it was marked.
            -- 'fixed' was missing: a live key marked fixed stayed hidden forever
            -- (external review).
            status=IF(VALUES(verified_active)=1 AND status IN ('rotated','removed_active','fixed'), 'open', status),
            file_path=VALUES(file_path),
            file_paths=JSON_MERGE_PRESERVE(COALESCE(file_paths, '[]'), VALUES(file_paths)),
            commit_hash=IF(VALUES(commit_hash) IS NOT NULL AND VALUES(commit_hash) != '', VALUES(commit_hash), commit_hash),
            commit_author=IF(VALUES(commit_author) IS NOT NULL AND VALUES(commit_author) != '' AND VALUES(commit_author) != 'GitHub', VALUES(commit_author), IF(commit_author IS NULL OR commit_author = '', VALUES(commit_author), commit_author)),
            commit_date=IF(VALUES(commit_date) IS NOT NULL, VALUES(commit_date), commit_date)
    """, (
        str(uuid.uuid4()),
        machine_id,
        f.get("pattern_id", ""),
        f.get("pattern_name", ""),
        f.get("severity", "medium"),
        f.get("category", "generic"),
        f.get("source_type", "machine"),
        f.get("file_path", ""),
        incoming_paths_json,
        f.get("line_number"),
        f.get("value_hash", ""),
        _mask(f.get("value_preview", "")),   # redact: never store plaintext
        None,                                 # context_line dropped (leaks the secret line)
        f.get("verified_active"),
        f.get("ssh_has_passphrase"),
        f.get("commit_hash") or None,
        f.get("commit_author") or None,
        f.get("commit_date") or None,   # "" → None → NULL; prevents DATETIME strict-mode error
        now, now,
    ))


def _handle_removed_active_hashes(cur, machine_id: str, hashes: list, now: str):
    """Secret removed from its file but may still be live — distinct 'removed_active' status."""
    if not hashes:
        return
    placeholders = ",".join(["%s"] * len(hashes))
    cur.execute(
        f"""UPDATE findings SET status='removed_active', verified_active=1, last_seen=%s
            WHERE machine_id=%s AND value_hash IN ({placeholders})
            AND status IN ('open','removed_active')""",
        [now, machine_id] + hashes,
    )


def _handle_drop_hashes(cur, machine_id: str, drop_hashes: list, now: str):
    if not drop_hashes:
        return
    placeholders = ",".join(["%s"] * len(drop_hashes))
    cur.execute(
        f"""UPDATE findings SET status='rotated', verified_active=0, remediated_at=%s
            WHERE machine_id=%s AND value_hash IN ({placeholders}) AND status IN ('open','removed_active')""",
        [now, machine_id] + drop_hashes,
    )


AGENT_KEY = os.environ.get("AGENT_KEY", "")
# Accepted alongside AGENT_KEY only during a key rotation; empty otherwise.
# See terraform/lambda/authorizer/lambda_function.py for the rotation steps.
AGENT_KEY_PREVIOUS = os.environ.get("AGENT_KEY_PREVIOUS", "")

CORS = {
    "Access-Control-Allow-Origin":  "*",
    "Access-Control-Allow-Headers": "Authorization,Content-Type,X-Agent-Key,X-Machine-ID",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Content-Type": "application/json",
}


class _Encoder(json.JSONEncoder):
    """Makes DB-native types survive json.dumps.

    datetime/date  -> ISO string  (findings/rescan timestamps)
    Decimal        -> int or float (information_schema aggregates, ROUND(), SUM())
    timedelta      -> seconds     (MySQL TIME columns)
    bytes          -> utf-8 text  (binary-collation columns)
    """
    def default(self, obj):
        if isinstance(obj, (_dt.datetime, _dt.date)):
            return obj.isoformat()
        if isinstance(obj, _Decimal):
            return int(obj) if obj == obj.to_integral_value() else float(obj)
        if isinstance(obj, _dt.timedelta):
            return obj.total_seconds()
        if isinstance(obj, (bytes, bytearray)):
            return obj.decode("utf-8", "replace")
        return super().default(obj)


def _http_resp(code: int, body: dict) -> dict:
    return {"statusCode": code, "headers": CORS, "body": json.dumps(body, cls=_Encoder)}


def _http_auth(event: dict) -> bool:
    keys = [k for k in (AGENT_KEY, AGENT_KEY_PREVIOUS) if k]
    if not keys:
        return False
    hdrs = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    supplied = hdrs.get("x-agent-key", "").encode()
    if not supplied:
        return False
    ok = False
    for k in keys:  # no early exit: timing must not reveal which key matched
        ok |= secrets.compare_digest(supplied, k.encode())
    return ok


# Indexes that support the dashboard's aggregate queries on `software`.
# Deliberately applied only via the maintenance endpoint, never on cold start.
# ALGORITHM=INPLACE + LOCK=NONE keeps the table readable AND writable while the
# index builds, so this is safe to run against live traffic.
_SOFTWARE_INDEXES = [
    ("idx_sw_status_search",
     "ALTER TABLE software ADD INDEX idx_sw_status_search "
     "(status, name(191), machine_id, version(64)), ALGORITHM=INPLACE, LOCK=NONE"),
    ("idx_sw_status_machine",
     "ALTER TABLE software ADD INDEX idx_sw_status_machine "
     "(status, machine_id), ALGORITHM=INPLACE, LOCK=NONE"),
    ("idx_sw_status_source",
     "ALTER TABLE software ADD INDEX idx_sw_status_source "
     "(status, source), ALGORITHM=INPLACE, LOCK=NONE"),
    # first_seen / removed_at are genuinely rare events (write-once and
    # NULL->NULL-on-reconfirm respectively — see the software DDL above), the
    # opposite shape of synced_at, which every daily re-upload touches on
    # ~all hundreds of thousands of rows. That rarity is exactly what makes indexing them cheap
    # AND useful for the fleet-wide "first seen" / "removed" windows.
    ("idx_sw_first_seen",
     "ALTER TABLE software ADD INDEX idx_sw_first_seen "
     "(first_seen), ALGORITHM=INPLACE, LOCK=NONE"),
    ("idx_sw_removed_at",
     "ALTER TABLE software ADD INDEX idx_sw_removed_at "
     "(removed_at), ALGORITHM=INPLACE, LOCK=NONE"),
]


# Single-column indexes that are each a strict leftmost prefix of a composite
# index, so MySQL can serve every query they covered from the wider index.
# Dropping them removes write amplification on the hottest table in the schema
# and shrinks the working set so more of it fits in the InnoDB buffer pool.
_REDUNDANT_SOFTWARE_INDEXES = [
    ("idx_sw_name",    "prefix of idx_sw_search (name, machine_id, version)"),
    ("idx_sw_source",  "prefix of idx_sw_source_machine (source, machine_id)"),
    ("idx_sw_status",  "prefix of idx_sw_status_machine (status, machine_id)"),
    ("idx_sw_machine", "prefix of idx_sw_name_ver (machine_id, name, version)"),
]

# The package-search query is
#   WHERE status='installed' GROUP BY name, machine_id, version ORDER BY name, machine_id
# idx_sw_search (name, machine_id, version) matches the grouping and ordering but
# omits `status`, so the filter forces a row lookup per candidate across all hundreds of thousands
# rows. Prefixing the index with status lets InnoDB seek straight to the
# 'installed' partition, walk it in exactly GROUP BY/ORDER BY order, and stop once
# LIMIT groups are emitted. Nothing queries name without also filtering status, so
# the status-prefixed index fully supersedes the old one — this is a swap, not an
# addition, keeping the index count flat.
_SEARCH_INDEX_SWAP = [
    ("add",  "idx_sw_status_search",
     "ALTER TABLE software ADD INDEX idx_sw_status_search "
     "(status, name(191), machine_id, version(64)), ALGORITHM=INPLACE, LOCK=NONE"),
    ("drop", "idx_sw_search",
     "ALTER TABLE software DROP INDEX idx_sw_search"),
]

# The ordering index for /api/software/search.
#
# Every earlier attempt indexed `name` as name(191) — a PREFIX index. InnoDB
# cannot use a prefix index to satisfy ORDER BY, because a truncated key does not
# determine the full-value order, so the optimiser was forced into a filesort
# over all hundreds of thousands of 'installed' rows no matter which index was hinted. That is why
# idx_sw_search and idx_sw_status_search both failed to make this query fast.
#
# `name` is VARCHAR(512), so name(512) covers the column in full and IS usable
# for ORDER BY. Key length budget under the 3072-byte InnoDB limit:
#   status VARCHAR(20)  ->   82 bytes
#   name   VARCHAR(512) -> 2050 bytes
#   machine_id VARCHAR(36) -> 145 bytes
#                          = 2277 bytes  (fits)
# `version` is deliberately excluded — including it would exceed the limit, and
# dedup by version happens in Python over the small result window anyway.
_SEARCH_ORDER_INDEX = (
    "idx_sw_status_name_full",
    "ALTER TABLE software ADD INDEX idx_sw_status_name_full "
    "(status, name(512), machine_id), ALGORITHM=INPLACE, LOCK=NONE",
)

# ── Declared target index set for `software` ─────────────────────────────────
# Reconciled by action=reconcile_indexes: anything listed here that is missing
# gets added, anything present that is not listed gets dropped. Declaring the
# end state is safer than a growing pile of one-off add/drop actions — that is
# how this table ended up with 11 overlapping indexes and 843 MB of index on
# 259 MB of data.
#
# `name` is VARCHAR(512). Indexing it at name(512) covers the column in full and
# is therefore usable for ORDER BY; name(191) is a prefix index and is NOT, which
# is why the search endpoint could not escape a filesort until now.
_DESIRED_SOFTWARE_INDEXES = {
    # idx_sw_scan intentionally ABSENT. reconcile_indexes ADDs anything listed
    # here that is missing, so leaving it in this map was a third path that could
    # resurrect it (alongside CREATE TABLE and the schema migration block, both
    # now cleaned up). The scan_id reconcile it served is obsolete — the key-list
    # protocol reconciles by set difference and never reads scan_id — and the
    # index costs an entry delete+insert on every single row upsert.
    # machine detail page: all packages for one machine
    "idx_sw_name_ver": "(machine_id, name(191), version(64))",
    # /api/software/stats: COUNT(*) over grouped machine_id
    "idx_sw_status_machine": "(status, machine_id)",
    # /api/software/sources + stats by_source: GROUP BY source
    "idx_sw_status_source": "(status, source)",
    # /api/software/search, unfiltered: seek status, walk name order, stop at LIMIT
    "idx_sw_status_name_full": "(status, name(512), machine_id)",
    # /api/software/search with a source chip selected: same, seeking by source
    "idx_sw_source_name_full": "(source, name(512), machine_id)",
    # POST /api/software/summaries — the Machines tab's batched per-card counts:
    #   WHERE machine_id IN (...) AND status='installed' GROUP BY machine_id, source
    # All three columns are in the index, so this is answered entirely from the
    # index with no row lookups. Without it the query read 20 machines' worth of
    # rows to reach `source` and blew past the 30s read timeout. Only ~485 bytes
    # per entry, so it is cheap next to the name(512) indexes above.
    "idx_sw_machine_status_source": "(machine_id, status, source)",
    # Settings > Scans, "what the inventory scans changed": the per-window
    # "first seen" and "removed" counts. Both columns are rare-event — first_seen
    # is write-once, removed_at goes NULL->NULL on a re-confirm — so neither is
    # touched by the daily re-upload and the index stays cheap. They MUST be
    # listed here, not only in _SOFTWARE_INDEXES: reconcile_indexes drops
    # everything it finds that is absent from this map, which would silently
    # revert both counts to full scans of hundreds of thousands of rows.
    "idx_sw_first_seen": "(first_seen)",
    "idx_sw_removed_at": "(removed_at)",
}


def _handle_maintenance(action: str) -> dict:
    """Operator-only DB diagnostics and index maintenance."""
    out: dict = {"action": action}
    conn = _get_conn()
    try:
        with conn.cursor() as cur:
            if action in ("diag", "create_indexes", "drop_redundant_indexes",
                          "swap_search_index", "add_search_order_index",
                          "reconcile_indexes", "kill_blocked_ddl"):
                cur.execute(
                    "SELECT INDEX_NAME, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS cols "
                    "FROM information_schema.STATISTICS "
                    "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='software' "
                    "GROUP BY INDEX_NAME ORDER BY INDEX_NAME"
                )
                out["software_indexes"] = {
                    r["INDEX_NAME"]: r["cols"] for r in cur.fetchall()
                }

            if action == "diag":
                cur.execute(
                    "SELECT TABLE_NAME, TABLE_ROWS, "
                    "ROUND(DATA_LENGTH/1048576) AS data_mb, "
                    "ROUND(INDEX_LENGTH/1048576) AS index_mb "
                    "FROM information_schema.TABLES "
                    "WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_ROWS DESC"
                )
                out["tables"] = [dict(r) for r in cur.fetchall()]

                cur.execute("SELECT @@max_connections AS max_conn")
                out["max_connections"] = cur.fetchone()["max_conn"]

                cur.execute(
                    "SELECT COUNT(*) AS n FROM information_schema.PROCESSLIST"
                )
                out["current_connections"] = cur.fetchone()["n"]

                # Long-running statements are the smoking gun for lock/IO stalls.
                cur.execute(
                    "SELECT ID, USER, COMMAND, TIME, STATE, LEFT(INFO, 120) AS info "
                    "FROM information_schema.PROCESSLIST "
                    "WHERE COMMAND NOT IN ('Sleep','Daemon') AND TIME > 2 "
                    "ORDER BY TIME DESC LIMIT 15"
                )
                out["long_running"] = [dict(r) for r in cur.fetchall()]

                # Any in-flight online DDL shows up here.
                try:
                    cur.execute(
                        "SELECT stage, work_completed, work_estimated "
                        "FROM performance_schema.events_stages_current LIMIT 10"
                    )
                    out["ddl_stages"] = [dict(r) for r in cur.fetchall()]
                except Exception as e:
                    out["ddl_stages"] = f"unavailable: {str(e)[:80]}"

            if action == "create_indexes":
                existing = set(out.get("software_indexes", {}))
                results = {}
                for name, sql in _SOFTWARE_INDEXES:
                    if name in existing:
                        results[name] = "already exists"
                        continue
                    try:
                        cur.execute(sql)
                        results[name] = "created"
                    except Exception as e:
                        results[name] = f"FAILED: {str(e)[:150]}"
                out["index_results"] = results

            if action == "drop_redundant_indexes":
                existing = set(out.get("software_indexes", {}))
                # Refuse to drop unless the covering composite is confirmed present,
                # so a partial schema can never be left without a usable index.
                required = {
                    "idx_sw_search", "idx_sw_source_machine",
                    "idx_sw_status_machine", "idx_sw_name_ver",
                }
                missing = required - existing
                if missing:
                    out["index_results"] = {
                        "aborted": f"required composite indexes missing: {sorted(missing)}"
                    }
                else:
                    results = {}
                    for name, why in _REDUNDANT_SOFTWARE_INDEXES:
                        if name not in existing:
                            results[name] = "already absent"
                            continue
                        try:
                            # DROP INDEX is metadata-only in InnoDB — fast, no rebuild.
                            cur.execute(f"ALTER TABLE software DROP INDEX {name}")
                            results[name] = f"dropped ({why})"
                        except Exception as e:
                            results[name] = f"FAILED: {str(e)[:150]}"
                    out["index_results"] = results

            if action == "kill_blocked_ddl":
                # Clear a metadata-lock pile-up. Only threads still WAITING are
                # killed; one already in 'committing alter table' is left to
                # finish, since interrupting that is the risky case.
                cur.execute(
                    "SELECT ID, TIME, STATE, LEFT(INFO,80) AS info "
                    "FROM information_schema.PROCESSLIST "
                    "WHERE INFO LIKE 'ALTER TABLE%' "
                    "AND STATE = 'Waiting for table metadata lock'"
                )
                victims = [dict(r) for r in cur.fetchall()]
                killed = []
                for v in victims:
                    try:
                        cur.execute(f"KILL {int(v['ID'])}")
                        killed.append({"id": v["ID"], "age_s": v["TIME"], "sql": v["info"]})
                    except Exception as e:
                        killed.append({"id": v["ID"], "error": str(e)[:80]})
                out["killed"] = killed
                out["killed_count"] = len(killed)

            if action == "reconcile_indexes":
                existing = set(out.get("software_indexes", {}))
                results = {}
                # Add first, so nothing is ever dropped before its replacement
                # is in place.
                for name, cols in _DESIRED_SOFTWARE_INDEXES.items():
                    if name in existing:
                        results[name] = "kept"
                        continue
                    try:
                        cur.execute(
                            f"ALTER TABLE software ADD INDEX {name} {cols}, "
                            f"ALGORITHM=INPLACE, LOCK=NONE"
                        )
                        results[name] = "added"
                    except Exception as e:
                        results[name] = f"ADD FAILED: {str(e)[:140]}"
                added_ok = {n for n, v in results.items() if v in ("added", "kept")}
                for name in sorted(existing - set(_DESIRED_SOFTWARE_INDEXES)):
                    if name == "PRIMARY":
                        continue
                    if not added_ok:
                        results[name] = "SKIPPED: no target index confirmed"
                        continue
                    try:
                        cur.execute(f"ALTER TABLE software DROP INDEX {name}")
                        results[name] = "dropped (not in target set)"
                    except Exception as e:
                        results[name] = f"DROP FAILED: {str(e)[:140]}"
                out["index_results"] = results

            if action == "add_search_order_index":
                name, sql = _SEARCH_ORDER_INDEX
                existing = set(out.get("software_indexes", {}))
                if name in existing:
                    out["index_results"] = {name: "already exists"}
                else:
                    try:
                        cur.execute(sql)
                        out["index_results"] = {name: "created"}
                    except Exception as e:
                        out["index_results"] = {name: f"FAILED: {str(e)[:200]}"}

            if action == "create_rollup":
                # Pre-aggregated counts for /api/software/stats and
                # /api/software/sources. Those two endpoints GROUP BY over the
                # whole software table (hundreds of thousands of rows / 747 MB of index) with no
                # LIMIT, which only survived because of a 1-hour cache. After the
                # DB crash on 2026-08-24 the buffer pool was cold, the scans
                # exceeded MAX_EXECUTION_TIME, and both endpoints fell through to
                # their zeroed fallback — the dashboard showed "0 packages"
                # rather than an error. Reading ~5k pre-aggregated rows instead
                # of scanning hundreds of thousands removes that failure mode.
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS software_rollup (
                        machine_id  CHAR(36)     NOT NULL,
                        source      VARCHAR(64)  NOT NULL,
                        cnt         INT UNSIGNED NOT NULL,
                        updated_at  DATETIME     NOT NULL,
                        PRIMARY KEY (machine_id, source),
                        INDEX idx_rollup_source (source)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS software_rollup_machine (
                        machine_id  CHAR(36)     NOT NULL PRIMARY KEY,
                        total       INT UNSIGNED NOT NULL,
                        updated_at  DATETIME     NOT NULL
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
                """)
                out["create_rollup"] = "ok"

            if action in ("rollup_orphans", "prune_orphans"):
                # Rows whose machine no longer exists in `machines`.
                #
                # Both server-side delete paths used to leak: delete_machine
                # cleared six tables but neither rollup, and cleanup/blank
                # cleared only findings and machines. Fixed 2026-09-01 by routing
                # both through one _purge_machine helper — this action exists to
                # clear what had already accumulated, and to prove it stays clear.
                #
                # The rollup orphans and the software orphans are computed
                # INDEPENDENTLY. An earlier version derived the software ids from
                # the rollup's orphan list and gated the whole prune on
                # `orphan_ids` being non-empty, so once the rollup was clean the
                # software cleanup silently stopped running — leaving 2,473 rows
                # and reporting nothing at all.
                cur.execute("""
                    SELECT r.machine_id, r.total, r.updated_at
                      FROM software_rollup_machine r
                 LEFT JOIN machines m ON m.id = r.machine_id
                     WHERE m.id IS NULL
                  ORDER BY r.updated_at
                """)
                orphan_machines = [dict(x) for x in cur.fetchall()]
                rollup_orphan_ids = [o["machine_id"] for o in orphan_machines]

                cur.execute("""
                    SELECT COUNT(*) AS n
                      FROM software_rollup r
                 LEFT JOIN machines m ON m.id = r.machine_id
                     WHERE m.id IS NULL
                """)
                orphan_rollup_rows = int(cur.fetchone()["n"] or 0)

                # Software orphans in their own right, NOT derived from the rollup.
                cur.execute("""
                    SELECT s.machine_id, COUNT(*) AS n
                      FROM software s
                 LEFT JOIN machines m ON m.id = s.machine_id
                     WHERE m.id IS NULL
                  GROUP BY s.machine_id
                """)
                sw_rows = [dict(x) for x in cur.fetchall()]
                software_orphan_ids = [r["machine_id"] for r in sw_rows]
                orphan_software_rows = sum(int(r["n"] or 0) for r in sw_rows)

                out["orphans"] = {
                    "rollup_machines": len(orphan_machines),
                    "rollup_source_rows": orphan_rollup_rows,
                    "orphan_software_rows": orphan_software_rows,
                    "orphan_software_machines": len(software_orphan_ids),
                    "packages_attributed_to_dead_machines": sum(
                        int(o["total"] or 0) for o in orphan_machines),
                    "detail": [
                        {"machine_id": o["machine_id"], "total": int(o["total"] or 0),
                         "rollup_updated_at": str(o["updated_at"])}
                        for o in orphan_machines[:40]
                    ],
                }

                if action == "prune_orphans":
                    # Always reports, even when it deletes nothing. A prune that
                    # returns silently is indistinguishable from one that was
                    # skipped, which is how the incomplete run went unnoticed.
                    pruned = {"rollup_source_rows": 0, "rollup_machine_rows": 0,
                              "software_rows": 0, "software_machines": 0}

                    def _chunks(seq, size=500):
                        for i in range(0, len(seq), size):
                            yield seq[i:i + size]

                    for batch in _chunks(rollup_orphan_ids):
                        ph = ",".join(["%s"] * len(batch))
                        cur.execute(f"DELETE FROM software_rollup WHERE machine_id IN ({ph})", batch)
                        pruned["rollup_source_rows"] += cur.rowcount
                        cur.execute(f"DELETE FROM software_rollup_machine WHERE machine_id IN ({ph})", batch)
                        pruned["rollup_machine_rows"] += cur.rowcount
                        conn.commit()

                    # Batched: 54k rows in one DELETE holds a long transaction and
                    # a lot of undo on a 2 GiB instance. Each batch commits.
                    for batch in _chunks(software_orphan_ids):
                        ph = ",".join(["%s"] * len(batch))
                        cur.execute(f"DELETE FROM software WHERE machine_id IN ({ph})", batch)
                        pruned["software_rows"] += cur.rowcount
                        pruned["software_machines"] += len(batch)
                        conn.commit()

                    out["pruned"] = pruned

            if action == "rebuild_rollup":
                # Per machine, never one fleet-wide GROUP BY. A single aggregate
                # over hundreds of thousands of rows builds a temp table that spills to disk on a
                # 1 GiB instance — the exact shape that has taken this DB down
                # before. One machine is a small indexed range scan.
                # Resumable, in batches. A single pass over the whole fleet
                # exceeds the Lambda 300s ceiling on a cold buffer pool — it got
                # through some machines before being killed. Each machine
                # commits independently, so restarting only needs the ones not
                # yet present in the rollup.
                cur.execute(
                    """SELECT DISTINCT s.machine_id
                         FROM software s
                    LEFT JOIN software_rollup_machine r ON r.machine_id = s.machine_id
                        WHERE s.status='installed' AND r.machine_id IS NULL
                        LIMIT 40"""
                )
                machine_ids = [r["machine_id"] for r in cur.fetchall()]
                done = 0
                # Time budget, not a fixed batch size. Per-machine cost swings
                # with how much of the index is resident, so a count that fits
                # when warm blows the 300s Lambda ceiling when cold. Stopping on
                # elapsed time is stable either way; each machine commits on its
                # own, so the next call resumes where this one stopped.
                _deadline = time.time() + 200
                for mid in machine_ids:
                    if time.time() > _deadline:
                        break
                    cur.execute("DELETE FROM software_rollup WHERE machine_id=%s", (mid,))
                    cur.execute("DELETE FROM software_rollup_machine WHERE machine_id=%s", (mid,))
                    cur.execute("""
                        INSERT INTO software_rollup (machine_id, source, cnt, updated_at)
                        SELECT machine_id, source, COUNT(*), UTC_TIMESTAMP()
                          FROM software
                         WHERE machine_id=%s AND status='installed'
                         GROUP BY machine_id, source
                    """, (mid,))
                    cur.execute("""
                        INSERT INTO software_rollup_machine (machine_id, total, updated_at)
                        SELECT %s, COUNT(*), UTC_TIMESTAMP()
                          FROM software
                         WHERE machine_id=%s AND status='installed'
                    """, (mid, mid))
                    done += 1
                # Counted off `machines`, not `software`: a DISTINCT over hundreds of thousands
                # software rows is itself expensive enough to eat the budget.
                cur.execute(
                    """SELECT COUNT(*) AS n FROM machines m
                        WHERE m.agent_status <> 'uninstalled'
                          AND NOT EXISTS (SELECT 1 FROM software_rollup_machine r
                                           WHERE r.machine_id = m.id)
                          AND EXISTS (SELECT 1 FROM software s
                                       WHERE s.machine_id = m.id AND s.status='installed')"""
                )
                out["rebuild_rollup"] = {"machines_done_this_call": done,
                                          "machines_remaining": cur.fetchone()["n"]}

            if action == "rollup_status":
                cur.execute("SELECT COUNT(*) AS n FROM software_rollup")
                a = cur.fetchone()["n"]
                cur.execute("SELECT COUNT(*) AS n, SUM(total) AS t FROM software_rollup_machine")
                b = cur.fetchone()
                cur.execute("SELECT MIN(updated_at) AS oldest, MAX(updated_at) AS newest FROM software_rollup")
                c = cur.fetchone()
                out["rollup_status"] = {
                    "rollup_rows": a,
                    "machines": b["n"],
                    "total_packages": int(b["t"] or 0),
                    "oldest": c["oldest"],
                    "newest": c["newest"],
                }

            if action == "explain_reconcile":
                # The exact UPDATE the inventory reconcile issues. idx_sw_scan
                # (machine_id, scan_id) exists to serve it, but `scan_id != X`
                # is a negation — useless for index seeking — so the index can
                # only contribute its leading machine_id. idx_sw_machine_status_source
                # (machine_id, status, source) matches three equality predicates
                # instead. If the optimiser picks that one, idx_sw_scan is dead
                # weight that is rewritten on every single upsert.
                # Use a REAL machine with real row counts. A non-existent id
                # gives rows_examined=1 and a plan that tells you nothing.
                # From the rollup, not a GROUP BY over hundreds of thousands of rows — that aggregate
                # is exactly the shape that times out on a throttled instance,
                # and it is the reason the rollup exists.
                cur.execute(
                    """SELECT machine_id, cnt FROM software_rollup
                        WHERE source='npm_packages' ORDER BY cnt DESC LIMIT 1"""
                )
                row = cur.fetchone()
                mid = row["machine_id"] if row else "00000000-0000-0000-0000-000000000000"
                out["explain_machine"] = {"machine_id": mid, "npm_rows": row["cnt"] if row else 0}
                cur.execute(
                    """EXPLAIN FORMAT=JSON
                       UPDATE software SET status='removed', removed_at=UTC_TIMESTAMP()
                        WHERE machine_id=%s AND source=%s
                          AND (scan_id IS NULL OR scan_id != %s)
                          AND status='installed'""",
                    (mid, "npm_packages", "some-other-scan-id"),
                )
                out["plan_reconcile"] = cur.fetchone()
                # And the plan with idx_sw_scan explicitly forced, for comparison.
                try:
                    cur.execute(
                        """EXPLAIN FORMAT=JSON
                           UPDATE software FORCE INDEX (idx_sw_scan)
                              SET status='removed', removed_at=UTC_TIMESTAMP()
                            WHERE machine_id=%s AND source=%s
                              AND (scan_id IS NULL OR scan_id != %s)
                              AND status='installed'""",
                        (mid, "npm_packages", "some-other-scan-id"),
                    )
                    out["plan_forced_scan_index"] = cur.fetchone()
                except Exception as e:
                    out["plan_forced_scan_index"] = f"n/a: {str(e)[:120]}"

            if action == "index_usage":
                # Per-index size, so the cost of idx_sw_scan is visible.
                cur.execute(
                    """SELECT INDEX_NAME,
                              GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS cols,
                              CARDINALITY
                         FROM information_schema.STATISTICS
                        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='software'
                        GROUP BY INDEX_NAME, CARDINALITY ORDER BY INDEX_NAME"""
                )
                out["index_usage"] = [dict(r) for r in cur.fetchall()]

            if action == "archive_status":
                cur.execute(
                    "SELECT COUNT(*) n FROM software WHERE status='removed'")
                removed = cur.fetchone()["n"]
                cur.execute(
                    "SELECT COUNT(*) n FROM software WHERE status='removed' "
                    " AND removed_at IS NOT NULL "
                    " AND removed_at < (UTC_TIMESTAMP() - INTERVAL %s DAY)",
                    (ARCHIVE_AFTER_DAYS,))
                eligible = cur.fetchone()["n"]
                try:
                    cur.execute("SELECT COUNT(*) n FROM software_archive")
                    archived = cur.fetchone()["n"]
                except Exception:
                    archived = "table absent"
                out["archive_status"] = {
                    "enabled": ARCHIVE_ENABLED,
                    "after_days": ARCHIVE_AFTER_DAYS,
                    "removed_rows": removed,
                    "eligible_now": eligible,
                    "already_archived": archived,
                }

            if action == "archive_run":
                if not ARCHIVE_ENABLED:
                    out["archive_run"] = "REFUSED: ARCHIVE_ENABLED is not 1"
                else:
                    total = {"scanned": 0, "archived": 0, "deleted": 0}
                    # Time-budgeted rather than a fixed batch count: a cold page
                    # set makes per-batch latency unpredictable, and the Lambda
                    # timeout is 300s.
                    start = time.time()
                    while time.time() - start < 200:
                        r = _archive_batch(conn)
                        for k in total:
                            total[k] += r[k]
                        if r["scanned"] == 0:
                            break
                    out["archive_run"] = total

            if action == "drop_scan_index":
                # Dropping idx_sw_scan removes an index entry delete+insert on
                # EVERY row upsert, because scan_id changes on every write. That
                # is pure write amplification against an instance whose EBS
                # throughput budget is already exhausted.
                try:
                    cur.execute("ALTER TABLE software DROP INDEX idx_sw_scan")
                    out["drop_scan_index"] = "dropped"
                except Exception as e:
                    out["drop_scan_index"] = f"FAILED: {str(e)[:200]}"

            if action == "analyze":
                # Index cardinality stats drive plan selection. After adding or
                # dropping indexes they are stale, and the optimiser can fall back
                # to a table scan even when a perfectly good index exists.
                cur.execute("ANALYZE TABLE software")
                out["analyze"] = [dict(r) for r in cur.fetchall()]

            if action == "explain_search":
                # The exact statement /api/software/search issues, so the plan we
                # inspect is the plan that actually runs.
                sql = (
                    "SELECT s.name, s.version, s.source, s.extension_id, "
                    "       s.bundle_identifier, s.installed_path, "
                    "       s.machine_id, s.synced_at "
                    "FROM software s WHERE s.status='installed' "
                    "ORDER BY s.name, s.machine_id LIMIT 8000"
                )
                cur.execute("EXPLAIN FORMAT=JSON " + sql)
                row = cur.fetchone()
                raw = list(row.values())[0]
                try:
                    plan = json.loads(raw)
                    qb = plan.get("query_block", {})
                    tbl = (qb.get("ordering_operation", {}) or {}).get("table") or qb.get("table", {})
                    out["plan_summary"] = {
                        "using_filesort": (qb.get("ordering_operation", {}) or {}).get("using_filesort"),
                        "access_type": tbl.get("access_type"),
                        "key": tbl.get("key"),
                        "possible_keys": tbl.get("possible_keys"),
                        "rows_examined": tbl.get("rows_examined_per_scan"),
                        "filtered_pct": tbl.get("filtered"),
                        "cost": (tbl.get("cost_info") or {}).get("read_cost"),
                    }
                except Exception as e:
                    out["plan_raw"] = raw[:1200]
                    out["plan_parse_error"] = str(e)[:120]

                # Selectivity of the leading index column decides whether the
                # optimiser will bother using it at all.
                cur.execute(
                    "SELECT status, COUNT(*) AS n FROM software GROUP BY status"
                )
                out["status_distribution"] = [dict(r) for r in cur.fetchall()]

            if action == "swap_search_index":
                existing = set(out.get("software_indexes", {}))
                results = {}
                for op, name, sql in _SEARCH_INDEX_SWAP:
                    present = name in existing
                    if op == "add" and present:
                        results[name] = "already exists"
                        continue
                    if op == "drop" and not present:
                        results[name] = "already absent"
                        continue
                    # Never drop the old index unless the replacement is confirmed
                    # in place, so the query is never left without a usable index.
                    if op == "drop" and "idx_sw_status_search" not in (
                        existing | {n for o, n, _ in _SEARCH_INDEX_SWAP
                                    if o == "add" and results.get(n) in ("created", "already exists")}
                    ):
                        results[name] = "SKIPPED: replacement index not confirmed"
                        continue
                    try:
                        cur.execute(sql)
                        results[name] = "created" if op == "add" else "dropped"
                    except Exception as e:
                        results[name] = f"FAILED: {str(e)[:150]}"
                out["index_results"] = results

            # Re-read the index set after any mutating action so the caller sees
            # the resulting schema, not the pre-change snapshot.
            if action in ("create_indexes", "drop_redundant_indexes",
                          "swap_search_index", "add_search_order_index",
                          "reconcile_indexes", "kill_blocked_ddl"):
                cur.execute(
                    "SELECT INDEX_NAME, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS cols "
                    "FROM information_schema.STATISTICS "
                    "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='software' "
                    "GROUP BY INDEX_NAME ORDER BY INDEX_NAME"
                )
                out["software_indexes_after"] = {
                    r["INDEX_NAME"]: r["cols"] for r in cur.fetchall()
                }
                cur.execute(
                    "SELECT ROUND(DATA_LENGTH/1048576) AS data_mb, "
                    "ROUND(INDEX_LENGTH/1048576) AS index_mb "
                    "FROM information_schema.TABLES "
                    "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='software'"
                )
                out["software_size_after"] = dict(cur.fetchone())
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:200]}"
    return _http_resp(200, out)


def _handle_http(event: dict) -> dict:
    """Handle HTTP events from API Gateway (rescan polling/fulfillment)."""
    from datetime import datetime, timezone

    method = (event.get("requestContext") or {}).get("http", {}).get("method", "GET")
    path   = event.get("rawPath", "")

    if method == "OPTIONS":
        return {"statusCode": 200, "headers": CORS, "body": ""}

    # ── Operator maintenance (POLICY_ADMIN_KEY, not agent key) ───────────────
    # Not wired to an API Gateway route — invoked directly via `aws lambda invoke`
    # with a synthetic event. Exists because index DDL must NEVER run from
    # _ensure_tables(): every cold start would retry it, and a multi-minute
    # ALTER on a large table then holds a connection and a metadata lock,
    # which is exactly how the 2026-08-20 incident escalated.
    if path.rstrip("/").endswith("/admin/maintenance"):
        hdrs = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        admin_key = os.environ.get("POLICY_ADMIN_KEY", "")
        supplied = hdrs.get("x-policy-key", "")
        if not admin_key or not supplied or not secrets.compare_digest(
            supplied.encode(), admin_key.encode()
        ):
            return _http_resp(403, {"error": "Forbidden — policy admin key required"})
        try:
            body = json.loads(event.get("body") or "{}")
        except Exception:
            body = {}
        return _handle_maintenance(body.get("action", "diag"))

    if not _http_auth(event):
        return _http_resp(403, {"error": "Invalid agent key"})

    conn = _get_conn()
    now  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    # GET /sandwalk/policy — return current policy JSON from S3 (agent key auth)
    if method == "GET" and path.rstrip("/").endswith("/policy"):
        try:
            s3 = boto3.client("s3", region_name=os.environ.get("S3_REGION","us-east-1"))
            obj = s3.get_object(Bucket=os.environ.get("S3_BUCKET","example-sandwalk-binaries"), Key="sandwalk-policies.json")
            policy = json.loads(obj["Body"].read())
            return _http_resp(200, policy)
        except Exception:
            logger.exception("GET /policy failed")
            return _http_resp(500, {"error": "policy unavailable"})

    # POST /sandwalk/policy was removed (1.4.48 trust hardening):
    # the policy changes only through terraform/policy/sandwalk-policies.json
    # and `terraform apply`. This role no longer has s3:PutObject.

    # GET /sandwalk/rescan/pending
    if method == "GET" and path.rstrip("/").endswith("/pending"):
        hdrs = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        machine_id = hdrs.get("x-machine-id", "").strip()
        if not machine_id:
            return _http_resp(400, {"error": "X-Machine-ID header required"})
        with conn.cursor() as cur:
            cur.execute(
                """SELECT id, scope, requested_at FROM rescan_requests
                   WHERE machine_id=%s AND status='pending'
                   ORDER BY requested_at ASC LIMIT 1""",
                (machine_id,)
            )
            row = cur.fetchone()
        if not row:
            return _http_resp(200, {"pending": False})

        resp = {
            "pending":      True,
            "request_id":   row["id"],
            "scope":        row["scope"],
            "requested_at": str(row["requested_at"]),
        }

        # For revalidate scope: return each open finding's path + value_hash + source_type.
        # The agent uses value_hash to send a direct drop_hash when the file is gone
        # (os.Stat fails), bypassing the local db which may already show it as rotated.
        if row["scope"] == "revalidate":
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT file_path, value_hash, source_type FROM findings
                       WHERE machine_id=%s AND status IN ('open','removed_active')
                       AND verified_active=1""",
                    (machine_id,)
                )
                files = [
                    {"path": r["file_path"], "value_hash": r["value_hash"], "source_type": r["source_type"]}
                    for r in cur.fetchall() if r["file_path"]
                ]
            resp["files"] = files

        return _http_resp(200, resp)

    # POST /sandwalk/rescan/{id}/fulfill
    if method == "POST" and "/fulfill" in path:
        parts = [p for p in path.rstrip("/").split("/") if p]
        request_id = parts[-2] if len(parts) >= 2 else ""
        if not request_id:
            return _http_resp(400, {"error": "Missing request_id"})
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE rescan_requests SET status='fulfilled', fulfilled_at=%s WHERE id=%s",
                (now, request_id)
            )
        return _http_resp(200, {"ok": True})

    return _http_resp(404, {"error": "Not found"})


def _process_inventory_record(body: dict, conn, now: str):
    """Process a single inventory SQS message (upload or reconcile)."""
    if body.get("action") == "reconcile":
        machine_id = (body.get("machine") or {}).get("machine_id") or body.get("machine_id", "")
        scan_id = body.get("scan_id", "")
        completed_sources = body.get("completed_sources") or []
        if not machine_id or not scan_id or not completed_sources:
            logger.warning("Inventory reconcile missing required fields — skipping")
            return
        with conn.cursor() as cur:
            for source in completed_sources:
                cur.execute(
                    """UPDATE software
                       SET status='removed', removed_at=%s
                       WHERE machine_id=%s AND source=%s
                         AND (scan_id IS NULL OR scan_id != %s)
                         AND status='installed'""",
                    (now, machine_id, source, scan_id),
                )
            _refresh_rollup(cur, machine_id)
        logger.info(f"Inventory reconcile: machine={machine_id} sources={completed_sources}")
    else:
        _handle_inventory(body, conn, now)


def lambda_handler(event, context):
    # Declare globals at the top of the function — Python requires global
    # declarations before any use of the variable in the same function scope.
    global _db_conn, _tables_verified

    # HTTP event from API Gateway (rescan endpoints + inventory enqueue)
    if event.get("requestContext"):
        result = _handle_http(event)
        # Close DB connection after HTTP handling — HTTP-path Lambda containers
        # stay warm between requests and would otherwise hold an idle connection
        # open indefinitely, exhausting the RDS connection pool.
        try:
            if _db_conn:
                _db_conn.close()
        except Exception:
            pass
        _db_conn = None
        return result

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    try:
        conn = _get_conn()

        # Run DDL migrations only on cold start — not on every SQS batch.
        # Running every invocation with 20 concurrent Lambdas causes DDL metadata
        # locks that serialize all DML writes across the fleet.
        if not _tables_verified:
            _ensure_tables(conn)
            _tables_verified = True

        processed = 0
        batch_item_failures = []  # message IDs to retry via ReportBatchItemFailures

        for record in event.get("Records", []):
            msg_id = record.get("messageId", "unknown")
            try:
                body = json.loads(record["body"])

                # Inventory messages arrive directly from API Gateway → SQS.
                # Detected by body structure: findings have scope/findings/drop_hashes;
                # inventory messages have software/launchd arrays or action=reconcile.
                is_inventory = (
                    "software" in body or
                    "launchd"  in body or
                    body.get("action") == "reconcile"
                )

                if is_inventory:
                    _process_inventory_record(body, conn, now)
                    processed += 1
                    logger.info(f"Inventory SQS record processed (action={body.get('action','upload')})")
                    continue

                # ── Findings record (existing path) ──────────────────────────────
                machine = body.get("machine") or {}
                # `or []` handles explicit JSON null — Go nil slices serialize to null,
                # which caused the handler to crash after upserting the machine row,
                # making every SQS retry resurrect stale rows (old version / root username).
                findings = body.get("findings") or []
                drop_hashes = body.get("drop_hashes") or []
                removed_active_hashes = body.get("removed_active_hashes") or []

                machine_id = machine.get("machine_id") or str(uuid.uuid5(
                    uuid.NAMESPACE_DNS,
                    f"{machine.get('hostname','')}:{machine.get('username','')}"
                ))

                # Uninstall signal: mark machine as uninstalled and skip findings.
                if body.get("scope") == "uninstall":
                    with conn.cursor() as cur:
                        cur.execute(
                            "UPDATE machines SET agent_status='uninstalled' WHERE id=%s",
                            (machine_id,)
                        )
                    processed += 1
                    logger.info(f"Uninstall signal: machine={machine.get('hostname')} id={machine_id}")
                    continue

                kept = [f for f in findings if _policy_keep(f)]
                dropped = len(findings) - len(kept)

                with conn.cursor() as cur:
                    _upsert_machine(cur, {**machine, "machine_id": machine_id}, now)
                    for f in kept:
                        _upsert_finding(cur, machine_id, f, now)
                    _handle_drop_hashes(cur, machine_id, drop_hashes, now)
                    _handle_removed_active_hashes(cur, machine_id, removed_active_hashes, now)

                processed += 1
                logger.info(f"Processed machine={machine.get('hostname')} kept={len(kept)} skipped_inactive={dropped} drops={len(drop_hashes)} removed_active={len(removed_active_hashes)}")

            except Exception as e:
                # Report this message as failed — SQS will retry it up to maxReceiveCount
                # times before sending to the DLQ. Do not silently drop findings data.
                logger.error(f"Record {msg_id} failed (will retry): {e}")
                batch_item_failures.append({"itemIdentifier": msg_id})

        logger.info(f"Batch done: processed={processed} retrying={len(batch_item_failures)}")


        # ReportBatchItemFailures: SQS retries only the failed messages, not the whole batch.
        # After maxReceiveCount=3 retries, failed messages move to the DLQ.
    finally:
        # finally, NOT a trailing statement. Previously this teardown sat at the
        # end of the function body, so any exception out of _get_conn() or the
        # record loop skipped it entirely. On 2026-08-31 that turned a routine
        # RDS credential rotation into a 63-minute outage: the connection was
        # never released and, worse, the stale credentials were never cleared,
        # so every following invocation on that container reused the dead
        # password until Lambda recycled it. 147 messages reached the DLQ.
        #
        # Close the DB connection after every SQS batch. Lambda warm containers
        # hold _db_conn open between invocations — with 30+ warm containers each
        # holding 1 idle connection, the pool of 60 RDS connections is quickly
        # exhausted. Closing here costs ~20ms on the next invocation but keeps
        # the connection count proportional to active invocations, not warm pool size.
        try:
            if _db_conn:
                _db_conn.close()
        except Exception:
            pass
        _db_conn = None

    return {"batchItemFailures": batch_item_failures}
