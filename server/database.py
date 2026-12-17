"""
Database setup — MySQL (production) or SQLite (local dev).
Set DB_ENGINE=mysql and DB_HOST/DB_NAME/DB_SECRET to use MySQL.
"""
import os
import sys
import json
import sqlite3
import threading
import time
from pathlib import Path
from contextlib import contextmanager

DB_ENGINE = os.getenv("DB_ENGINE", "sqlite")

# ── MySQL connection semaphore ────────────────────────────────────────────────
# RDS db.t4g.micro has max_connections=60. Lambda SQS trigger uses up to 15
# concurrent connections (see Lambda reserved concurrency). ECS must stay
# below 45 to leave headroom. A BoundedSemaphore of 10 limits concurrent
# DB access from ECS — requests beyond 10 block (wait) rather than failing.
# This is simpler and more correct than a connection pool for sync endpoints.
_DB_SEM = threading.BoundedSemaphore(10)


# ── MySQL ─────────────────────────────────────────────────────────────────────

# Credentials are fetched from Secrets Manager, never stored.
#
# The RDS master password is AWS-managed and rotates every 7 days. The task
# definition previously carried DB_PASSWORD as a plain environment variable
# baked in from terraform, so every rotation silently invalidated it: the next
# task to start got "1045 Access denied", the container exited, and ECS
# restarted it into the same failure forever. On 2026-08-24 that took the
# dashboard down and blocked three deploys before the cause was found. Ingest
# kept working throughout, because the consumer Lambda already read from
# Secrets Manager — this brings the dashboard to the same footing.
#
# Cached because Secrets Manager is a network call and db() runs per request.
# Invalidated on an auth failure (see _get_mysql) so a rotation self-heals on
# the next request instead of requiring a redeploy.
_creds_cache: tuple | None = None
_creds_lock = threading.Lock()


def _invalidate_creds() -> None:
    global _creds_cache
    with _creds_lock:
        _creds_cache = None


def _mysql_creds():
    global _creds_cache
    if _creds_cache:
        return _creds_cache

    arn = os.getenv("DB_SECRET_ARN", "")
    if arn:
        try:
            import boto3
            sm = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION", "us-east-1"))
            d = json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])
            creds = (d.get("username", ""), d.get("password", ""))
            with _creds_lock:
                _creds_cache = creds
            return creds
        except Exception as e:
            # Fall through to the env fallbacks rather than hard-failing: a
            # Secrets Manager blip should not take the dashboard down when a
            # usable credential may still be present in the environment.
            print(f"WARNING: could not read DB creds from Secrets Manager: {e}", file=sys.stderr)

    # Fallbacks, in order: a pre-resolved JSON blob, then discrete env vars.
    secret = os.getenv("DB_SECRET", "")
    if secret:
        try:
            d = json.loads(secret)
            return d.get("username", ""), d.get("password", "")
        except Exception:
            pass
    return os.getenv("DB_USER", ""), os.getenv("DB_PASSWORD", "")


def _get_mysql():
    """Open a connection, refetching credentials once if auth is rejected.

    1045 is what a rotated password looks like from here. Retrying once with
    freshly fetched credentials turns a rotation from an outage into a single
    slow request.
    """
    import pymysql
    try:
        return _connect_mysql()
    except pymysql.err.OperationalError as e:
        if (e.args[0] if e.args else None) == 1045:
            _invalidate_creds()
            return _connect_mysql()
        raise


def _connect_mysql():
    import pymysql
    user, password = _mysql_creds()
    conn = pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=user,
        password=password,
        database=os.getenv("DB_NAME", "sandwalk"),
        # autocommit=True, deliberately.
        #
        # With autocommit=False every dashboard request ran inside an explicit
        # REPEATABLE READ transaction that stayed open for the life of the
        # request, holding a read view and locks. Against the concurrent SQS
        # consumers upserting the software table that produced
        # "(1213, 'Deadlock found when trying to get lock')" on plain SELECTs —
        # a read-only dashboard query failing because of write contention it had
        # no reason to participate in. Autocommit scopes each statement to
        # itself, and READ COMMITTED drops the gap locking REPEATABLE READ needs.
        autocommit=True,
        # charset alone gives utf8mb4 + utf8mb4_0900_ai_ci on MySQL 8, which
        # matches every table, so no explicit collation statement is needed.
        charset="utf8mb4",
        # Exactly one, syntactically valid statement. `SET SESSION a=1, SESSION b=2`
        # is NOT valid — the SESSION keyword may not be repeated per assignment —
        # and an init_command that fails makes every connect fail, which reads as
        # a connection timeout rather than a SQL error and is very hard to spot.
        init_command="SET SESSION transaction_isolation='READ-COMMITTED'",
        # Fail fast instead of hanging: without these a network or server-side
        # problem blocks the worker thread for the full OS TCP timeout.
        connect_timeout=5,
        read_timeout=30,
        write_timeout=30,
        cursorclass=pymysql.cursors.DictCursor,
    )
    return conn


class _MySQLRow(dict):
    """Makes MySQL DictCursor rows behave like sqlite3.Row (field access by name)."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)

    def keys(self):
        return super().keys()


def _wrap_mysql_conn(conn):
    """Wrap a pymysql connection so execute() returns rows compatible with sqlite3.Row."""
    original_execute = conn.cursor().__class__.execute

    class WrappedCursor:
        def __init__(self, cursor):
            self._c = cursor

        def execute(self, sql, params=None):
            # Translate SQLite ? placeholders to MySQL %s
            sql = sql.replace("?", "%s")
            # Retry transient lock errors. 1213 = deadlock, 1205 = lock wait
            # timeout; both are advisory "try again" signals from InnoDB rather
            # than real failures, and they show up here because the dashboard
            # reads run alongside the SQS consumers writing the software table.
            # Safe to retry a single statement because the connection is in
            # autocommit mode, so there is no partial transaction to unwind.
            for attempt in range(3):
                try:
                    if params is not None:
                        self._c.execute(sql, params)
                    else:
                        self._c.execute(sql)
                    return self
                except Exception as e:
                    code = e.args[0] if e.args else None
                    if code in (1213, 1205) and attempt < 2:
                        time.sleep(0.15 * (attempt + 1))
                        continue
                    raise
            return self

        def executemany(self, sql, seq):
            sql = sql.replace("?", "%s")
            self._c.executemany(sql, seq)

        def fetchone(self):
            row = self._c.fetchone()
            return _MySQLRow(row) if row else None

        def fetchall(self):
            return [_MySQLRow(r) for r in self._c.fetchall()]

        @property
        def rowcount(self):
            return self._c.rowcount

        @property
        def lastrowid(self):
            return self._c.lastrowid

    class WrappedConn:
        def __init__(self, c):
            self._c = c

        def execute(self, sql, params=None):
            cur = WrappedCursor(self._c.cursor())
            cur.execute(sql, params)
            return cur

        def executescript(self, sql):
            # Split on semicolons and run each statement
            for stmt in sql.split(";"):
                stmt = stmt.strip()
                if stmt:
                    try:
                        self._c.cursor().execute(stmt)
                    except Exception:
                        pass

        def commit(self):
            self._c.commit()

        def rollback(self):
            self._c.rollback()

        def close(self):
            self._c.close()

    return WrappedConn(conn)


# ── SQLite ────────────────────────────────────────────────────────────────────

_default_db = Path.home() / ".sandwalk" / "db.sqlite"
_default_db.parent.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.getenv("DB_PATH", str(_default_db)))


def _get_sqlite():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# ── Public interface ──────────────────────────────────────────────────────────

def get_connection():
    if DB_ENGINE == "mysql":
        return _wrap_mysql_conn(_get_mysql())
    return _get_sqlite()


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def db():
    if DB_ENGINE == "mysql":
        # Acquire semaphore BEFORE opening a connection — blocks if 10 requests
        # are already using the DB, preventing RDS connection exhaustion.
        _DB_SEM.acquire()
        conn = None
        try:
            conn = _wrap_mysql_conn(_get_mysql())
            yield conn
            conn.commit()
        except Exception:
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
            _DB_SEM.release()
    else:
        conn = _get_sqlite()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db():
    """Create tables if not exist. MySQL tables are created by the consumer Lambda."""
    if DB_ENGINE == "mysql":
        # Column migrations against the existing MySQL schema. MySQL implicitly
        # commits DDL, so each ALTER takes effect on its own.
        with db() as conn:
            for ddl in (
                "ALTER TABLE findings ADD COLUMN file_paths TEXT",
                "ALTER TABLE machines ADD COLUMN fda_granted TINYINT(1)",
                "ALTER TABLE machines ADD COLUMN agent_status VARCHAR(20) NOT NULL DEFAULT 'active'",
            ):
                try:
                    conn.execute(ddl)
                except Exception:
                    pass  # column already exists

            # admin_users is owned by THIS service, not the consumer Lambda.
            # Every other MySQL table is created by the Lambda, which is why this
            # branch only ran ALTERs — but the Lambda has no reason to know about
            # dashboard roles, so the table is created here. CREATE TABLE IF NOT
            # EXISTS is safe to run on every start.
            try:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS admin_users (
                        email      VARCHAR(255) PRIMARY KEY,
                        added_by   VARCHAR(255),
                        added_at   VARCHAR(64) NOT NULL
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
                """)
            except Exception as e:
                print(f"WARNING: could not create admin_users: {e}")

            # Seed the bootstrap admin. Without it the first deploy has zero
            # admins and the admin-management UI is itself admin-gated, so
            # nobody could ever grant access. ON DUPLICATE KEY makes it
            # idempotent — re-running never overwrites an edited list.
            _seed = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
            if _seed:
                try:
                    conn.execute(
                        "INSERT INTO admin_users (email, added_by, added_at) "
                        "VALUES (?,'bootstrap',?) "
                        "ON DUPLICATE KEY UPDATE email=email",
                        (_seed, _now_iso()),
                    )
                except Exception as e:
                    print(f"WARNING: could not seed bootstrap admin: {e}")
        return

    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admin_users (
                email      VARCHAR(255) PRIMARY KEY,
                added_by   VARCHAR(255),
                added_at   VARCHAR(64) NOT NULL
            )
        """)

        # Bootstrap. Without a seed the first deploy has zero admins and the
        # admin-management UI is itself admin-gated — nobody could ever grant
        # anyone access. INSERT OR IGNORE / ON DUPLICATE makes it idempotent, so
        # re-running never overwrites a list that has since been edited.
        _seed = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@example.com").strip().lower()
        if _seed:
            try:
                if DB_ENGINE == "mysql":
                    conn.execute(
                        "INSERT INTO admin_users (email, added_by, added_at) "
                        "VALUES (%s,'bootstrap',%s) "
                        "ON DUPLICATE KEY UPDATE email=email",
                        (_seed, _now_iso()),
                    )
                else:
                    conn.execute(
                        "INSERT OR IGNORE INTO admin_users (email, added_by, added_at) "
                        "VALUES (?,'bootstrap',?)",
                        (_seed, _now_iso()),
                    )
            except Exception as e:
                print(f"WARNING: could not seed bootstrap admin: {e}")

        conn.executescript("""
            CREATE TABLE IF NOT EXISTS machines (
                id          TEXT PRIMARY KEY,
                hostname    TEXT NOT NULL,
                username    TEXT NOT NULL,
                os          TEXT NOT NULL,
                os_version  TEXT,
                first_seen  TEXT NOT NULL,
                last_seen   TEXT NOT NULL,
                agent_version TEXT,
                fda_granted INTEGER
            );

            CREATE TABLE IF NOT EXISTS scans (
                id              TEXT PRIMARY KEY,
                machine_id      TEXT NOT NULL REFERENCES machines(id),
                scanned_at      TEXT NOT NULL,
                scope           TEXT NOT NULL DEFAULT 'standard',
                finding_count   INTEGER NOT NULL DEFAULT 0,
                duration_ms     INTEGER
            );

            CREATE TABLE IF NOT EXISTS findings (
                id              TEXT PRIMARY KEY,
                scan_id         TEXT NOT NULL,
                machine_id      TEXT NOT NULL,
                pattern_id      TEXT NOT NULL,
                pattern_name    TEXT NOT NULL,
                severity        TEXT NOT NULL,
                category        TEXT NOT NULL,
                source_type     TEXT NOT NULL DEFAULT 'machine',
                file_path       TEXT NOT NULL,
                line_number     INTEGER,
                value_hash      TEXT NOT NULL,
                value_preview   TEXT NOT NULL,
                context_line    TEXT,
                verified_active INTEGER,
                ssh_has_passphrase INTEGER,
                commit_hash     TEXT,
                commit_author   TEXT,
                commit_date     TEXT,
                first_seen      TEXT NOT NULL,
                last_seen       TEXT NOT NULL,
                status          TEXT NOT NULL DEFAULT 'open',
                remediated_at   TEXT,
                notes           TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_findings_machine ON findings(machine_id);
            CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_findings_value_hash ON findings(value_hash);
            CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(source_type);

            CREATE TABLE IF NOT EXISTS rescan_requests (
                id              TEXT PRIMARY KEY,
                machine_id      TEXT NOT NULL,
                requested_at    TEXT NOT NULL,
                scope           TEXT NOT NULL DEFAULT 'standard',
                status          TEXT NOT NULL DEFAULT 'pending',
                fulfilled_at    TEXT
            );

            -- Kept in step with the MySQL DDL in the consumer Lambda. It had
            -- drifted: status, scan_id, last_seen, removed_at and
            -- has_lifecycle_scripts existed only in MySQL, so any query using
            -- them worked in production and raised "no such column" locally —
            -- which makes the SQLite dev path useless for exactly the queries
            -- most worth testing before deploying.
            CREATE TABLE IF NOT EXISTS software (
                id               TEXT PRIMARY KEY,
                machine_id       TEXT NOT NULL,
                name             TEXT NOT NULL,
                version          TEXT NOT NULL DEFAULT '',
                source           TEXT NOT NULL,
                bundle_identifier TEXT,
                extension_id     TEXT,
                installed_path   TEXT,
                has_lifecycle_scripts INTEGER NOT NULL DEFAULT 0,
                status           TEXT NOT NULL DEFAULT 'installed',
                -- first_seen exists on the MySQL side (added by the consumer's
                -- migration block) but was missing here, so any query using it
                -- worked in production and failed locally — which defeats the
                -- point of having a SQLite dev path at all.
                first_seen       TEXT,
                scan_id          TEXT,
                last_seen        TEXT,
                removed_at       TEXT,
                synced_at        TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sw_machine ON software(machine_id);
            CREATE INDEX IF NOT EXISTS idx_sw_name    ON software(name);
            CREATE INDEX IF NOT EXISTS idx_sw_source  ON software(source);

            CREATE TABLE IF NOT EXISTS launchd_items (
                id         TEXT PRIMARY KEY,
                machine_id TEXT NOT NULL,
                label      TEXT NOT NULL,
                program    TEXT,
                run_at_load INTEGER NOT NULL DEFAULT 0,
                keep_alive  INTEGER NOT NULL DEFAULT 0,
                username   TEXT,
                path       TEXT,
                synced_at  TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_launchd_machine ON launchd_items(machine_id);

            -- The rollup tables the consumer Lambda maintains in production.
            -- They were missing here, so every dashboard aggregate that reads
            -- them -- which is all of them, per tech.md "read the rollup
            -- tables, not software" -- raised locally and, inside a broad
            -- except, surfaced as an empty 200. Mirroring them keeps the
            -- SQLite path able to test the code it exists to test.
            CREATE TABLE IF NOT EXISTS software_rollup (
                machine_id TEXT NOT NULL,
                source     TEXT NOT NULL,
                cnt        INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (machine_id, source)
            );

            CREATE TABLE IF NOT EXISTS software_rollup_machine (
                machine_id TEXT PRIMARY KEY,
                total      INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)
        # Migrations — safe to run on existing DBs
        for ddl in (
            "ALTER TABLE findings ADD COLUMN file_paths TEXT",
            "ALTER TABLE machines ADD COLUMN fda_granted INTEGER",
            "ALTER TABLE machines ADD COLUMN agent_status TEXT NOT NULL DEFAULT 'active'",
            # Bring pre-existing local DBs up to the schema above.
            "ALTER TABLE software ADD COLUMN has_lifecycle_scripts INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE software ADD COLUMN status TEXT NOT NULL DEFAULT 'installed'",
            "ALTER TABLE software ADD COLUMN scan_id TEXT",
            "ALTER TABLE software ADD COLUMN last_seen TEXT",
            "ALTER TABLE software ADD COLUMN removed_at TEXT",
        ):
            try:
                conn.execute(ddl)
            except Exception:
                pass  # column already exists
