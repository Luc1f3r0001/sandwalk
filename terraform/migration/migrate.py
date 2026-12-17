#!/usr/bin/env python3
"""
sandwalk-db migration: shared-db → sandwalk-db

Copies all sandwalk tables from the shared database (shared-db) to the new dedicated
sandwalk-db. Run AFTER `terraform apply` has created the sandwalk-db instance
and BEFORE updating secrets.tfvars with the new db_host.

Usage:
    # 1. Get sandwalk-db endpoint from Terraform output:
    #    terraform output sandwalk_db_endpoint
    #
    # 2. Get new DB credentials from Secrets Manager:
    #    aws secretsmanager get-secret-value \
    #      --secret-id $(terraform output -raw sandwalk_db_secret_arn) \
    #      --query SecretString --output text
    #
    # 3. Run this script:
    #    python3 migrate.py \
    #      --src-host shared-db.abcdefghijkl.us-east-1.rds.amazonaws.com \
    #      --src-user dbadmin \
    #      --src-password <shared-db-password> \
    #      --dst-host <sandwalk-db-endpoint-from-terraform-output> \
    #      --dst-user sandwalkroot \
    #      --dst-password <sandwalk-db-password-from-secrets-manager>

import argparse
import sys
import pymysql
import pymysql.cursors

TABLES = [
    # Core tables — order matters for FK constraints
    "machines",
    "scans",
    "findings",
    "rescan_requests",
    "software",
    "launchd_items",
]


def connect(host, user, password, db="sandwalk"):
    return pymysql.connect(
        host=host, port=3306, user=user, password=password,
        database=db, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False,
    )


def row_count(conn, table):
    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS n FROM `{table}`")
        return cur.fetchone()["n"]


def migrate_table(src_conn, dst_conn, table, batch_size=500):
    print(f"  → {table}: ", end="", flush=True)

    with src_conn.cursor() as cur:
        cur.execute(f"SELECT * FROM `{table}`")
        rows = cur.fetchall()

    if not rows:
        print("empty, skipped")
        return 0

    cols = list(rows[0].keys())
    placeholders = ", ".join(["%s"] * len(cols))
    col_names = ", ".join([f"`{c}`" for c in cols])
    sql = (
        f"INSERT INTO `{table}` ({col_names}) VALUES ({placeholders}) "
        f"ON DUPLICATE KEY UPDATE {', '.join(f'`{c}`=VALUES(`{c}`)' for c in cols)}"
    )

    with dst_conn.cursor() as cur:
        for i in range(0, len(rows), batch_size):
            batch = rows[i:i + batch_size]
            cur.executemany(sql, [list(r.values()) for r in batch])
    dst_conn.commit()

    print(f"{len(rows):,} rows")
    return len(rows)


def verify(src_conn, dst_conn, table):
    src_n = row_count(src_conn, table)
    dst_n = row_count(dst_conn, table)
    ok = src_n == dst_n
    status = "✅" if ok else "❌"
    print(f"  {status} {table}: src={src_n:,}  dst={dst_n:,}")
    return ok


def main():
    p = argparse.ArgumentParser(description="Migrate sandwalk tables from shared-db to sandwalk-db")
    p.add_argument("--src-host", required=True)
    p.add_argument("--src-user", default="dbadmin")
    p.add_argument("--src-password", required=True)
    p.add_argument("--dst-host", required=True)
    p.add_argument("--dst-user", default="sandwalkroot")
    p.add_argument("--dst-password", required=True)
    p.add_argument("--dry-run", action="store_true", help="Count rows only, don't copy")
    args = p.parse_args()

    print(f"\nConnecting to source: {args.src_host}")
    src = connect(args.src_host, args.src_user, args.src_password)
    print(f"Connecting to destination: {args.dst_host}")
    dst = connect(args.dst_host, args.dst_user, args.dst_password)

    if args.dry_run:
        print("\nDRY RUN — row counts only:")
        for t in TABLES:
            try:
                n = row_count(src, t)
                print(f"  {t}: {n:,} rows")
            except Exception as e:
                print(f"  {t}: ERROR — {e}")
        src.close(); dst.close()
        return

    print("\nMigrating tables:")
    # Disable FK checks on destination during load
    with dst.cursor() as cur:
        cur.execute("SET FOREIGN_KEY_CHECKS=0")
    dst.commit()

    total = 0
    for table in TABLES:
        try:
            total += migrate_table(src, dst, table)
        except Exception as e:
            print(f"  ❌ {table}: FAILED — {e}")
            dst.rollback()
            dst.close(); src.close()
            sys.exit(1)

    # Re-enable FK checks
    with dst.cursor() as cur:
        cur.execute("SET FOREIGN_KEY_CHECKS=1")
    dst.commit()

    print(f"\nMigrated {total:,} rows total.")
    print("\nVerifying row counts:")
    all_ok = all(verify(src, dst, t) for t in TABLES)

    src.close(); dst.close()

    if all_ok:
        print("\n✅ Migration complete. Next steps:")
        print("   1. Update secrets.tfvars:")
        print(f"      db_host       = \"<sandwalk-db-endpoint>\"")
        print(f"      db_secret_arn = \"<sandwalk_db_secret_arn from terraform output>\"")
        print(f"      db_user       = \"sandwalkroot\"")
        print("   2. terraform apply  — redeploys Lambda + ECS pointing to sandwalk-db")
        print("   3. Verify agents are uploading successfully")
        print("   4. Drop the sandwalk schema from shared-db:")
        print("      mysql> DROP DATABASE sandwalk;  -- on shared-db only")
    else:
        print("\n❌ Row count mismatch — do NOT switch to sandwalk-db yet.")
        sys.exit(1)


if __name__ == "__main__":
    main()
