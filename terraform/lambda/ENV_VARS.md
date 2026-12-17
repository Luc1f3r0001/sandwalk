# Lambda Environment Variables

Sensitive values are in Lambda console only — never committed.

## sandwalk-consumer

| Variable | Value | Notes |
|---|---|---|
| `DB_HOST` | `shared-db.abcdefghijkl.us-east-1.rds.amazonaws.com` | Shared RDS instance |
| `DB_NAME` | `sandwalk` | |
| `DB_PORT` | `3306` | |
| `DB_SECRET_ARN` | `arn:aws:secretsmanager:...` | RDS managed secret |
| `DB_USER` | `dbadmin` | Emergency fallback — Secrets Manager now reachable via VPC endpoint |
| `DB_PASSWORD` | `<secret>` | Emergency fallback — same note |
| `AGENT_KEY` | `<secret>` | Shared key in all agent pkgs |
| `POLICY_ADMIN_KEY` | `<secret>` | Policy write key — dashboard only |
| `CACHE_BUST` | timestamp | Forces environment recycle |

## sandwalk-config

| Variable | Value | Notes |
|---|---|---|
| `S3_BUCKET` | `example-sandwalk-binaries` | |
| `S3_REGION` | `us-east-1` | |
| `PRESIGN_EXPIRY_SECONDS` | `604800` | 7 days |
| `STABLE_VERSION` | `1.3.47` | All non-beta machines |
| `BETA_VERSION` | `1.3.51` | Beta machines track sandwalk-latest.json |
| `POLICY_ADMIN_KEY` | `<secret>` | Must match consumer value |

## SQS / Lambda limits (post-incident fixes)

| Setting | Value | Why |
|---|---|---|
| SQS batch size | 10 | Keeps Lambda processing time manageable |
| SQS max concurrency | 20 | Prevents thundering herd from starving account |
| SQS visibility timeout | 360s | Lambda timeout (300s) + buffer |
| Lambda reserved concurrency | 100 | Hard cap so sandwalk can't take whole account |
| Lambda timeout | 300s | Enough for batch of 10 findings |

## Beta machines (managed via policy JSON, not env vars)

- `00000001` — alice (alice-mbp01)
- `00000002` — bob (bob-mbp02)
- `00000003` — carol (carol-mbp03)
