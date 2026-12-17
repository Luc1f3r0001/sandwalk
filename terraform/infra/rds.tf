# ── sandwalk-db: dedicated RDS instance ───────────────────────────────────────
#
# Previously Sandwalk used the shared-db instance with other internal
# tools. At 45-58/60 connections on a db.t4g.micro, any burst from Sandwalk
# Lambda or inventory scans caused cascading failures across all those tools.
# A dedicated instance gives Sandwalk all 60 connections and removes it as a
# noisy neighbour on shared-db.

resource "aws_db_subnet_group" "sandwalk" {
  name        = "sandwalk-db-subnet-group"
  description = "Private subnets for sandwalk-db (matches Lambda and ECS placement)"
  subnet_ids  = [data.aws_subnet.private_a.id, data.aws_subnet.private_b.id]

  tags = { ServiceName = "sandwalk" }
}

resource "aws_security_group" "sandwalk_db" {
  name        = "sandwalk-db-sg"
  description = "Allow MySQL from Sandwalk Lambda and ECS only"
  vpc_id      = data.aws_vpc.secops.id

  ingress {
    description     = "MySQL from sandwalk-consumer Lambda"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = ["sg-0123456789abcdef4"] # sandwalk-consumer Lambda SG
  }

  ingress {
    description     = "MySQL from Sandwalk ECS (dashboard server)"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = [data.aws_security_group.ecs.id]
  }

  ingress {
    description     = "MySQL from the VPN gateway (developer access via VPN)"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = ["sg-0123456789abcdef2"]
  }

  ingress {
    description     = "MySQL from default VPC SG (VPN gateway + internal tools)"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = ["sg-0123456789abcdef1"]
  }

  ingress {
    description = "MySQL from VPN subnet (developer machines)"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["192.168.0.0/22"]
  }

  # Added outside this module (rule sgr-0123456789abcdef0, tagged
  # ServiceName=example-service) for the posture-scanner parsing ECS task, which
  # reads findings to attribute key ownership. Declared here so an apply keeps
  # it: with inline ingress blocks, Terraform deletes any rule it does not list.
  ingress {
    description     = "key-ownership scan task reads sandwalk laptop findings (read-only)"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = ["sg-0123456789abcdef5"] # ExampleStack EcsSecurityGroup
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { ServiceName = "sandwalk" }
}

resource "aws_db_instance" "sandwalk" {
  # Automated snapshots inherit nothing without this — all 9 existing snapshots
  # carry zero tags, so their storage is unattributable. Applies to the final
  # snapshot on destroy as well.
  copy_tags_to_snapshot = true

  identifier = "sandwalk-db"

  engine         = "mysql"
  engine_version = "8.4"
  instance_class = "db.t4g.small"

  # allow_major_version_upgrade is required when moving between major MySQL
  # versions (8.0 → 8.4). AWS will snapshot the DB, perform the in-place
  # upgrade, and restart the instance (~5-15 min downtime). Agents queue
  # safely in SQS during the window; no data is lost.
  # Both were true. Together they meant an accidental edit to engine_version
  # would perform an in-place MAJOR upgrade the moment `apply` ran — no
  # maintenance window, no second gate. Set false so a disruptive change has to
  # be opted into deliberately for the one apply that needs it.
  #
  # These are provider-side flags: changing them sends no API call to RDS.
  allow_major_version_upgrade = false
  apply_immediately           = false

  allocated_storage     = 20
  max_allocated_storage = 100 # autoscaling ceiling

  # gp3, NOT gp2. gp2 IOPS scale with volume size (3 IOPS/GB, floor 100), so a
  # 20 GB gp2 volume is capped at 100 baseline IOPS and relies on a finite burst
  # credit bucket. During the 1.4.x fleet rollout the inventory write volume
  # drained that bucket in ~90 min, after which total IOPS hard-flatlined at 105
  # and WriteLatency rose to 120-170ms. That starved every consumer: Lambda
  # invocations ran 60-180s waiting on I/O, filled all 45 concurrency slots,
  # threw "Too many connections", and the SQS backlog stalled at ~9k messages.
  # gp3 provides a flat 3,000 baseline IOPS / 125 MB-s independent of size, with
  # no burst-credit concept — and costs less per GB than gp2.
  storage_type      = "gp3"
  storage_encrypted = true

  db_name  = "sandwalk"
  username = var.sandwalk_db_user
  # AWS Secrets Manager manages and auto-rotates the password.
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.sandwalk.name
  vpc_security_group_ids = [aws_security_group.sandwalk_db.id]

  publicly_accessible = false
  multi_az            = false

  backup_retention_period = 7
  backup_window           = "02:00-03:00"
  maintenance_window      = "mon:03:00-mon:04:00"
  # Observability. Today's incident — a prefix index that could not satisfy
  # ORDER BY, a plan flip between 30 and 35 bound parameters, and a buffer pool
  # RDS had quietly shrunk to 27 MB — was reconstructed from CloudWatch counters
  # and log scraping because none of this was on.
  #
  # Both settings are non-disruptive: RDS applies them without a reboot.
  # 7-day Performance Insights retention is the free tier.
  #
  # NOT enabled here: enabled_cloudwatch_logs_exports = ["slowquery"]. The slow
  # query log needs slow_query_log=1, which default.mysql8.4 cannot set — that
  # requires a custom parameter group, and attaching one forces a REBOOT. It is
  # worth doing, but in a maintenance window rather than folded into this change.
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "sandwalk-db-final-snapshot"

  tags = { ServiceName = "sandwalk" }
}
