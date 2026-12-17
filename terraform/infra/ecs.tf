# ── ECS Cluster ───────────────────────────────────────────────────────────────

resource "aws_ecs_cluster" "sandwalk" {
  name = "sandwalk"

  setting {
    name  = "containerInsights"
    value = "disabled"
  }

  tags = { ServiceName = "sandwalk" }
}

# Enable both capacity providers so the service can use FARGATE_SPOT.
# FARGATE is kept as a fallback (base=1) so a replacement task always
# starts even if Spot capacity is temporarily unavailable.
resource "aws_ecs_cluster_capacity_providers" "sandwalk" {
  cluster_name       = aws_ecs_cluster.sandwalk.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
    base              = 0
  }
}

# ── CloudWatch log group for ECS (task definition references it) ──────────────

resource "aws_cloudwatch_log_group" "ecs" {
  name              = "/ecs/sandwalk"
  retention_in_days = 365

  tags = { ServiceName = "sandwalk" }
}

# ── Task Definition ───────────────────────────────────────────────────────────

resource "aws_ecs_task_definition" "sandwalk" {
  family                   = "sandwalk"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_task.arn

  container_definitions = jsonencode([
    {
      name      = "sandwalk-dashboard"
      image     = "${aws_ecr_repository.dashboard.repository_url}:${var.dashboard_image_tag}"
      essential = true

      portMappings = [
        { containerPort = 8000, hostPort = 8000, protocol = "tcp" }
      ]

      environment = [
        { name = "DB_ENGINE", value = "mysql" },
        { name = "DB_HOST", value = var.db_host },
        { name = "DB_PORT", value = "3306" },
        { name = "DB_USER", value = var.sandwalk_db_user },
        { name = "DB_NAME", value = var.db_name },
        { name = "GOOGLE_ALLOWED_DOMAIN", value = "example.com" },
        { name = "BASE_URL", value = var.dashboard_base_url },
        # DB credentials are NOT passed here. The container fetches them from
        # Secrets Manager at runtime (see server/database.py). The RDS master
        # password is AWS-managed and rotates every 7 days, so a value baked
        # into the task definition goes stale on its own: on 2026-08-24 that
        # produced "1045 Access denied" on every newly started task, an endless
        # container restart loop, and three failed deploys. Passing the ARN
        # instead means a rotation needs no redeploy — and the password stops
        # appearing in plaintext in the task definition and in tfvars.
        { name = "DB_SECRET_ARN", value = var.db_secret_arn },
        # Explicit, not left to the server's default. The server refuses to
        # start if ADMIN_PASSWORD is set while APP_ENV is anything but "local",
        # so this line is what makes a stray password a crash instead of a
        # silently-accepted backdoor.
        { name = "APP_ENV", value = "prod" },
        { name = "GOOGLE_CLIENT_ID", value = var.google_client_id },
        # Seeds admin_users on first run. Idempotent — re-running never
        # overwrites a list that has since been edited from Settings.
        { name = "BOOTSTRAP_ADMIN_EMAIL", value = var.bootstrap_admin_email },
      ]

      # Injected by the ECS agent at container start using the EXECUTION role
      # (not the task role — that distinction cost a full outage on 2026-08-24
      # when GetSecretValue was granted to the wrong one).
      #
      # These were plaintext `environment` entries, readable by anyone with
      # ecs:DescribeTaskDefinition. That matters most for SECRET_KEY: it signs
      # session cookies AND CLI API tokens, so reading it is enough to forge an
      # admin token for any address in admin_users — bypassing SSO and MFA
      # entirely. DescribeTaskDefinition now returns only these ARNs.
      secrets = [
        { name = "SECRET_KEY", valueFrom = "${aws_secretsmanager_secret.app.arn}:SECRET_KEY::" },
        { name = "GOOGLE_CLIENT_SECRET", valueFrom = "${aws_secretsmanager_secret.app.arn}:GOOGLE_CLIENT_SECRET::" },
      ]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.ecs.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "sandwalk"
        }
      }
    }
  ])

  tags = { ServiceName = "sandwalk" }

  lifecycle {
    # container_definitions is now managed by var.dashboard_image_tag.
    # Update that variable and run terraform apply to deploy a new build.
  }
}

# ── ECS Service ───────────────────────────────────────────────────────────────

resource "aws_ecs_service" "sandwalk" {
  name            = "sandwalk"
  cluster         = aws_ecs_cluster.sandwalk.id
  task_definition = aws_ecs_task_definition.sandwalk.arn
  desired_count   = 1

  # Use FARGATE_SPOT (~69% cheaper on vCPU) — the dashboard is stateless and
  # internal, so a 2-min Spot interruption is acceptable.
  #
  # This previously read FARGATE weight=0 base=1, intending FARGATE as a
  # fallback. `base` does not mean that: it reserves the FIRST n tasks for that
  # provider, and weight only distributes what is left over. With
  # desired_count=1 the base consumed the only task, so every task ran
  # On-Demand and the weight=100 on SPOT was never reached — verified against
  # the running task, which reported capacityProviderName=FARGATE.
  #
  # weight 100:1 puts effectively everything on Spot while keeping FARGATE in
  # the strategy, so ECS can still place a task if Spot capacity is refused.
  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 100
    base              = 0
  }
  capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
    base              = 0
  }

  network_configuration {
    subnets          = [data.aws_subnet.private_a.id, data.aws_subnet.private_b.id]
    security_groups  = [data.aws_security_group.ecs.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.sandwalk.arn
    container_name   = "sandwalk-dashboard"
    container_port   = 8000
  }

  # Tasks launched by this service inherit NOTHING by default — the running
  # task carried zero tags. That is not just a hygiene gap: Fargate vCPU and
  # GB-hours are billed against the TASK, so untagged tasks make Sandwalk's
  # compute spend invisible to any tag-filtered cost report. It is why ECS never
  # appeared in the sandwalk cost breakdown despite the service running 24/7.
  #
  # SERVICE (not TASK_DEFINITION) because both carry identical tags and this
  # keeps the source of truth in one place.
  propagate_tags          = "SERVICE"
  enable_ecs_managed_tags = true

  tags = { ServiceName = "sandwalk" }

  lifecycle {
    ignore_changes = [desired_count]
  }
}
