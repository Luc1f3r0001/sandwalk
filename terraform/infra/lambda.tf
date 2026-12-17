# ── sandwalk-authorizer ───────────────────────────────────────────────────────

# Terraform packages the authorizer and config code, like the consumer. They
# were "deployed via manual zip upload" with ignore_changes on the code, so a
# change made outside Terraform never showed in a plan — and the config
# Lambda decides what every agent installs.
data "archive_file" "authorizer" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda/authorizer"
  output_path = "${path.module}/../lambda/authorizer-build.zip"
  excludes    = ["__pycache__", "__pycache__/*"]
}

data "archive_file" "config" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda/config"
  output_path = "${path.module}/../lambda/config-build.zip"
  excludes    = ["__pycache__", "__pycache__/*"]
}

resource "aws_lambda_function" "authorizer" {
  function_name    = "sandwalk-authorizer"
  role             = aws_iam_role.authorizer.arn
  runtime          = "python3.13"
  handler          = "lambda_function.lambda_handler"
  memory_size      = 128
  timeout          = 3
  architectures    = ["arm64"]
  filename         = data.archive_file.authorizer.output_path
  source_code_hash = data.archive_file.authorizer.output_base64sha256

  environment {
    variables = {
      SANDWALK_AUTH_TOKEN          = var.agent_key
      SANDWALK_AUTH_TOKEN_PREVIOUS = var.agent_key_previous
    }
  }

  tags = { ServiceName = "sandwalk" }
}

# ── sandwalk-config ───────────────────────────────────────────────────────────

resource "aws_lambda_function" "config" {
  function_name    = "sandwalk-config"
  role             = aws_iam_role.config_lambda.arn
  runtime          = "python3.13"
  handler          = "lambda_function.lambda_handler"
  memory_size      = 128
  timeout          = 10
  architectures    = ["arm64"]
  filename         = data.archive_file.config.output_path
  source_code_hash = data.archive_file.config.output_base64sha256

  environment {
    variables = {
      S3_BUCKET              = aws_s3_bucket.binaries.id
      S3_REGION              = var.aws_region
      STABLE_VERSION         = var.stable_version
      PRESIGN_EXPIRY_SECONDS = tostring(var.presign_expiry_seconds)
    }
  }

  tags = { ServiceName = "sandwalk" }

  # STABLE_VERSION must not name a package before it is uploaded (see the
  # rollout object in s3.tf).
  depends_on = [aws_s3_object.agent_pkg, aws_s3_object.agent_pkg_sig]
}

# ── sandwalk-consumer ─────────────────────────────────────────────────────────

# Terraform builds the deployment package itself, so `terraform apply` IS the
# deploy. excludes drops the vendored build artefacts (18 stale hand-rolled zips
# sit in this directory) and Python bytecode, which would otherwise churn the
# hash on every run and make every plan show a spurious code change.
data "archive_file" "consumer" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda/consumer"
  output_path = "${path.module}/../lambda/consumer-build.zip"
  excludes    = ["sandwalk-consumer-*.zip", "consumer-build.zip", "__pycache__", "__pycache__/*"]
}

resource "aws_lambda_function" "consumer" {
  function_name    = "sandwalk-consumer"
  role             = aws_iam_role.consumer.arn
  runtime          = "python3.13"
  handler          = "lambda_function.lambda_handler"
  memory_size      = 256
  timeout          = 300
  architectures    = ["arm64"]
  filename         = data.archive_file.consumer.output_path
  source_code_hash = data.archive_file.consumer.output_base64sha256
  # 45 = DB max(60) − ECS semaphore(10) − 5 headroom.
  # Lambda(SQS 15 + HTTP N) + ECS(10) must stay under 60 DB connections.
  reserved_concurrent_executions = 45

  environment {
    variables = {
      DB_HOST            = var.db_host
      DB_USER            = var.db_user
      DB_NAME            = var.db_name
      DB_PORT            = "3306"
      DB_SECRET_ARN      = var.db_secret_arn
      AGENT_KEY          = var.agent_key
      AGENT_KEY_PREVIOUS = var.agent_key_previous
      POLICY_ADMIN_KEY   = var.policy_admin_key
      FINDINGS_QUEUE_URL = aws_sqs_queue.findings.url

      # ── key-list reap controls ──────────────────────────────────────────
      # Reaping is allowed ONLY for agents at or above this version. Every
      # older agent still inserts and resurrects but can never delete a row,
      # which is what bounds the blast radius to the beta cohort. This is the
      # control that does not depend on the agent behaving correctly, so it is
      # the one that matters — raise it deliberately, never as a side effect
      # of shipping an agent.
      REAP_MIN_AGENT_VERSION = var.reap_min_agent_version
      # A correct reconcile removes a handful of rows. Removing most of a
      # source means the agent's view was truncated, not that the software
      # vanished — refuse and log loudly instead.
      REAP_MAX_FRACTION = var.reap_max_fraction
      REAP_MIN_ABSOLUTE = var.reap_min_absolute

      # ── archive (phase 2) ───────────────────────────────────────────────
      # Off by default. Reaping only flips status='removed'; the row and all of
      # software's secondary indexes stay resident, so it frees no memory.
      # Moving rows to software_archive is what shrinks the working set — and
      # unlike a hard DELETE it keeps the history the per-machine Removed tab
      # and Impact history both read.
      ARCHIVE_ENABLED = var.archive_enabled ? "1" : "0"
      # Rows settle at status='removed' for this long before they are eligible
      # to move. Resurrection is common in the first day or two after a
      # transient collector failure, and an in-table UPDATE is far cheaper than
      # a cross-table move you would immediately undo.
      ARCHIVE_AFTER_DAYS = var.archive_after_days
    }
  }

  # Consumer Lambda must be in the VPC to reach RDS (sandwalk-db is VPC-internal).
  # Without this block Terraform removes vpc_config and the Lambda can no longer
  # connect to MySQL — all agent uploads fail with "connection timed out".
  vpc_config {
    subnet_ids         = ["subnet-0123456789abcdef1", "subnet-0123456789abcdef2"]
    security_group_ids = [data.aws_security_group.lambda_vpn.id]
  }

  tags = { ServiceName = "sandwalk" }

  # No ignore_changes. Code and environment are BOTH managed here now: the
  # archive_file data source rebuilds the zip from source_dir and terraform
  # compares its hash, so `terraform apply` is the deploy. Previously
  # `ignore_changes = [filename, source_code_hash, environment]` meant every
  # code push and every env var had to be set with `aws lambda update-*`,
  # which is exactly the out-of-band drift this removes.
}

# Disable automatic retries — failed findings payloads must not be double-processed.
resource "aws_lambda_function_event_invoke_config" "consumer" {
  function_name          = aws_lambda_function.consumer.function_name
  maximum_retry_attempts = 0
}

# ── SQS → consumer event source mapping ──────────────────────────────────────

resource "aws_lambda_event_source_mapping" "sqs_to_consumer" {
  event_source_arn                   = aws_sqs_queue.findings.arn
  function_name                      = aws_lambda_function.consumer.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 5
  function_response_types            = ["ReportBatchItemFailures"]

  scaling_config {
    # Connection budget against sandwalk-db max_connections=60:
    #   SQS consumers  20  (this setting)
    #   HTTP consumers  ~2  (rescan polls; sub-100ms each on gp3 storage)
    #   ECS dashboard  10  (BoundedSemaphore in server/database.py)
    #   headroom       28
    # AWS requires maximum_concurrency >= 2.
    maximum_concurrency = 10
  }
}
