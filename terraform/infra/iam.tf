# ── sandwalk-authorizer-role ─────────────────────────────────────────────────

resource "aws_iam_role" "authorizer" {
  name = "sandwalk-authorizer-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy_attachment" "authorizer_basic" {
  role       = aws_iam_role.authorizer.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# ── sandwalk-config-role ──────────────────────────────────────────────────────

resource "aws_iam_role" "config_lambda" {
  name = "sandwalk-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy_attachment" "config_basic" {
  role       = aws_iam_role.config_lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Read-only, deliberately. Agents install what this bucket serves, so a role
# that can write it can put code on every Mac. Writes go through Terraform,
# by a person, and CloudTrail records them (cloudtrail.tf).
resource "aws_iam_role_policy" "config_s3_rw" {
  name = "sandwalk-s3-policy-rw"
  role = aws_iam_role.config_lambda.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${aws_s3_bucket.binaries.arn}/*"]
    }]
  })
}

# ── sandwalk-consumer-role ────────────────────────────────────────────────────

resource "aws_iam_role" "consumer" {
  name = "sandwalk-consumer-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy_attachment" "consumer_sqs" {
  role       = aws_iam_role.consumer.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole"
}

resource "aws_iam_role_policy_attachment" "consumer_vpc" {
  role       = aws_iam_role.consumer.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

# The AWS-managed AWSSecretsManagerClientReadOnlyAccess this replaces granted
# secretsmanager:GetSecretValue on "arn:aws:secretsmanager:*:*:secret:*" plus
# ListSecrets on "*" — every secret in a SHARED security account, including other
# services' credentials.
#
# The Lambda calls exactly one API against one secret (_get_credentials →
# get_secret_value on DB_SECRET_ARN), so that is all it gets.
#
# The kms:Decrypt statement is belt-and-braces: the RDS managed master password
# secret has KmsKeyId=null, meaning the AWS-managed aws/secretsmanager key,
# whose key policy already permits account principals — so no explicit grant is
# strictly required. It is included, conditioned on ViaService, so that moving
# the secret to a customer-managed key later cannot silently break ingest.
resource "aws_iam_role_policy" "consumer_secrets_read" {
  name = "sandwalk-consumer-secrets-read"
  role = aws_iam_role.consumer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["secretsmanager:GetSecretValue"]
        # Scoped to the RDS credential ALONE. The consumer Lambda has no
        # business reading dashboard application secrets.
        Resource = [var.db_secret_arn]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = "*"
        Condition = {
          StringLike = {
            "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com"
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy" "consumer_s3" {
  name = "sandwalk-s3-policy-access"
  role = aws_iam_role.consumer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${aws_s3_bucket.binaries.arn}/*"]
    }]
  })
}

# Allows the consumer Lambda to re-enqueue inventory messages back to SQS.
resource "aws_iam_role_policy" "consumer_sqs_send" {
  name = "sandwalk-sqs-send"
  role = aws_iam_role.consumer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sqs:SendMessage"
      Resource = aws_sqs_queue.findings.arn
    }]
  })
}

# ── sandwalk-apigw-role ───────────────────────────────────────────────────────
# Assumed by API Gateway to forward findings/inventory directly to SQS.

resource "aws_iam_role" "apigw" {
  name = "sandwalk-apigw-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "apigateway.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy" "apigw_sqs" {
  name = "sandwalk-apigw-sqs-send"
  role = aws_iam_role.apigw.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sqs:SendMessage"
      Resource = aws_sqs_queue.findings.arn
    }]
  })
}

# ── sandwalk-ecs-execution-role ───────────────────────────────────────────────
# Used by ECS to pull the ECR image and write CloudWatch logs.

resource "aws_iam_role" "ecs_execution" {
  name = "sandwalk-ecs-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy_attachment" "ecs_execution_policy" {
  role       = aws_iam_role.ecs_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# Allows the execution role to read Secrets Manager for any injected secrets.
resource "aws_iam_role_policy" "ecs_secrets_read" {
  name = "sandwalk-ecs-secrets-read"
  role = aws_iam_role.ecs_execution.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["secretsmanager:GetSecretValue"]
      # The RDS credential and the application secrets. The EXECUTION role is
      # what the ECS agent uses to resolve a `secrets` block — granting the TASK
      # role instead yields ResourceInitializationError and the container never
      # starts. That precise mix-up caused an outage on 2026-08-24.
      Resource = [
        var.db_secret_arn,
        aws_secretsmanager_secret.app.arn,
      ]
    }]
  })
}

# The TASK role, not the execution role, is what the container's own code uses.
#
# The execution role above lets the ECS agent inject secrets declared in the
# task definition's `secrets:` block. It does NOT cover boto3 calls made from
# inside the container — those assume the task role. server/database.py fetches
# the DB credentials itself at runtime (so a 7-day rotation needs no redeploy),
# so the grant has to live here as well.
resource "aws_iam_role_policy" "ecs_task_secrets_read" {
  name = "sandwalk-ecs-task-secrets-read"
  role = aws_iam_role.ecs_task.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = [var.db_secret_arn]
    }]
  })
}

# ── sandwalk-ecs-task-role ────────────────────────────────────────────────────
# Runtime permissions used by the running dashboard container.

resource "aws_iam_role" "ecs_task" {
  name = "sandwalk-ecs-task-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { ServiceName = "sandwalk" }
}

resource "aws_iam_role_policy" "ecs_task_s3" {
  name = "sandwalk-s3-policy-rw"
  role = aws_iam_role.ecs_task.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${aws_s3_bucket.binaries.arn}/*"]
    }]
  })
}

# ── Lambda permission for API Gateway to invoke authorizer ────────────────────

resource "aws_lambda_permission" "apigw_invoke_authorizer" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.authorizer.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${data.aws_apigatewayv2_api.shared.execution_arn}/*"
}

resource "aws_lambda_permission" "apigw_invoke_config" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.config.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${data.aws_apigatewayv2_api.shared.execution_arn}/*"
}

resource "aws_lambda_permission" "apigw_invoke_consumer" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.consumer.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${data.aws_apigatewayv2_api.shared.execution_arn}/*"
}
