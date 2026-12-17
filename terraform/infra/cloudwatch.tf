# Lambda log groups are auto-created by AWS on first invocation but have no
# retention or tags. Managing them here adds retention and the standard tag set.

resource "aws_cloudwatch_log_group" "lambda_authorizer" {
  name              = "/aws/lambda/sandwalk-authorizer"
  retention_in_days = 365

  tags = { ServiceName = "sandwalk" }
}

resource "aws_cloudwatch_log_group" "lambda_config" {
  name              = "/aws/lambda/sandwalk-config"
  retention_in_days = 365

  tags = { ServiceName = "sandwalk" }
}

resource "aws_cloudwatch_log_group" "lambda_consumer" {
  name              = "/aws/lambda/sandwalk-consumer"
  retention_in_days = 365

  tags = { ServiceName = "sandwalk" }
}

# /ecs/sandwalk is managed in ecs.tf alongside the task definition that references it.
