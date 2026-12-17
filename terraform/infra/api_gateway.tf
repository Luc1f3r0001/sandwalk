# The API Gateway (shared-backend-api / abcde12345) is shared with another backend service.
# This file manages only sandwalk-specific resources on that API.
# Routes/integrations of other services are NOT managed here.

# ── Sandwalk authorizer ───────────────────────────────────────────────────────

resource "aws_apigatewayv2_authorizer" "sandwalk" {
  api_id                            = data.aws_apigatewayv2_api.shared.id
  authorizer_type                   = "REQUEST"
  name                              = "sandwalk-authorizer"
  authorizer_uri                    = aws_lambda_function.authorizer.invoke_arn
  authorizer_payload_format_version = "2.0"
  authorizer_result_ttl_in_seconds  = 0
  enable_simple_responses           = true
  # Authorization header is used by all agent operations (daemon uploads + CLI commands).
  identity_sources = ["$request.header.Authorization"]
}

# ── Integrations ──────────────────────────────────────────────────────────────

# POST /sandwalk/findings → SQS directly (API GW native integration, returns 200)
resource "aws_apigatewayv2_integration" "findings_sqs" {
  api_id                 = data.aws_apigatewayv2_api.shared.id
  integration_type       = "AWS_PROXY"
  integration_subtype    = "SQS-SendMessage"
  credentials_arn        = aws_iam_role.apigw.arn
  connection_type        = "INTERNET"
  payload_format_version = "1.0"
  timeout_milliseconds   = 10000

  request_parameters = {
    "QueueUrl"    = aws_sqs_queue.findings.url
    "MessageBody" = "$request.body"
  }
}

# GET /sandwalk/config → config Lambda
resource "aws_apigatewayv2_integration" "config" {
  api_id                 = data.aws_apigatewayv2_api.shared.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.config.invoke_arn
  integration_method     = "POST"
  connection_type        = "INTERNET"
  payload_format_version = "2.0"
  timeout_milliseconds   = 15000
}

# POST /sandwalk/inventory → SQS directly (same queue as findings, detected by body structure)
resource "aws_apigatewayv2_integration" "inventory_sqs" {
  api_id                 = data.aws_apigatewayv2_api.shared.id
  integration_type       = "AWS_PROXY"
  integration_subtype    = "SQS-SendMessage"
  credentials_arn        = aws_iam_role.apigw.arn
  connection_type        = "INTERNET"
  payload_format_version = "1.0"
  timeout_milliseconds   = 10000

  request_parameters = {
    "QueueUrl"    = aws_sqs_queue.findings.url
    "MessageBody" = "$request.body"
  }
}

# GET /sandwalk/rescan/pending, POST /sandwalk/rescan/{id}/fulfill → consumer Lambda
resource "aws_apigatewayv2_integration" "consumer" {
  api_id                 = data.aws_apigatewayv2_api.shared.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.consumer.invoke_arn
  integration_method     = "POST"
  connection_type        = "INTERNET"
  payload_format_version = "2.0"
  timeout_milliseconds   = 30000
}

# ── Routes ────────────────────────────────────────────────────────────────────

resource "aws_apigatewayv2_route" "findings" {
  api_id             = data.aws_apigatewayv2_api.shared.id
  route_key          = "POST /sandwalk/findings"
  target             = "integrations/${aws_apigatewayv2_integration.findings_sqs.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.sandwalk.id
}

resource "aws_apigatewayv2_route" "config" {
  api_id             = data.aws_apigatewayv2_api.shared.id
  route_key          = "GET /sandwalk/config"
  target             = "integrations/${aws_apigatewayv2_integration.config.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.sandwalk.id
}

resource "aws_apigatewayv2_route" "inventory" {
  api_id             = data.aws_apigatewayv2_api.shared.id
  route_key          = "POST /sandwalk/inventory"
  target             = "integrations/${aws_apigatewayv2_integration.inventory_sqs.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.sandwalk.id
}

resource "aws_apigatewayv2_route" "rescan_pending" {
  api_id             = data.aws_apigatewayv2_api.shared.id
  route_key          = "GET /sandwalk/rescan/pending"
  target             = "integrations/${aws_apigatewayv2_integration.consumer.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.sandwalk.id
}

resource "aws_apigatewayv2_route" "rescan_fulfill" {
  api_id             = data.aws_apigatewayv2_api.shared.id
  route_key          = "POST /sandwalk/rescan/{id}/fulfill"
  target             = "integrations/${aws_apigatewayv2_integration.consumer.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.sandwalk.id
}
