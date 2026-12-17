output "sqs_queue_url" {
  description = "SQS findings queue URL — set as FINDINGS_QUEUE_URL in consumer Lambda"
  value       = aws_sqs_queue.findings.url
}

output "sqs_queue_arn" {
  description = "SQS findings queue ARN"
  value       = aws_sqs_queue.findings.arn
}

output "ecr_repository_url" {
  description = "ECR repository URL — used in docker push and ECS task definition"
  value       = aws_ecr_repository.dashboard.repository_url
}

output "s3_bucket_name" {
  description = "S3 bucket for agent binaries and policy config"
  value       = aws_s3_bucket.binaries.id
}

output "ecs_cluster_name" {
  description = "ECS cluster name"
  value       = aws_ecs_cluster.sandwalk.name
}

output "consumer_lambda_arn" {
  description = "Consumer Lambda ARN"
  value       = aws_lambda_function.consumer.arn
}

output "authorizer_id" {
  description = "API Gateway authorizer ID for sandwalk routes"
  value       = aws_apigatewayv2_authorizer.sandwalk.id
}

output "api_gateway_endpoint" {
  description = "API Gateway invoke URL"
  value       = data.aws_apigatewayv2_api.shared.api_endpoint
}

output "sandwalk_db_endpoint" {
  description = "sandwalk-db RDS hostname — update secrets.tfvars db_host after migration"
  value       = aws_db_instance.sandwalk.address
}

output "sandwalk_db_secret_arn" {
  description = "Secrets Manager ARN for sandwalk-db auto-rotated credentials — update secrets.tfvars db_secret_arn after migration"
  value       = aws_db_instance.sandwalk.master_user_secret[0].secret_arn
  sensitive   = true
}
