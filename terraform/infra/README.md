# Sandwalk — Terraform

Codifies all AWS resources for the Sandwalk endpoint security agent.

## Structure

| File | What it manages |
|---|---|
| `main.tf` | Provider, common tags, data sources for shared resources |
| `variables.tf` | All configurable values and secrets |
| `s3.tf` | `example-sandwalk-binaries` S3 bucket |
| `ecr.tf` | `sandwalk-dashboard` ECR repository + lifecycle policy |
| `sqs.tf` | `sandwalk-findings-queue` SQS queue + queue policy |
| `iam.tf` | All 5 IAM roles and their inline/attached policies |
| `lambda.tf` | 3 Lambda functions + SQS event source mapping |
| `api_gateway.tf` | Sandwalk authorizer, integrations, and routes on shared API GW |
| `ecs.tf` | ECS cluster, task definition, Fargate service |
| `cloudwatch.tf` | Lambda log groups with 30-day retention and tags |
| `outputs.tf` | Key resource identifiers |

## Shared resources (data sources, not managed)

These exist in the account and are referenced but NOT owned by this Terraform:

- **API Gateway `abcde12345`** (`shared-backend-api`) — shared with another backend service. Only sandwalk-specific routes, integrations, and the sandwalk authorizer are managed here.
- **RDS `shared-db`** — shared MySQL instance. Sandwalk uses the `sandwalk` database/schema.
- **VPC `vpc-0123456789abcdef0`** — pre-existing secops VPC.

## Tag audit

All sandwalk-owned resources carry these 6 tags:

| Key | Value |
|---|---|
| CostCenter | security |
| Environment | prod |
| Group | security |
| Pod | security |
| ServiceName | _per resource_ |
| Tool | sandwalk |

### Gaps found in current live resources

| Resource | Gap |
|---|---|
| `shared-db` RDS | Missing `Tool = "sandwalk"` — shared DB, may be intentional |
| `/aws/lambda/sandwalk-*` log groups | No tags at all, no retention set (never expiry) |

The CloudWatch log groups are fixed in `cloudwatch.tf` — once applied they will have all 6 tags and 30-day retention.

## Usage

```bash
# First time — initialize and import existing resources
terraform init

# Check what would change against live state
terraform plan -var-file=secrets.tfvars

# Apply (when ready)
terraform apply -var-file=secrets.tfvars
```

### secrets.tfvars (gitignored — never commit)

```hcl
agent_key              = "..."
policy_admin_key       = "..."
db_password            = "..."
db_secret_arn          = "..."
google_client_id       = "..."
google_client_secret   = "..."
dashboard_secret_key   = "..."
```

## Importing existing resources

Since all resources were created manually, run `terraform import` before the first `apply`:

```bash
terraform import aws_s3_bucket.binaries example-sandwalk-binaries
terraform import aws_ecr_repository.dashboard sandwalk-dashboard
terraform import aws_sqs_queue.findings https://sqs.us-east-1.amazonaws.com/123456789012/sandwalk-findings-queue
terraform import aws_lambda_function.authorizer sandwalk-authorizer
terraform import aws_lambda_function.config sandwalk-config
terraform import aws_lambda_function.consumer sandwalk-consumer
terraform import aws_iam_role.authorizer sandwalk-authorizer-role
terraform import aws_iam_role.config_lambda sandwalk-config-role
terraform import aws_iam_role.consumer sandwalk-consumer-role
terraform import aws_iam_role.apigw sandwalk-apigw-role
terraform import aws_iam_role.ecs_execution sandwalk-ecs-execution-role
terraform import aws_iam_role.ecs_task sandwalk-ecs-task-role
terraform import aws_ecs_cluster.sandwalk arn:aws:ecs:us-east-1:123456789012:cluster/sandwalk
terraform import aws_ecs_service.sandwalk arn:aws:ecs:us-east-1:123456789012:service/sandwalk/sandwalk
terraform import aws_ecr_repository.dashboard sandwalk-dashboard
terraform import aws_cloudwatch_log_group.lambda_authorizer /aws/lambda/sandwalk-authorizer
terraform import aws_cloudwatch_log_group.lambda_config /aws/lambda/sandwalk-config
terraform import aws_cloudwatch_log_group.lambda_consumer /aws/lambda/sandwalk-consumer
terraform import aws_cloudwatch_log_group.ecs /ecs/sandwalk
```
