terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source = "hashicorp/aws"
      # >= 6.23 sends tags inside CreateBucket. The org SCP denies an untagged
      # create, and 5.x tagged buckets only after creating them (denied).
      version = "~> 6.73.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  # Uncomment and configure once a state bucket exists.
  # backend "s3" {
  #   bucket  = "<your-tfstate-bucket>"
  #   key     = "sandwalk/terraform.tfstate"
  #   region  = "us-east-1"
  #   profile = "security"
  #   encrypt = true
  # }
}

provider "aws" {
  region = var.aws_region
  # profile is intentionally omitted — use AWS_PROFILE env var or
  # exported SSO credentials (AWS_ACCESS_KEY_ID / AWS_SESSION_TOKEN).

  default_tags {
    tags = local.common_tags
  }
}

locals {
  account_id = "123456789012"
  region     = "us-east-1"

  # Every sandwalk resource gets these tags. ServiceName is added per-resource.
  common_tags = {
    CostCenter  = "security"
    Environment = "prod"
    Group       = "security"
    Pod         = "security"
    Tool        = "sandwalk"
  }
}

# ── Shared resources (read-only data sources) ────────────────────────────────

data "aws_apigatewayv2_api" "shared" {
  api_id = "abcde12345" # shared-backend-api — shared with another backend service
}

# shared-db was the shared RDS instance Sandwalk previously used. Removed after
# migration to the dedicated sandwalk-db (see rds.tf). Kept as a comment so
# git history explains why the data source disappeared.

data "aws_vpc" "secops" {
  id = "vpc-0123456789abcdef0"
}

data "aws_subnet" "private_a" {
  id = "subnet-0123456789abcdef2"
}

data "aws_subnet" "private_b" {
  id = "subnet-0123456789abcdef1"
}

data "aws_security_group" "ecs" {
  id = "sg-0123456789abcdef3"
}

# The consumer Lambda's VPC security group. Referenced as a raw ID string in
# lambda.tf until now, which meant the one security group Terraform depends on
# for RDS connectivity was invisible to `terraform state list` and to anyone
# reading the config. Declaring it as a data source does not change or take
# ownership of the group — it only gives the magic string a name.
data "aws_security_group" "lambda_vpn" {
  id = "sg-0123456789abcdef4"
}

# ── Tag normalisation ────────────────────────────────────────────────────────
#
# sandwalk-ecs-sg carried ServiceName="sandwalk-dashboard", a leftover from the
# earlier per-component tagging scheme that the rest of the stack has since
# standardised to plain "sandwalk". aws_ec2_tag manages ONE tag on a resource
# Terraform does not own, which is exactly right here: the security group is
# shared config we only read, and importing it wholesale to change a single tag
# would put its entire rule set under this stack's control for no benefit.
resource "aws_ec2_tag" "ecs_sg_service_name" {
  resource_id = data.aws_security_group.ecs.id
  key         = "ServiceName"
  value       = "sandwalk"
}
