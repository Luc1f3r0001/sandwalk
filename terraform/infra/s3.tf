resource "aws_s3_bucket" "binaries" {
  bucket = "example-sandwalk-binaries"

  tags = {
    ServiceName = "sandwalk"
  }
}

resource "aws_s3_bucket_versioning" "binaries" {
  bucket = aws_s3_bucket.binaries.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "binaries" {
  bucket = aws_s3_bucket.binaries.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "binaries" {
  bucket                  = aws_s3_bucket.binaries.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Versioning is enabled, so deleting an object only writes a delete marker —
# every prior build stays stored, billed and retrievable. That had accumulated
# to 185 noncurrent versions / 8.27 GB, including every agent build carrying the
# retry-amplification bug. Combined with an update path that installs any .pkg
# it is handed without verifying a signature, a retained vulnerable build is a
# usable artifact rather than clutter.
#
# 30 days keeps a rollback window for a bad release without keeping history
# forever. This rule governs future versions; the existing 185 are purged
# separately, since lifecycle expiry is not retroactive to already-noncurrent
# objects older than the rule.
resource "aws_s3_bucket_lifecycle_configuration" "binaries" {
  bucket = aws_s3_bucket.binaries.id

  rule {
    id     = "expire-noncurrent-builds"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# The bucket serves agent binaries to hundreds of laptops. Without this, a plain-HTTP
# GetObject is accepted and the package is fetched over an unauthenticated
# channel.
resource "aws_s3_bucket_policy" "binaries_tls_only" {
  bucket = aws_s3_bucket.binaries.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.binaries.arn,
        "${aws_s3_bucket.binaries.arn}/*",
      ]
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
    }]
  })
}

# ── Agent policy document ────────────────────────────────────────────────────
#
# The policy JSON is what every agent fetches from /sandwalk/config every 5
# minutes: detector set, exclude paths, the beta_machines list, and the
# inventory_queries that drive software collection. It was previously edited by
# `aws s3 cp`, which meant the live document and the copy in this repo could
# drift silently — and did.
#
# Managing it here makes terraform/policy/sandwalk-policies.json the single
# source of truth. NOTE the consequence: a manual edit to the live object (for
# example adding a machine to beta_machines from the console) will be REVERTED
# by the next apply. Change the file in the repo and apply.
#
# etag on filemd5 so terraform notices content changes, not just metadata.
resource "aws_s3_object" "policies" {
  bucket       = aws_s3_bucket.binaries.id
  key          = "sandwalk-policies.json"
  source       = "${path.module}/../policy/sandwalk-policies.json"
  etag         = filemd5("${path.module}/../policy/sandwalk-policies.json")
  content_type = "application/json"

  tags = { ServiceName = "sandwalk" }
}

# ── Release channel routing ──────────────────────────────────────────────────
#
# The config Lambda reads this to decide which version a machine is offered:
# a machine in beta_machines gets beta_channel; otherwise
# hash(machine_id) %% 100 < rollout_pct also gets beta_channel; everything else
# gets stable_channel.
#
# Rendered from variables rather than a checked-in file so a promotion is a
# reviewable diff in secrets.tfvars, and so stable_channel cannot drift from
# the STABLE_VERSION the config Lambda is configured with — they are the same
# variable.
resource "aws_s3_object" "rollout" {
  bucket = aws_s3_bucket.binaries.id
  key    = "sandwalk-rollout.json"
  content = jsonencode({
    stable_channel = var.stable_version
    beta_channel   = var.beta_channel
    rollout_pct    = var.rollout_pct
  })
  content_type = "application/json"

  # Switch channels only after the package and its signature are uploaded.
  # Without this, Terraform wrote both in parallel: on 2026-12-08 the rollout
  # file pointed beta at 1.4.48 five seconds before the package existed.
  depends_on = [aws_s3_object.agent_pkg, aws_s3_object.agent_pkg_sig]

  tags = { ServiceName = "sandwalk" }
}

# ── Agent package ────────────────────────────────────────────────────────────
#
# The .pkg is uploaded here rather than by hand so a release is ONE apply:
# the binary lands and the channel flips together. Previously these were two
# steps (`aws s3 cp` then editing rollout.json), and a channel could point at a
# version that was not uploaded yet.
#
# etag on filemd5 means terraform re-uploads only when the built package
# ── Agent packages retained in S3 ────────────────────────────────────────────
#
# Exactly four roles, and only these are kept:
#
#   stable_version   what the fleet runs
#   stable_rollback  the release before it, so a bad promotion can be reverted
#   beta_channel     what the beta cohort runs
#   beta_rollback    the release before that
#
# ONE resource with for_each over the DEDUPED set, not one resource per role.
# Separate resources per role meant two of them owned the same S3 key whenever
# stable and beta pointed at the same version — and on the next beta bump the
# beta resource's replacement would DeleteObject the key the stable resource
# still believed it owned, silently 404-ing the download URL for the whole
# stable fleet. toset() collapses duplicates, so stable == beta is a legal
# state that produces exactly one object.
#
# Anything not named by one of the four variables is not in the set, so
# terraform removes it. That is the retention policy: the bucket holds four
# packages at most, and the lifecycle rule (which only expires NONCURRENT
# versions) never had to be relied on for this.
locals {
  retained_agent_pkgs = toset([
    var.stable_version,
    var.stable_rollback,
    var.beta_channel,
    var.beta_rollback,
  ])
}

resource "aws_s3_object" "agent_pkg" {
  for_each = local.retained_agent_pkgs

  bucket = aws_s3_bucket.binaries.id
  key    = "Sandwalk-${each.key}.pkg"
  source = "${path.module}/../../releases/Sandwalk-${each.key}.pkg"

  # source_hash, not etag. A 40 MB pkg uploads as a MULTIPART object whose ETag
  # is a hash-of-hashes with a "-<partcount>" suffix, so it can never equal
  # filemd5() and every plan reported a phantom diff.
  source_hash  = filemd5("${path.module}/../../releases/Sandwalk-${each.key}.pkg")
  content_type = "application/octet-stream"

  tags = { ServiceName = "sandwalk" }
}

# The release signature for each retained package. Agents and the MDM
# install command refuse any package without a valid one, so a version listed
# above whose .sig is missing cannot be installed — fail closed. build.sh writes
# the .sig next to the .pkg; it is produced with a key that never leaves the
# release machine, which is why uploading it here grants nothing.
resource "aws_s3_object" "agent_pkg_sig" {
  for_each = local.retained_agent_pkgs

  bucket       = aws_s3_bucket.binaries.id
  key          = "Sandwalk-${each.key}.pkg.sig"
  source       = "${path.module}/../../releases/Sandwalk-${each.key}.pkg.sig"
  source_hash  = filemd5("${path.module}/../../releases/Sandwalk-${each.key}.pkg.sig")
  content_type = "application/octet-stream"

  tags = { ServiceName = "sandwalk" }
}

# Migrate the three single resources into the keyed map rather than letting
# terraform destroy and recreate them. A destroy/recreate on the live stable
# package is precisely the outage this restructure exists to prevent.
moved {
  from = aws_s3_object.agent_pkg_stable
  to   = aws_s3_object.agent_pkg["1.4.38"]
}

moved {
  from = aws_s3_object.agent_pkg_rollback
  to   = aws_s3_object.agent_pkg["1.4.37"]
}

# The original non-indexed resource held whatever beta pointed at (1.4.43).
moved {
  from = aws_s3_object.agent_pkg
  to   = aws_s3_object.agent_pkg["1.4.43"]
}
