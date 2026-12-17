# DLQ — catches messages that fail after maxReceiveCount retries.
# Retention 14 days gives enough time to investigate and replay.
resource "aws_sqs_queue" "findings_dlq" {
  name                      = "sandwalk-findings-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true

  tags = {
    ServiceName = "sandwalk"
  }
}

resource "aws_sqs_queue" "findings" {
  name = "sandwalk-findings-queue"

  # Agents poll every 5 min; findings processing < 5 min. 360s gives full
  # consumer Lambda timeout (300s) plus a 60s buffer before a message is
  # re-queued and double-processed.
  visibility_timeout_seconds = 360
  message_retention_seconds  = 345600 # 4 days — extended so retries have time
  max_message_size           = 262144
  delay_seconds              = 0
  receive_wait_time_seconds  = 20 # long-polling, reduces empty receives
  sqs_managed_sse_enabled    = true

  # After 3 failed attempts (spaced ~6 min apart by visibility timeout),
  # move to DLQ for inspection and manual replay.
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.findings_dlq.arn
    maxReceiveCount     = 3
  })

  tags = {
    ServiceName = "sandwalk"
  }
}

# Allow API Gateway to enqueue directly (findings + inventory routes).
resource "aws_sqs_queue_policy" "findings" {
  queue_url = aws_sqs_queue.findings.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "apigateway.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.findings.arn
      }
    ]
  })
}
