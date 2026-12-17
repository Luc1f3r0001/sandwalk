resource "aws_ecr_repository" "dashboard" {
  name                 = "sandwalk-dashboard"
  image_tag_mutability = "IMMUTABLE" # every deploy pushes a new build-<ts> tag; a tag is never reused

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = {
    ServiceName = "sandwalk"
  }
}

resource "aws_ecr_lifecycle_policy" "dashboard" {
  repository = aws_ecr_repository.dashboard.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep last 10 images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 10
        }
        action = { type = "expire" }
      }
    ]
  })
}
