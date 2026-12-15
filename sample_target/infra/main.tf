# Intentionally misconfigured AWS Terraform stack for TriageGuard IaC scanning & remediation
provider "aws" {
  region = "eu-central-1"
}

# Risk 1: Security Group allows SSH (port 22) from the entire internet
resource "aws_security_group" "web_sg" {
  name        = "prod-web-sg"
  description = "Web tier security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Risk 2: Publicly readable S3 bucket storing customer exports without encryption
resource "aws_s3_bucket" "customer_exports" {
  bucket = "corp-prod-customer-exports"
  acl    = "public-read"
}

# Risk 3: Over-privileged IAM role granting wildcard Action:* on Resource:*
resource "aws_iam_role_policy" "app_worker_policy" {
  name = "app-worker-admin"
  role = "app-worker-role"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
