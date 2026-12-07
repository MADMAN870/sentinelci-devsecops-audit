terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

data "aws_caller_identity" "current" {}

# Customer-managed key used for the audit bucket. Rotation is enabled so the
# key material is refreshed annually.
resource "aws_kms_key" "audit" {
  description             = "KMS key for the PFE audit bucket"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableAccountAdministration"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })
}

# Private bucket. Public ACLs and policies are blocked, versioning and
# lifecycle rules are enabled, and objects are encrypted with the CMK above.
resource "aws_s3_bucket" "audit" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is a business-continuity choice; this lab is intentionally single-region.

  bucket = "pfe-audit-bucket"
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.audit.arn
    }

    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    id     = "expire-noncurrent-versions"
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

resource "aws_s3_bucket_logging" "audit" {
  bucket        = aws_s3_bucket.audit.id
  target_bucket = aws_s3_bucket.audit.id
  target_prefix = "access-logs/"
}

# Object-created events are published to an encrypted SNS topic. A downstream
# consumer is intentionally out of scope for this lab.
resource "aws_sns_topic" "audit_events" {
  name              = "pfe-audit-events"
  kms_master_key_id = aws_kms_key.audit.id
}

resource "aws_s3_bucket_notification" "audit" {
  bucket = aws_s3_bucket.audit.id

  topic {
    topic_arn = aws_sns_topic.audit_events.arn
    events    = ["s3:ObjectCreated:*"]
  }
}

# Hardened, HTTPS-only security group. The lab has no compute resources, so
# there is intentionally nothing to attach it to.
resource "aws_security_group" "audit" {
  #checkov:skip=CKV2_AWS_5:A hardened reference group is kept for the lab; no compute resource exists to attach it to.

  name        = "pfe-audit-sg"
  description = "HTTPS-only security group for the PFE audit lab"

  ingress {
    description = "HTTPS from the private lab network"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    description = "HTTPS inside the private lab network"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
